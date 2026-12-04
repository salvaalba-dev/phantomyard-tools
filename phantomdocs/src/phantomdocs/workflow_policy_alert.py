"""Standalone stdlib alert adapter; require delivery acknowledgement, not logging.

Copy this reviewed file to the separate alert runtime during an approved install.
It deliberately has no publisher/package imports, so a broken publisher venv
does not prevent OnFailure from attempting delivery through the existing route.
"""

import argparse
import json
import os
import re
import stat
import subprocess  # nosec B404 -- protected operator-selected executable, no shell
from pathlib import PurePosixPath

if __package__:
    from . import workflow_policy_incidents as incidents
else:
    import workflow_policy_incidents as incidents


def protected_handler(path):
    if (
        not isinstance(path, str)
        or not re.fullmatch(r"/[A-Za-z0-9_./-]+", path)
        or any(p in ("", ".", "..") for p in path.split("/")[1:])
    ):
        raise ValueError("invalid alert handler")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open("/", flags)
    try:
        for component in PurePosixPath(path).parts[1:-1]:
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("unprotected alert handler parent")
            child = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.fstat(directory)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("unprotected alert handler parent")
        info = os.stat(
            PurePosixPath(path).name, dir_fd=directory, follow_symlinks=False
        )
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
            or info.st_nlink != 1
            or not info.st_mode & stat.S_IXUSR
        ):
            raise ValueError("unprotected or non-executable alert handler")
    finally:
        os.close(directory)


def delivery_environment():
    value = os.environ.get("PHANTOMBOT_PERSONA")
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    if value is not None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", value):
            raise ValueError("invalid persona routing environment")
        environment["PHANTOMBOT_PERSONA"] = value
    return environment


def notify(handler, unit, *, probe=False, incident=None, lock_fd=None):
    if not isinstance(unit, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.@:-]*\.(service|timer|path)", unit
    ):
        raise ValueError("invalid failed unit")
    protected_handler(handler)
    event = {
        "schema_version": 1,
        "kind": "policy-alert-probe" if probe else "policy-unit-failed",
        "unit": unit,
    }
    if incident is not None:
        event.update(schema_version=2, **incident)
    inherited = {"pass_fds": (lock_fd,)} if lock_fd is not None else {}
    result = subprocess.run(  # nosec B603 -- root-protected fixed handler, JSON input, no shell
        [handler],
        input=json.dumps(event),
        text=True,
        capture_output=True,
        timeout=55,
        check=False,
        env=delivery_environment(),
        **inherited,
    )
    if result.returncode or len(result.stdout) > 4096:
        raise ValueError("alert delivery failed")
    ack = json.loads(result.stdout)
    if (
        not isinstance(ack, dict)
        or set(ack) != {"delivered", "receipt"}
        or ack["delivered"] is not True
        or not isinstance(ack["receipt"], str)
        or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", ack["receipt"])
    ):
        raise ValueError("alert delivery was not acknowledged")
    return ack["receipt"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handler")
    parser.add_argument("--unit")
    parser.add_argument("--state-dir", default="/var/lib/phantombot-alerts")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--probe", action="store_true")
    mode.add_argument("--drain", action="store_true")
    mode.add_argument("--initialize-state", action="store_true")
    mode.add_argument("--healthy", action="store_true")
    parser.add_argument("--domain", default="local")
    parser.add_argument(
        "--cause", choices=sorted(incidents.CAUSES), default="INTERNAL_ERROR"
    )
    parser.add_argument("--cycle-seconds", type=int, default=300)
    parser.add_argument("--invocation-id")
    args = parser.parse_args()
    needs_unit = not (args.drain or args.initialize_state)
    if (
        (needs_unit and not re.fullmatch(incidents.UNIT, args.unit or ""))
        or (not needs_unit and args.unit is not None)
        or (not args.initialize_state and not args.handler)
        or not re.fullmatch(incidents.LABEL, args.domain)
        or not 1 <= args.cycle_seconds <= 1800
    ):
        parser.error("invalid alert operation")
    observation = None
    if needs_unit and not args.probe:
        invocation = args.invocation_id
        if invocation is None and os.environ.get("MONITOR_UNIT") == args.unit:
            invocation = os.environ.get("MONITOR_INVOCATION_ID")
        if not invocation and args.invocation_id is None:
            invocation = os.environ.get("INVOCATION_ID")
        if not re.fullmatch(incidents.IDENT, invocation or ""):
            parser.error("a monitored invocation ID is required")
        observation = (
            args.unit,
            args.domain,
            args.cause,
            invocation,
            args.cycle_seconds,
            args.healthy,
        )
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "event": "policy_check_succeeded"
                    if args.healthy
                    else "policy_check_failed",
                    "unit": args.unit,
                    "domain": args.domain,
                    "invocation_id": invocation,
                    "code": None if args.healthy else args.cause,
                }
            ),
            flush=True,
        )

    def send(unit, incident, lock_fd):
        return notify(
            args.handler, unit, probe=args.probe, incident=incident, lock_fd=lock_fd
        )

    try:
        outcome = incidents.pulse(
            args.state_dir,
            send,
            observation=observation,
            probe=args.unit if args.probe else None,
            initialize=args.initialize_state,
        )
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print("alert state unavailable")
        raise SystemExit(2) from None
    print(f"alert {outcome}")
    if outcome in ("retry pending", "probe failed") or (
        args.probe and outcome != "acknowledged"
    ):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
