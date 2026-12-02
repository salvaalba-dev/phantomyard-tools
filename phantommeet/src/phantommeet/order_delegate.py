"""Authorize a persona's use of the deployment's verified order writer."""

import argparse
import json
import os
import re
import stat
import subprocess  # nosec B404
import sys
from pathlib import Path

import yaml

from .org_routes import MANAGED, conveners
from .organizer_link import ROOM
from .request_defaults import _rows, _text
from .schedule import PREFIX, plan, publish_window, read_window

FIELDS = ("room", "title", "requester", "department", "ordered_by")
GRANT_FIELDS = {"requester", "role", "department"}


def _has_requester_grant(principal, human, department):
    grants = principal.get("requesterGrants", [])
    if not isinstance(grants, list) or not all(
        isinstance(grant, dict)
        and grant.keys() == GRANT_FIELDS
        and all(isinstance(value, str) and value.strip() for value in grant.values())
        for grant in grants
    ):
        raise ValueError("Invalid verified requester grants")
    return {
        "requester": human["id"],
        "role": human.get("role"),
        "department": department,
    } in grants


def writer_argv(config, org, uid, order):
    principal = config["listeners"].get(str(uid))
    if uid <= 0 or principal is None:
        raise ValueError("Unregistered order writer account")
    order = {field: _text(order[field], field) for field in FIELDS}
    persona, department = order["ordered_by"], order["department"]
    if (
        not ROOM.fullmatch(order["room"])
        or not order["title"]
        or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,199}", department)
        or persona != principal["persona"]
    ):
        raise ValueError("Invalid order or persona")
    roles = {row["id"]: row for row in _rows(org, "roles")}
    actor = next((row for row in _rows(org, "actors") if row["id"] == persona), None)
    if (
        not actor
        or roles.get(actor.get("role"), {}).get("department") != department
        or department not in {row["id"] for row in _rows(org, "departments")}
    ):
        raise ValueError("Order is outside the persona's current department")
    if principal.get(MANAGED) is True:
        current = conveners(org).get(persona)
        if current is None or current[0] != department:
            raise ValueError("Convening role is no longer authorized by PhantomOrg")
    matches = [
        row
        for row in _rows(org, "humans")
        if row["id"].casefold() == order["requester"].casefold()
    ]
    if len(matches) != 1:
        raise ValueError("Order requester is ambiguous or unknown")
    human = matches[0]
    requesters = principal.get("requesters", [])
    if not isinstance(requesters, list) or not all(
        isinstance(value, str) for value in requesters
    ):
        raise ValueError("Invalid authorized requester list")
    granted = _has_requester_grant(principal, human, department)
    if not any(human.get(field) for field in ("telegram_user_id", "npub")) or not (
        human.get("counterpart_persona") == persona
        or roles.get(human.get("role"), {}).get("department") == department
        or human["id"] in requesters
        or granted
    ):
        raise ValueError("Requester has no verified route to this department")
    order["requester"] = human["id"]
    writer = config["writer"]
    if (
        not isinstance(writer, list)
        or not writer
        or not all(isinstance(part, str) and part for part in writer)
        or not Path(writer[0]).is_absolute()
    ):
        raise ValueError("Invalid fixed order writer")
    return [
        *writer,
        *(f"--{field.replace('_', '-')}={order[field]}" for field in FIELDS),
    ]


def _read_operator_file(path):
    info = path.lstat()
    if (
        not path.is_absolute()
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
    ):
        raise ValueError("Expected an operator-owned configuration file")
    return path.read_text(encoding="utf-8")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    # The root-owned launcher inserts this first. Callers cannot override it
    # through an option accepted by the argument parser.
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for field in FIELDS:
        parser.add_argument("--" + field.replace("_", "-"), required=True)
    parser.add_argument("--starts-at")
    parser.add_argument("--ends-at")
    parser.add_argument("--opening-minutes", type=int)
    try:
        if os.geteuid() != 0 or not args:
            raise ValueError("Expected delegated invocation")
        uid = int(os.environ["SUDO_UID"])
        options = parser.parse_args(args[1:])
        order = {field: getattr(options, field) for field in FIELDS}
        config = json.loads(_read_operator_file(Path(args[0])))
        org = yaml.safe_load(_read_operator_file(Path(config["orgFile"])))
        command = writer_argv(config, org, uid, order)
        room = order["room"]
        window = None
        if room.startswith(PREFIX):
            margin = options.opening_minutes
            if margin is None:
                margin = config.get("defaultOpeningMinutes", 10)
            window = plan(
                options.starts_at, options.ends_at, margin, order["ordered_by"]
            )
            try:
                existing = read_window(config["scheduleDirectory"], room)
            except FileNotFoundError:
                pass
            else:
                if existing != window:
                    raise ValueError("An existing room has a different window")
        elif any(
            value is not None
            for value in (options.starts_at, options.ends_at, options.opening_minutes)
        ):
            raise ValueError("Access windows require a scheduled room")
        subprocess.run(  # nosec B603
            command,
            check=True,
            timeout=90,
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "HOME": "/root", "LANG": "C.UTF-8"},
        )
        if window is not None:
            publish_window(config["scheduleDirectory"], room, window)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        subprocess.SubprocessError,
        yaml.YAMLError,
    ):
        print("Meeting order was refused or could not be verified.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
