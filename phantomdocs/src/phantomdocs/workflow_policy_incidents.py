"""Durable incident queue for the standalone policy alert service."""

import hashlib
import json
import os
import re
import stat
import subprocess  # nosec B404 -- catches transport exceptions; does not launch commands
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

SECOND = 10**9
HOUR = 3600 * SECOND
SPACING = 900 * SECOND
LIMIT = 4
MAX_NOTICE_UNITS = 7
STATE_NAME = "incidents-v1.json"
LOCK_NAME = "incidents-v1.lock"
MAX_STATE_BYTES = 1024 * 1024
UNIT = r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,199}\.(service|timer|path)"
LABEL = r"[a-z0-9][a-z0-9_.-]{0,63}"
IDENT = r"[a-f0-9]{32}"
CAUSES = frozenset(
    {
        "POLICY_SOURCE_DRIFT",
        "POLICY_DESTINATION_DRIFT",
        "POLICY_RECOVERY_PENDING",
        "SNAPSHOT_STALE",
        "DESTINATION_UNPROTECTED",
        "POLICY_LOCK_BUSY",
        "INTERNAL_ERROR",
    }
)


def boot_id():
    return uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()).hex


def _private(info, *, directory=False):
    if not (
        stat.S_ISDIR(info.st_mode)
        if directory
        else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    ):
        raise ValueError("invalid incident state file")
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("unprotected incident state")


@contextmanager
def _locked(directory, *, initialize):
    _private(directory.lstat(), directory=True)
    name = directory / LOCK_NAME
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if initialize:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(name, flags, 0o600)
    try:
        _private(os.fstat(fd))
        if os.name == "posix":
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        if not os.path.samestat(name.lstat(), os.fstat(fd)):
            raise ValueError("incident lock changed")
        # A POSIX handler inherits the lock until it exits, even if its parent dies.
        yield fd if os.name == "posix" else None
    finally:
        os.close(fd)


def _write(directory, state):
    raw = json.dumps(state, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError("incident state is full")
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            for attempt in range(5):
                try:
                    os.replace(temporary, directory / STATE_NAME)
                    break
                except PermissionError:
                    if os.name != "nt" or attempt == 4:
                        raise
                    time.sleep(0.02)
            if os.name == "posix":
                fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        finally:
            temporary.unlink(missing_ok=True)


def _read(directory):
    name = directory / STATE_NAME
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(name, flags), "rb") as stream:
        _private(os.fstat(stream.fileno()))
        raw = stream.read(MAX_STATE_BYTES + 1)
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError("incident state is full")
    value = json.loads(raw)
    if (
        set(value)
        != {
            "boot",
            "last",
            "blocked_until",
            "attempts",
            "in_flight",
            "incidents",
            "seen",
        }
        or not re.fullmatch(IDENT, value["boot"])
        or type(value["last"]) is not int
        or value["last"] < 0
        or type(value["blocked_until"]) is not int
        or value["blocked_until"] < 0
        or type(value["in_flight"]) is not bool
        or not isinstance(value["attempts"], list)
        or len(value["attempts"]) > LIMIT
        or any(
            type(t) is not int or not 0 <= t <= value["last"] for t in value["attempts"]
        )
        or sorted(value["attempts"]) != value["attempts"]
        or (value["in_flight"] and not value["attempts"])
        or not isinstance(value["incidents"], dict)
        or not isinstance(value["seen"], dict)
    ):
        raise ValueError("invalid incident state")
    return value


def _tick(state, boot, now):
    if state["boot"] != boot:
        # A new boot has a different monotonic epoch. Wait a full interval
        # before admitting anything, even when the wall clock jumped forward.
        state.update(
            boot=boot,
            last=now,
            blocked_until=now + HOUR,
            attempts=[],
            in_flight=False,
            seen={},
        )
        for incident in state["incidents"].values():
            incident["suspects"] = {}
            incident["healthy"] = {}
            incident["ack_at"] = now
            if incident["pending"]:
                incident["pending"]["due"] = now
    if now < state["last"]:
        raise ValueError("incident clock moved backward")
    if state["in_flight"]:
        # The previous worker died after reserving a slot. The inherited lock
        # has been released. Charge the uncertain send at this later instant.
        state["attempts"][-1] = now
        state["in_flight"] = False
    state["last"] = now
    state["attempts"] = [t for t in state["attempts"] if now - t <= HOUR]
    state["seen"] = {key: t for key, t in state["seen"].items() if now - t < HOUR}


def _enqueue(incident, kind, now):
    incident["pending"] = {
        "kind": kind,
        "id": uuid.uuid4().hex,
        "due": now,
        "failures": 0,
    }


def _observe(state, event, now):
    unit, domain, cause, invocation, cycle, healthy = event
    fingerprint = hashlib.sha256(f"{unit}:{invocation}:{healthy}".encode()).hexdigest()
    if fingerprint in state["seen"]:
        return
    state["seen"][fingerprint] = now
    # Generic errors can be correlated within a unit, never across units.
    key = [domain, cause, unit if cause == "INTERNAL_ERROR" else ""]
    incidents = state["incidents"]
    if healthy:
        for incident_id, incident in list(incidents.items()):
            if (
                incident["closed"]
                or incident["key"][0] != domain
                or unit not in incident["units"]
            ):
                continue
            incident["suspects"].pop(unit, None)
            if not incident["opened"]:
                del incident["units"][unit]
                if not incident["units"]:
                    del incidents[incident_id]
                continue
            previous = incident["healthy"].get(unit)
            if previous is None:
                incident["healthy"][unit] = [now, False]
            elif now - previous[0] >= incident["units"][unit] * SECOND:
                previous[1] = True
            if all(
                incident["healthy"].get(member, [0, False])[1]
                for member in incident["units"]
            ):
                if not incident["acknowledged"]:
                    del incidents[incident_id]
                    continue
                incident["closed"] = True
                _enqueue(incident, "recovery", now)
        return
    for incident in incidents.values():
        if incident["key"] == key and not incident["closed"]:
            break
    else:
        incident_id = uuid.uuid4().hex
        incident = incidents[incident_id] = {
            "id": incident_id,
            "key": key,
            "units": {},
            "suspects": {},
            "healthy": {},
            "opened": False,
            "closed": False,
            "pending": None,
            "acknowledged": False,
            "ack_at": now,
        }
    incident["healthy"].clear()
    incident["units"][unit] = cycle
    first = incident["suspects"].get(unit)
    if not incident["opened"] and (
        cause == "POLICY_SOURCE_DRIFT"
        or (first is not None and now - first <= 2 * cycle * SECOND)
    ):
        incident["opened"] = True
        _enqueue(incident, "opening", now)
    incident["suspects"][unit] = now


def _next(state, now):
    ready = []
    for incident_id, incident in list(state["incidents"].items()):
        recovering = len(incident["healthy"]) == len(incident["units"])
        if not incident["opened"] and all(
            now - stamp > 2 * incident["units"][unit] * SECOND
            for unit, stamp in incident["suspects"].items()
        ):
            del state["incidents"][incident_id]
            continue
        if (
            incident["opened"]
            and not incident["closed"]
            and not recovering
            and not incident["pending"]
            and now - incident["ack_at"] >= HOUR
        ):
            _enqueue(incident, "reminder", now)
        if (
            incident["pending"]
            and incident["pending"]["due"] <= now
            and (not recovering or incident["closed"])
        ):
            ready.append(incident)
    return min(ready, key=lambda row: row["pending"]["due"], default=None)


def pulse(
    directory,
    send,
    *,
    observation=None,
    probe=None,
    initialize=False,
    boot=None,
    clock=time.monotonic_ns,
):
    """Persist observations and dispatch at most one queued notification."""
    directory = Path(directory)
    boot = boot_id() if boot is None else boot
    if not directory.is_absolute() or not re.fullmatch(IDENT, boot):
        raise ValueError("invalid incident runtime")
    with _locked(directory, initialize=initialize) as inherited_lock:
        now = clock()
        if initialize:
            try:
                (directory / STATE_NAME).lstat()
            except FileNotFoundError:
                _write(
                    directory,
                    {
                        "boot": boot,
                        "last": now,
                        "blocked_until": 0,
                        "attempts": [],
                        "in_flight": False,
                        "incidents": {},
                        "seen": {},
                    },
                )
                return "initialized"
            raise ValueError("incident state already exists")
        state = _read(directory)
        _tick(state, boot, now)
        if observation is not None:
            _observe(state, observation, now)
        incident = _next(state, now) if probe is None else None
        if (
            (incident is None and probe is None)
            or now < state["blocked_until"]
            or len(state["attempts"]) >= LIMIT
            or (state["attempts"] and now - state["attempts"][-1] < SPACING)
        ):
            _write(directory, state)
            return "deferred"
        state["attempts"].append(now)
        state["in_flight"] = True
        _write(directory, state)
        event = None
        unit = probe
        if incident is not None:
            pending = incident["pending"]
            unit = next(iter(incident["units"]))
            event = {
                "incident_id": incident["id"],
                "notification_id": pending["id"],
                "phase": pending["kind"],
                "cause": incident["key"][1],
                "units": list(incident["units"])[:MAX_NOTICE_UNITS],
            }
        try:
            send(unit, event, inherited_lock)
            delivered = True
        except (OSError, ValueError, subprocess.SubprocessError):
            delivered = False
        end = clock()
        if end < now:
            raise ValueError("incident clock moved backward")
        # Charge at completion, which is conservatively later than launch.
        state["attempts"][-1] = end
        state["last"] = end
        state["in_flight"] = False
        if incident is not None and delivered:
            if incident["closed"]:
                del state["incidents"][incident["id"]]
            else:
                incident.update(pending=None, acknowledged=True, ack_at=end)
        elif incident is not None:
            pending["failures"] += 1
            minutes = min(15, 2 ** min(4, pending["failures"] - 1))
            jitter = int(pending["id"][:2], 16) % 16
            pending["due"] = end + (minutes * 60 + jitter) * SECOND
        _write(directory, state)
        return (
            "acknowledged"
            if delivered
            else "retry pending"
            if incident
            else "probe failed"
        )
