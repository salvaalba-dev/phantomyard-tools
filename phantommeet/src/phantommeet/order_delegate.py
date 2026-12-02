"""Authorize a persona's use of the deployment's verified order writer."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess  # nosec B404
import sys
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from .invitation import (
    FIELDS as INVITATION_FIELDS,
)
from .invitation import (
    INVITATION_PREFIX,
    draft,
    invitation_record,
    mailbox,
    prepare,
    register,
)
from .org_routes import MANAGED, conveners
from .organizer_link import HOST, ROOM
from .personal_access import PERSONAL_PREFIX, personal_url
from .request_defaults import RequestContextError, _rows, _text, resolve_request
from .schedule import PREFIX, ScheduleConflict, plan, read_window, reserve_window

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


def writer_argv(config, org, uid, order, *, allow_email=False, legacy_scope=()):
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
        or (
            department not in legacy_scope
            and roles.get(actor.get("role"), {}).get("department") != department
        )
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
    verified = any(human.get(field) for field in ("telegram_user_id", "npub"))
    if not (verified or (allow_email and mailbox(human.get("email")))) or not (
        human.get("counterpart_persona") == persona
        or roles.get(human.get("role"), {}).get("department") == department
        or human["id"] in requesters
        or granted
        or department in legacy_scope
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


def _write_order(command):
    subprocess.run(  # nosec B603
        command,
        check=True,
        timeout=90,
        cwd="/",
        stdout=sys.stderr,
        env={"PATH": "/usr/bin:/bin", "HOME": "/root", "LANG": "C.UTF-8"},
    )


def legacy_invitation_scope(config, org, principal):
    """Keep installed project/office routes within their existing order catalog."""
    setting = principal.get("legacyInvitation")
    if setting is None:
        return (), org
    if (
        not config.get("invitationPersonalKeyFile")
        or not isinstance(setting, dict)
        or set(setting) != {"role", "department"}
    ):
        raise ValueError("Invalid legacy invitation route")
    actor = next(
        (a for a in _rows(org, "actors") if a["id"] == principal["persona"]), None
    )
    if not actor or actor.get("role") != setting["role"]:
        raise PermissionError("The invitation role is no longer authorized")
    catalog = json.loads(_read_operator_file(Path(config["legacyInvitationCatalog"])))[
        "departments"
    ]
    if not isinstance(catalog, dict) or not all(
        isinstance(key, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,199}", key)
        for key in catalog
    ):
        raise ValueError("Invalid verified order catalog")
    fixed = setting["department"]
    if fixed is not None and (not isinstance(fixed, str) or fixed not in catalog):
        raise ValueError("Invalid fixed invitation department")
    departments = {d["id"]: d for d in _rows(org, "departments")}
    projected = {
        **org,
        "departments": [
            departments.get(key, {"id": key, "name": key}) for key in catalog
        ],
    }
    return (fixed,) if fixed is not None else tuple(catalog), projected


def _legacy_scheduled_order(config, org, uid, order):
    principal = config["listeners"].get(str(uid), {})
    workspace = principal.get("legacyScheduledWriter")
    if workspace is None:
        return None
    import pwd

    scope, projected = legacy_invitation_scope(config, org, principal)
    if not order["room"].startswith(PREFIX) or order["department"] not in scope:
        raise ValueError("Scheduled order is outside the configured legacy route")
    requester = _text(order["requester"], "requester").casefold()
    matches = [
        human["id"]
        for human in _rows(org, "humans")
        if any(
            isinstance(value, str) and value.casefold() == requester
            for value in (human["id"], human.get("name"), human.get("email"))
        )
    ]
    if len(matches) != 1:
        raise ValueError("Order requester is ambiguous or unknown")
    if (
        not isinstance(workspace, dict)
        or workspace.keys() != {"credentialsFile", "subject"}
        or not isinstance(workspace["credentialsFile"], str)
        or not Path(workspace["credentialsFile"]).is_absolute()
        or not mailbox(workspace["subject"])
    ):
        raise ValueError("Invalid fixed Workspace writer identity")
    command = writer_argv(
        config, projected, uid, dict(order, requester=matches[0]), legacy_scope=scope
    )
    account = pwd.getpwuid(uid)
    return command, {
        "user": uid,
        "group": account.pw_gid,
        "extra_groups": os.getgrouplist(account.pw_name, account.pw_gid),
        "umask": 0o077,
        "env": {
            "PATH": "/usr/bin:/bin",
            "HOME": account.pw_dir,
            "LANG": "C.UTF-8",
            "GOOGLE_APPLICATION_CREDENTIALS": workspace["credentialsFile"],
            "GOOGLE_WORKSPACE_SUBJECT": workspace["subject"],
        },
    }


def _invitation_requester(config, org, uid, options):
    principal = config["listeners"].get(str(uid))
    origin = config.get("invitationOrigin", "")
    if (
        not principal
        or not origin.startswith("https://")
        or not HOST.fullmatch(origin[8:])
    ):
        raise ValueError("Invalid invitation route")
    legacy, request_org = legacy_invitation_scope(config, org, principal)
    if legacy:
        current = None
    else:
        current = conveners(org).get(principal["persona"])
    if not legacy and (principal.get(MANAGED) is not True or current is None):
        raise PermissionError("This persona no longer has a convening role")
    if legacy and options.sender_channel != "telegram":
        raise PermissionError("This invitation route requires a verified Telegram chat")
    channel = options.sender_channel
    fields = {"telegram": "telegram_user_id", "nostr": "npub", "email": "email"}
    field = fields.get(channel)
    if not field or not options.sender_id:
        raise PermissionError("A verified sender identity is required")
    sender = _text(options.sender_id, "sender identity")
    sender = mailbox(sender) if channel == "email" else sender
    humans = [
        h
        for h in _rows(org, "humans")
        if sender
        and h.get(field)
        and (mailbox(h[field]) if channel == "email" else str(h[field])) == sender
    ]
    if len(humans) != 1:
        raise PermissionError("The sender does not have a unique PhantomOrg identity")
    return (
        humans[0]["id"],
        principal["persona"],
        legacy or (current[0],),
        request_org,
        legacy,
    )


def create_invitation(config, org, uid, options, inputs, *, now):
    requester, persona, scope, request_org, legacy = _invitation_requester(
        config, org, uid, options
    )
    if not isinstance(inputs, dict) or inputs.keys() - INVITATION_FIELDS.keys():
        raise ValueError("Unknown invitation fields")
    department = scope[0]
    if len(scope) > 1:
        try:
            _, department = resolve_request(
                request_org,
                title=inputs.get("subject") or inputs.get("purpose") or "",
                requester=requester,
                department=inputs.get("department") or "",
            )
        except RequestContextError as exc:
            return {"status": "needs_input", "fields": {"department": str(exc)}}
    if not re.fullmatch(r"[a-zA-Z0-9_-]{16,128}", options.request_id or ""):
        raise ValueError("Invalid invitation request ID")
    key = json.dumps(
        [persona, requester, options.request_id], separators=(",", ":")
    ).encode()
    personal = bool(config.get("invitationPersonalKeyFile"))
    prefix = PERSONAL_PREFIX if personal else INVITATION_PREFIX
    room = prefix + hashlib.sha256(key).hexdigest()[:32]
    order = {
        "room": room,
        "title": "Scheduled meeting",
        "requester": requester,
        "department": department,
        "ordered_by": persona,
    }
    writer_argv(config, request_org, uid, order, allow_email=True, legacy_scope=legacy)
    defaults = {
        **config,
        "defaultTimeZone": config.get("requesterTimeZones", {}).get(
            requester, config.get("defaultTimeZone")
        ),
    }
    details = prepare(
        request_org, {"department": department}, requester, inputs, defaults, now=now
    )
    if details.get("status") == "needs_input":
        return details
    private = {}
    if personal:
        private["moderator_access"] = (
            {"private_link": personal_url(config, room, requester)}
            if details["moderator"] == requester
            else {"status": "requires_moderator_chat"}
        )
    order["title"] = details["subject"]
    command = writer_argv(
        config, request_org, uid, order, allow_email=True, legacy_scope=legacy
    )
    try:
        window = register(
            config["scheduleDirectory"],
            room,
            details,
            persona,
            requester,
            lambda: _write_order(command),
            allow_concurrent=config.get("allowConcurrentMeetings", 0),
        )
    except ScheduleConflict as conflict:
        try:
            zone = ZoneInfo(details["time_zone"])
        except ZoneInfoNotFoundError:
            zone = datetime.fromisoformat(details["starts_at"]).tzinfo
        return {
            "status": "conflict",
            "next_available": _suggestion(conflict, details["opening_minutes"], zone),
        }
    return {
        **draft(
            details,
            room,
            config["invitationOrigin"],
            window,
            config.get("invitationLanguage", "en"),
        ),
        **private,
    }


def _suggestion(conflict, margin, zone):
    window = conflict.next_window
    return {
        "opens_at": datetime.fromtimestamp(window.opens, zone).isoformat(),
        "starts_at": datetime.fromtimestamp(
            window.opens + margin * 60, zone
        ).isoformat(),
        "ends_at": datetime.fromtimestamp(window.closes, zone).isoformat(),
    }


def claim_invitation_access(config, org, uid, options):
    requester, persona, scope, request_org, legacy = _invitation_requester(
        config, org, uid, options
    )
    room, directory = options.personal_room, config["scheduleDirectory"]
    if not room.startswith(PERSONAL_PREFIX):
        raise PermissionError("Expected a personal invitation")
    record = json.loads(_read_operator_file(invitation_record(directory, room)))
    department = record["department"]
    window = read_window(directory, room)
    if (
        record["moderator"] != requester
        or record["persona"] != persona
        or department not in scope
        or window.persona != persona
    ):
        raise PermissionError("Access is restricted to the designated moderator")
    writer_argv(
        config,
        request_org,
        uid,
        {
            "room": room,
            "title": "Scheduled meeting",
            "requester": requester,
            "department": department,
            "ordered_by": persona,
        },
        allow_email=True,
        legacy_scope=legacy,
    )
    return {"moderator_access": {"private_link": personal_url(config, room, requester)}}


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    # The root-owned launcher inserts this first. Callers cannot override it
    # through an option accepted by the argument parser.
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for field in FIELDS:
        parser.add_argument("--" + field.replace("_", "-"))
    parser.add_argument("--starts-at")
    parser.add_argument("--ends-at")
    parser.add_argument("--opening-minutes", type=int)
    parser.add_argument("--legacy-scheduled-order", action="store_true")
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--invitation-json", action="store_true")
    parser.add_argument("--request-id")
    parser.add_argument("--personal-room")
    parser.add_argument("--sender-channel")
    parser.add_argument("--sender-id")
    try:
        if os.geteuid() != 0 or not args:
            raise ValueError("Expected delegated invocation")
        uid = int(os.environ["SUDO_UID"])
        options = parser.parse_args(args[1:])
        config = json.loads(_read_operator_file(Path(args[0])))
        org = yaml.safe_load(_read_operator_file(Path(config["orgFile"])))
        order = {field: getattr(options, field) for field in FIELDS}
        legacy = [
            *order.values(),
            options.starts_at,
            options.ends_at,
            options.opening_minutes,
        ]
        if options.invitation_json:
            import time

            if config.get("invitationPersonalKeyFile"):
                raise PermissionError(
                    "Personal invitations require the native authenticated runtime"
                )
            if (
                options.legacy_scheduled_order
                or options.check_only
                or any(value is not None for value in legacy)
            ):
                raise ValueError("Invitation details must be sent as JSON")
            if options.personal_room:
                if options.request_id:
                    raise ValueError(
                        "A claim needs only the existing room and verified sender"
                    )
                print(json.dumps(claim_invitation_access(config, org, uid, options)))
                return 0
            raw = sys.stdin.buffer.read(32769)
            if len(raw) > 32768:
                raise ValueError("Invitation request is too large")
            print(
                json.dumps(
                    create_invitation(
                        config, org, uid, options, json.loads(raw), now=int(time.time())
                    )
                )
            )
            return 0
        if (
            any(value is None for value in order.values())
            or order["room"].startswith(INVITATION_PREFIX)
            or any(
                (
                    options.request_id,
                    options.personal_room,
                    options.sender_channel,
                    options.sender_id,
                )
            )
        ):
            raise ValueError("Invalid legacy meeting order")
        if options.legacy_scheduled_order:
            legacy_order = _legacy_scheduled_order(config, org, uid, order)
            if legacy_order is None:
                raise ValueError("Legacy scheduled orders are not authorized")
            command, execution = legacy_order
            if options.check_only:
                command.append("--dry-run")
        else:
            if options.check_only:
                raise ValueError(
                    "Check-only requires a configured legacy scheduled writer"
                )
            command = writer_argv(config, org, uid, order)
            execution = {
                "env": {"PATH": "/usr/bin:/bin", "HOME": "/root", "LANG": "C.UTF-8"}
            }
        room = order["room"]
        window = None
        if room.startswith(PREFIX):
            margin = options.opening_minutes
            if margin is None:
                margin = config.get("defaultOpeningMinutes", 10)
            window = plan(
                options.starts_at, options.ends_at, margin, order["ordered_by"]
            )
        elif any(
            value is not None
            for value in (options.starts_at, options.ends_at, options.opening_minutes)
        ):
            raise ValueError("Access windows require a scheduled room")
        reservation = (
            reserve_window(
                config["scheduleDirectory"],
                room,
                window,
                allow_concurrent=config.get("allowConcurrentMeetings", 0),
                check_only=options.check_only,
            )
            if window is not None
            else nullcontext()
        )
        with reservation:
            subprocess.run(  # nosec B603
                command,
                check=True,
                timeout=90,
                cwd="/",
                **execution,
            )
    except ScheduleConflict as conflict:
        suggestion = _suggestion(conflict, margin, timezone.utc)
        print(
            "Meeting window occupied. Next available start: " + suggestion["starts_at"],
            file=sys.stderr,
        )
        return 2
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
