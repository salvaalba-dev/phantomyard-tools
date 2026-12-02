"""Structured, draft-only convocations with one scheduled access URL."""

import hashlib
import json
import re
import tempfile
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .request_defaults import _rows, _text
from .schedule import ACCESS_PATH, PREFIX, _record_path, plan, reserve_window

INVITATION_PREFIX = PREFIX + "invite-"
INVITATION_PATH = ACCESS_PATH + "/join"
ADDRESS = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)
FIELDS = {
    "subject": {"type": "string", "default_from": "purpose"},
    "purpose": {
        "type": "string",
        "description": "Meeting purpose if no subject is supplied",
    },
    "starts_at": {
        "type": "string",
        "required": True,
        "format": "ISO 8601 date and time",
    },
    "time_zone": {
        "type": "string",
        "format": "IANA",
        "default_from": "requester or organization",
    },
    "duration_minutes": {
        "type": "integer",
        "default": 30,
        "minimum": 1,
        "maximum": 1440,
    },
    "ends_at": {"type": "string", "default_from": "starts_at plus duration_minutes"},
    "moderator": {"type": "string", "default_from": "verified requester"},
    "attendees": {"type": "array", "items": "name, ID or email", "default": []},
    "opening_minutes": {
        "type": "integer",
        "default": 10,
        "minimum": 0,
        "maximum": 1440,
    },
    "department": {"type": "string", "default_from": "authorized persona department"},
    "notes": {"type": "string", "default": ""},
}


def mailbox(value):
    return (
        value.casefold()
        if isinstance(value, str) and ADDRESS.fullmatch(value)
        else None
    )


def _named(people, value):
    value = value.removeprefix("@").casefold()
    return [
        row
        for row in people
        if any(
            isinstance(field, str) and field.casefold() == value
            for field in (row["id"], row.get("name"), row.get("email"))
        )
    ]


def _when(value, zone):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d)?(?:Z|[+-]\d\d:\d\d)?", value
    ):
        raise ValueError("A local date and time or an RFC 3339 timestamp is required")
    date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if date.tzinfo is not None:
        return date.astimezone(zone) if zone else date
    if zone is None:
        raise ValueError("A time zone is required")
    first, second = (date.replace(tzinfo=zone, fold=fold) for fold in (0, 1))
    if first.utcoffset() != second.utcoffset():
        raise ValueError("Use an explicit offset for a daylight-saving transition")
    return first


def prepare(org, principal, requester, values, config, *, now):
    """Resolve all missing inputs together before the caller writes an order."""
    if not isinstance(values, dict) or values.keys() - FIELDS.keys():
        raise ValueError("Unknown invitation fields")
    issues = {}
    departments = {d["id"]: d for d in _rows(org, "departments")}
    department = principal["department"]
    if values.get("department") is not None:
        choice = _text(values["department"], "department").casefold()
        names = {
            department.casefold(),
            departments[department].get("name", "").casefold(),
        }
        if choice not in names:
            raise PermissionError("This persona cannot convene in that department")

    subject = _text(values.get("subject") or values.get("purpose") or "", "subject")
    if not subject:
        issues["subject"] = "Provide an identifiable subject or purpose."
    zone_name = values.get("time_zone", config.get("defaultTimeZone"))
    try:
        zone = (
            timezone.utc
            if zone_name == "UTC"
            else ZoneInfo(zone_name)
            if zone_name
            else None
        )
    except (ZoneInfoNotFoundError, TypeError, ValueError):
        issues["time_zone"] = "Provide a valid IANA time zone."
        zone = None
    starts = ends = None
    try:
        starts = _when(values.get("starts_at"), zone)
    except (ValueError, OverflowError) as exc:
        issues["starts_at"] = str(exc)
    duration = values.get("duration_minutes", FIELDS["duration_minutes"]["default"])
    if type(duration) is not int or not 1 <= duration <= 1440:
        issues["duration_minutes"] = "Use a whole number between 1 and 1440."
    elif starts:
        try:
            ends = (
                _when(values["ends_at"], zone or starts.tzinfo)
                if values.get("ends_at") is not None
                else (
                    starts.astimezone(timezone.utc) + timedelta(minutes=duration)
                ).astimezone(starts.tzinfo)
            )
            seconds = (
                ends.astimezone(timezone.utc) - starts.astimezone(timezone.utc)
            ).total_seconds()
            if (
                not 0 < seconds <= 86400
                or ("duration_minutes" in values and seconds != duration * 60)
                or ends.timestamp() <= now
            ):
                raise ValueError("Provide a consistent end time in the future.")
        except (ValueError, OverflowError) as exc:
            issues["ends_at"] = str(exc)
    opening = values.get(
        "opening_minutes",
        config.get("defaultOpeningMinutes", FIELDS["opening_minutes"]["default"]),
    )
    if type(opening) is not int or not 0 <= opening <= 1440:
        issues["opening_minutes"] = "Use a whole number between 0 and 1440."

    humans = _rows(org, "humans")
    selected = values.get("moderator")
    if selected is None:
        moderators = [h for h in humans if h["id"] == requester]
    else:
        moderators = _named(humans, _text(selected, "moderator"))
    moderator = moderators[0] if len(moderators) == 1 else None
    email = mailbox(moderator.get("email")) if moderator else None
    personal = bool(config.get("invitationPersonalKeyFile"))
    if personal and not moderator:
        issues["moderator"] = "Provide a unique PhantomOrg moderator."
    elif not personal and (
        not email or len([h for h in humans if mailbox(h.get("email")) == email]) != 1
    ):
        issues["moderator"] = (
            "Provide a moderator with a unique verified email identity."
        )
    elif moderator["id"] != requester:
        roles = {row["id"]: row for row in _rows(org, "roles")}
        if roles.get(moderator.get("role"), {}).get("department") != department:
            raise PermissionError("The designated moderator is outside this department")

    attendees, unresolved = [], []
    supplied = values.get("attendees", [])
    if not isinstance(supplied, list) or len(supplied) > 100:
        issues["attendees"] = "Provide a list of up to 100 names or email addresses."
    else:
        people = humans + _rows(org, "actors")
        for item in supplied:
            label = _text(item, "attendee")
            address = mailbox(label)
            matches = _named(people, label) if not address else []
            if len(matches) == 1:
                address = mailbox(matches[0].get("email"))
            if not address:
                unresolved.append(label)
            elif address not in attendees:
                attendees.append(address)
        if unresolved:
            issues["attendees"] = {"provide_email_for": unresolved}
    notes = values.get("notes", "")
    if not isinstance(notes, str) or len(notes) > 4000:
        issues["notes"] = "Provide up to 4000 characters of notes."
    else:
        notes = "\n".join(_text(line, "notes") for line in notes.split("\n")).strip()
    if issues:
        return {"status": "needs_input", "fields": issues}
    return {
        "subject": subject,
        "moderator": moderator["id"],
        "moderator_name": _text(
            moderator.get("name") or moderator["id"], "moderator name"
        ),
        "attendees": attendees,
        "department": department,
        "starts_at": starts.isoformat(timespec="seconds"),
        "ends_at": ends.isoformat(timespec="seconds"),
        "duration_minutes": seconds / 60,
        "time_zone": zone_name or str(starts.tzinfo),
        "opening_minutes": opening,
        "notes": notes,
    }


def draft(details, room, origin, window, language):
    link = f"{origin}{INVITATION_PATH}/{room}"
    starts = datetime.fromisoformat(details["starts_at"])
    opens = datetime.fromtimestamp(window.opens, starts.tzinfo)
    if "/" in details["time_zone"]:
        opens = opens.astimezone(ZoneInfo(details["time_zone"]))
    opens = opens.isoformat()
    labels = (
        ("Inicio", "Fin", "Apertura", "Zona horaria", "Moderador", "Enlace")
        if language == "es"
        else ("Starts", "Ends", "Opens", "Time zone", "Moderator", "Meeting link")
    )
    body = "\n".join(
        f"{label}: {value}"
        for label, value in zip(
            labels,
            (
                details["starts_at"],
                details["ends_at"],
                opens,
                details["time_zone"],
                details["moderator_name"],
                link,
            ),
        )
    )
    if details["notes"]:
        body += "\n\n" + details["notes"]
    return {
        **details,
        "status": "created",
        "room": room,
        "opens_at": opens,
        "link": link,
        "email_draft": {
            "to": details["attendees"],
            "subject": details["subject"],
            "body": body,
        },
    }


def invitation_record(directory, room):
    if not room.startswith(INVITATION_PREFIX):
        raise ValueError("Expected a single-link invitation room")
    file = _record_path(directory, room)
    return file.with_name(f".{room}.invitation.json")


def register(
    directory, room, details, persona, requester, write_order, *, allow_concurrent=0
):
    """Pin the confirmed inputs before calling the existing idempotent order writer."""
    import fcntl
    import os

    file = invitation_record(directory, room)
    window = plan(
        details["starts_at"], details["ends_at"], details["opening_minutes"], persona
    )
    payload = json.dumps(details, sort_keys=True).encode()
    record = {
        "moderator": details["moderator"],
        "requester": requester,
        "persona": persona,
        "department": details["department"],
        "digest": hashlib.sha256(payload).hexdigest(),
    }
    fd = os.open(
        file.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(fd, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pinned = file.exists()
        if pinned and json.loads(file.read_text(encoding="utf-8")) != record:
            raise ValueError("Request ID has already been used with different details")
        with reserve_window(
            directory, room, window, allow_concurrent=allow_concurrent
        ) as existing:
            if existing:
                if not pinned:
                    raise ValueError("An existing invitation has no request record")
                return window
            if not pinned:
                with tempfile.NamedTemporaryFile(
                    dir=file.parent, prefix=".invitation-"
                ) as staged:
                    staged.write(json.dumps(record).encode())
                    staged.flush()
                    os.fsync(staged.fileno())
                    os.link(staged.name, file)
            write_order()
    return window
