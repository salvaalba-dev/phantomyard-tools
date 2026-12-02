import base64
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Barrier
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from phantommeet import order_delegate, organizer_issuer
from phantommeet.invitation import INVITATION_PATH, prepare, register
from phantommeet.schedule import (
    ScheduleConflict,
    Window,
    next_free_window,
    plan,
    reserve_window,
)
from phantommeet.scheduled_access import application


@pytest.fixture
def org():
    return {
        "departments": [{"id": "projects", "name": "Projects"}, {"id": "marketing"}],
        "roles": [
            {"id": "lead", "department": "projects"},
            {"id": "other", "department": "marketing"},
        ],
        "actors": [{"id": "coordinator", "role": "lead"}],
        "humans": [
            {
                "id": "owner",
                "name": "Morgan",
                "role": "lead",
                "email": "Morgan@example.test",
                "telegram_user_id": 11,
            },
            {
                "id": "colleague",
                "name": "Casey",
                "role": "lead",
                "email": "casey@example.test",
            },
            {
                "id": "external",
                "name": "Taylor",
                "role": "other",
                "email": "taylor@example.test",
                "telegram_user_id": 12,
            },
        ],
        "policies": {"phantommeet": {"convening_roles": ["lead"]}},
    }


def test_defaults_and_aggregated_questions(org):
    principal = {"department": "projects"}
    config = {"defaultTimeZone": "UTC"}
    result = prepare(org, principal, "owner", {"attendees": ["Unknown"]}, config, now=0)
    assert set(result["fields"]) == {"subject", "starts_at", "attendees"}
    result = prepare(
        org,
        principal,
        "owner",
        {
            "purpose": "Project review",
            "starts_at": "2027-01-05T16:00",
            "attendees": ["Casey", "CASEY@example.test"],
        },
        config,
        now=0,
    )
    assert result["subject"] == "Project review"
    assert result["moderator"] == "owner"
    assert result["ends_at"] == "2027-01-05T16:30:00+00:00"
    assert result["opening_minutes"] == 10
    assert result["attendees"] == ["casey@example.test"]


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="requires root-owned Linux records",
)
def test_order_failure_and_retry_keep_one_immutable_invitation(org, tmp_path):
    details = prepare(
        org,
        {"department": "projects"},
        "owner",
        {"subject": "Review", "starts_at": "2027-01-05T16:00Z"},
        {},
        now=0,
    )
    room = "pm-s-invite-retry"
    calls = []

    def write():
        calls.append(True)
        if len(calls) == 1:
            raise OSError("storage unavailable")

    with pytest.raises(OSError):
        register(tmp_path, room, details, "coordinator", "owner", write)
    assert not (tmp_path / room).exists()
    with pytest.raises(ValueError, match="different details"):
        register(
            tmp_path,
            room,
            {**details, "moderator": "colleague"},
            "coordinator",
            "owner",
            write,
        )
    window = register(tmp_path, room, details, "coordinator", "owner", write)
    assert register(tmp_path, room, details, "coordinator", "owner", write) == window
    assert len(calls) == 2


def test_next_slot_keeps_the_full_window_and_uses_touching_boundaries():
    requested = Window(200, 240, "coordinator")
    assert (
        next_free_window(
            requested, [Window(240, 280, "other"), Window(150, 200, "other")]
        )
        == requested
    )
    assert next_free_window(
        requested,
        [Window(260, 300, "other"), Window(210, 230, "other")],
    ) == Window(300, 340, "coordinator")


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="requires root-owned Linux records",
)
def test_concurrent_distinct_rooms_share_the_same_calendar(tmp_path):
    start = Barrier(2)
    calls = []

    def book(persona):
        room = "pm-s-concurrent-" + persona
        start.wait(timeout=5)
        try:
            with reserve_window(tmp_path, room, Window(200, 240, persona)):
                calls.append(room)
            return None
        except ScheduleConflict as exc:
            return exc.next_window.opens

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(book, ("coordinator", "other")))
    assert results.count(240) == 1
    assert results.count(None) == 1
    assert [p.name for p in tmp_path.iterdir()] == calls


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="requires root-owned Linux records",
)
def test_operator_can_allow_concurrent_rooms(tmp_path):
    a = Window(200, 240, "coordinator")
    b = Window(230, 270, "other")
    with reserve_window(tmp_path, "pm-s-first", a, check_only=True):
        pass
    assert not (tmp_path / "pm-s-first").exists()
    with reserve_window(tmp_path, "pm-s-first", a):
        pass
    with (
        pytest.raises(ScheduleConflict),
        reserve_window(tmp_path, "pm-s-second", b, allow_concurrent=0, check_only=True),
    ):
        pytest.fail("explicit zero allowed overlap")
    with reserve_window(tmp_path, "pm-s-second", b, allow_concurrent=1):
        pass
    with (
        pytest.raises(ValueError, match="different window"),
        reserve_window(tmp_path, "pm-s-first", b, allow_concurrent=1),
    ):
        pytest.fail("existing reservation was changed")
    with (
        pytest.raises(ValueError, match="must be 0 or 1"),
        reserve_window(tmp_path, "pm-s-third", b, allow_concurrent=2),
    ):
        pytest.fail("invalid concurrency setting was accepted")


def test_delegate_prepares_draft_and_enforces_current_scope(org, monkeypatch):
    writer = {
        "invitationOrigin": "https://meet.example.test",
        "defaultTimeZone": "UTC",
        "scheduleDirectory": "/srv/windows",
        "writer": [sys.executable],
        "listeners": {"1500": {"persona": "coordinator", "phantomOrgManaged": True}},
        "invitationLanguage": "es",
    }
    inputs = {
        "subject": "Project review",
        "starts_at": "2027-01-05T16:00",
        "duration_minutes": 45,
        "opening_minutes": 20,
        "moderator": "Casey",
    }
    opts = SimpleNamespace(
        request_id="runtime_request_001", sender_channel="telegram", sender_id="11"
    )
    commands = []

    def register(
        directory, room, fields, persona, requester, write, *, allow_concurrent
    ):
        assert directory == "/srv/windows" and requester == "owner"
        assert allow_concurrent == 0
        write()
        return plan(
            fields["starts_at"], fields["ends_at"], fields["opening_minutes"], persona
        )

    monkeypatch.setattr(order_delegate, "register", register)
    monkeypatch.setattr(order_delegate, "_write_order", commands.append)
    result = order_delegate.create_invitation(writer, org, 1500, opts, inputs, now=0)
    assert "--department=projects" in commands[0]
    assert "--requester=owner" in commands[0]
    assert result["email_draft"]["to"] == []
    assert result["email_draft"]["body"].count(result["link"]) == 1
    assert result["moderator"] == "colleague"
    assert result["opens_at"] == "2027-01-05T15:40:00+00:00"
    assert result["ends_at"] == "2027-01-05T16:45:00+00:00"
    assert "/join/pm-s-invite-" in result["link"] and "?" not in result["link"]

    with pytest.raises(PermissionError, match="department"):
        order_delegate.create_invitation(
            writer, org, 1500, opts, {**inputs, "department": "marketing"}, now=0
        )
    with pytest.raises(PermissionError, match="moderator"):
        order_delegate.create_invitation(
            writer, org, 1500, opts, {**inputs, "moderator": "Taylor"}, now=0
        )
    org["policies"]["phantommeet"]["convening_roles"].clear()
    with pytest.raises(PermissionError, match="no longer"):
        order_delegate.create_invitation(writer, org, 1500, opts, inputs, now=0)
    assert len(commands) == 1


def test_delegate_conflict_returns_a_proposal_without_writing(org, monkeypatch):
    writer = {
        "invitationOrigin": "https://meet.example.test",
        "defaultTimeZone": "UTC",
        "scheduleDirectory": "/srv/windows",
        "writer": [sys.executable],
        "listeners": {"1500": {"persona": "coordinator", "phantomOrgManaged": True}},
    }
    inputs = {"subject": "Review", "starts_at": "2027-01-05T16:00Z"}
    opts = SimpleNamespace(
        request_id="runtime_request_001", sender_channel="telegram", sender_id="11"
    )

    def conflict(
        _directory, _room, _details, _persona, _requester, _write, *, allow_concurrent
    ):
        assert allow_concurrent == 0
        raise ScheduleConflict(
            plan("2027-01-05T16:40:00Z", "2027-01-05T17:10:00Z", 10, "coordinator")
        )

    monkeypatch.setattr(order_delegate, "register", conflict)
    monkeypatch.setattr(
        order_delegate, "_write_order", lambda *_: pytest.fail("order written")
    )
    assert order_delegate.create_invitation(writer, org, 1500, opts, inputs, now=0) == {
        "status": "conflict",
        "next_available": {
            "opens_at": "2027-01-05T16:30:00+00:00",
            "starts_at": "2027-01-05T16:40:00+00:00",
            "ends_at": "2027-01-05T17:10:00+00:00",
        },
    }


@pytest.mark.parametrize(
    "fixed, expected", [("project-east", "project-east"), (None, "marketing")]
)
def test_legacy_invitation_uses_catalog_and_current_role(
    org, monkeypatch, fixed, expected
):
    org["policies"]["phantommeet"]["convening_roles"] = []
    writer = {
        "invitationOrigin": "https://meet.example.test",
        "invitationPersonalKeyFile": "/srv/private-key",
        "legacyInvitationCatalog": "/srv/catalog",
        "defaultTimeZone": "UTC",
        "scheduleDirectory": "/srv/windows",
        "writer": [sys.executable],
        "listeners": {
            "1500": {
                "persona": "coordinator",
                "legacyInvitation": {"role": "lead", "department": fixed},
            }
        },
    }

    def register(_directory, _room, fields, persona, _requester, write, **_):
        write()
        return plan(
            fields["starts_at"], fields["ends_at"], fields["opening_minutes"], persona
        )

    commands = []
    monkeypatch.setattr(order_delegate, "register", register)
    monkeypatch.setattr(
        order_delegate,
        "_read_operator_file",
        lambda _: '{"departments":{"projects":{},"marketing":{},"project-east":{}}}',
    )
    monkeypatch.setattr(order_delegate, "personal_url", lambda *_: "private")
    monkeypatch.setattr(order_delegate, "_write_order", commands.append)
    options = SimpleNamespace(
        request_id="runtime_request_001", sender_channel="telegram", sender_id="11"
    )
    fields = {
        "subject": "Review",
        "starts_at": "2027-01-05T16:00Z",
        "department": expected,
    }
    created = order_delegate.create_invitation(
        writer, org, 1500, options, fields, now=0
    )
    assert created["department"] == expected
    assert f"--department={expected}" in commands[0]
    if fixed:
        with pytest.raises(PermissionError, match="department"):
            order_delegate.create_invitation(
                writer, org, 1500, options, {**fields, "department": "marketing"}, now=0
            )
    org["actors"][0]["role"] = "other"
    with pytest.raises(PermissionError, match="role"):
        order_delegate.create_invitation(writer, org, 1500, options, fields, now=0)
    assert len(commands) == 1


def test_same_url_uses_authenticated_moderator_only_inside_window(
    org, monkeypatch, tmp_path
):
    room = "pm-s-invite-example"
    key = tmp_path / "key"
    key.write_bytes(b"x" * 32)
    issuer = {
        "host": "meet.example.test",
        "issuer": "test",
        "keyFile": str(key),
        "orgFile": "/srv/org.yaml",
        "scheduleDirectory": "/srv/windows",
        "invitationWebUid": 1500,
        "listeners": {},
    }
    window = Window(100, 400, "coordinator")
    record = {
        "moderator": "colleague",
        "requester": "owner",
        "persona": "coordinator",
        "department": "projects",
    }
    monkeypatch.setattr(organizer_issuer, "invitation_record", lambda *_: "record")
    monkeypatch.setattr(
        organizer_issuer,
        "_read_operator_file",
        lambda file: json.dumps(record) if file == "record" else yaml.safe_dump(org),
    )
    monkeypatch.setattr(organizer_issuer, "read_window", lambda *_: window)
    with pytest.raises(ValueError, match="gateway"):
        organizer_issuer.invitation_link(
            issuer,
            {"room": room, "email": "casey@example.test"},
            (10, 1600, 0),
            clock=lambda: 100,
        )

    issued = []
    now = 100

    def issue(path, requested, email):
        assert requested == room
        try:
            url = organizer_issuer.invitation_link(
                issuer,
                {"room": requested, "email": email},
                (10, 1500, 0),
                clock=lambda: now,
            )
        except ValueError:
            return None
        issued.append(url)
        return url

    app = application(
        {
            "jitsiHost": issuer["host"],
            "scheduleDirectory": str(tmp_path),
            "invitationIssuerSocket": str(tmp_path / "issuer.sock"),
        },
        clock=lambda: now,
        lookup=lambda *_: window,
        issue=issue,
    )

    def request(method="GET", **environ):
        replies = []
        app(
            {
                "REQUEST_METHOD": method,
                "PATH_INFO": INVITATION_PATH + "/" + room,
                **environ,
            },
            lambda status, headers: replies.append((status, dict(headers))),
        )
        return replies[0]

    guest = f"https://{issuer['host']}/{room}"
    assert request(HTTP_REMOTE_USER="casey@example.test")[1]["Location"] == guest
    assert request(REMOTE_USER="morgan@example.test")[1]["Location"] == guest
    assert request("HEAD", REMOTE_USER="casey@example.test")[1]["Location"] == guest
    status, headers = request(REMOTE_USER="CASEY@example.test")
    assert status.startswith("303") and headers["Cache-Control"] == "no-store"
    encoded = parse_qs(urlsplit(headers["Location"]).query)["jwt"][0].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    assert claims["room"] == room and claims["exp"] == 400
    assert claims["context"]["user"]["moderator"] is True
    assert len(issued) == 1
    now = 99
    assert request(REMOTE_USER="casey@example.test")[0].startswith("403")
    now = 400
    assert request(REMOTE_USER="casey@example.test")[0].startswith("410")
    assert len(issued) == 1
    now = 100
    updated = deepcopy(org["humans"][1])
    updated["role"] = "other"
    org["humans"][1] = updated
    assert request(REMOTE_USER="casey@example.test")[1]["Location"] == guest
