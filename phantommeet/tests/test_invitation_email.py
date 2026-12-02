import os
from io import BytesIO
from urllib.parse import urlencode, urlsplit

import pytest

from phantommeet.invitation import INVITATION_PATH
from phantommeet.invitation_email import VERIFY_PATH, EmailVerification
from phantommeet.schedule import Window
from phantommeet.scheduled_access import application

pytestmark = pytest.mark.skipif(
    not hasattr(os, "getuid"), reason="requires POSIX permissions"
)

HOST = "meet.example.test"
ORIGIN = "https://" + HOST
ROOM = "pm-s-invite-first"
OTHER_ROOM = "pm-s-invite-second"
EMAIL = "moderator@example.test"


def test_email_authenticates_only_one_room_without_sending_invitations(tmp_path):
    sent = []
    signed = []
    now = 100

    def deliver(sender, recipient, link, language):
        assert sender == "phantommeet@example.test"
        assert language == "es"
        sent.append((recipient, link))

    def issue(socket, room, email):
        signed.append((room, email))
        return f"{ORIGIN}/{room}?jwt=synthetic.signed.token"

    app = application(
        {
            "jitsiHost": HOST,
            "scheduleDirectory": str(tmp_path),
            "language": "es",
            "invitationIssuerSocket": str(tmp_path / "issuer.sock"),
            "invitationEmailVerification": {
                "origin": ORIGIN,
                "directory": str(tmp_path),
                "from": "phantommeet@example.test",
            },
        },
        clock=lambda: now,
        lookup=lambda *_: Window(100, 1600, "coordinator"),
        email_allowed=lambda _, room, email: room == ROOM and email == EMAIL,
        issue=issue,
        verification_factory=lambda *args: EmailVerification(*args, deliver=deliver),
    )

    def request(path, data=None, origin=ORIGIN, cookie="", **extra):
        body = urlencode(data).encode() if data is not None else b""
        response = []
        output = app(
            {
                "REQUEST_METHOD": "POST" if data is not None else "GET",
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(body)),
                "CONTENT_TYPE": "application/x-www-form-urlencoded",
                "wsgi.input": BytesIO(body),
                "HTTP_ORIGIN": origin,
                "HTTP_COOKIE": cookie,
                **extra,
            },
            lambda status, headers: response.append((status, dict(headers))),
        )
        return *response[0], b"".join(output)

    join = INVITATION_PATH + "/" + ROOM
    verify = VERIFY_PATH + "/" + ROOM
    now = 99
    assert request(verify, {"email": EMAIL})[0].startswith("403")
    now = 100
    assert request(join, REMOTE_USER=EMAIL)[0].startswith("200")
    assert signed == []
    assert request(verify, {"email": EMAIL}, origin="https://other.example.test")[
        0
    ].startswith("403")
    ordinary = request(verify, {"email": "visitor@example.test"})
    assert not sent
    assert request(verify, {"email": EMAIL}) == ordinary
    assert request(verify, {"email": EMAIL}) == ordinary
    assert len(sent) == 1 and sent[0][0] == EMAIL
    one_time = urlsplit(sent[0][1])
    assert (
        one_time.path == verify and not one_time.query and len(one_time.fragment) == 43
    )
    status, headers, page = request(verify)
    assert status.startswith("200") and b"hidden" in page
    assert "sha256-" in headers["Content-Security-Policy"]
    assert one_time.fragment.encode() not in page
    assert request(VERIFY_PATH + "/" + OTHER_ROOM, {"code": one_time.fragment})[
        0
    ].startswith("403")
    status, headers, _ = request(verify, {"code": one_time.fragment})
    assert status.startswith("303") and headers["Location"] == join
    cookie, flags = headers["Set-Cookie"].split(";", 1)
    assert "Secure" in flags and "HttpOnly" in flags
    assert request(verify, {"code": one_time.fragment})[0].startswith("403")
    assert request(join, cookie=cookie)[1]["Location"].endswith(
        "jwt=synthetic.signed.token"
    )
    assert request(INVITATION_PATH + "/" + OTHER_ROOM, cookie=cookie)[0].startswith(
        "200"
    )
    assert signed == [(ROOM, EMAIL)]
    now = 1600
    assert request(join, cookie=cookie)[0].startswith("410")


def test_unused_email_link_expires(tmp_path):
    sent = []
    verification = EmailVerification(
        tmp_path,
        "phantommeet@example.test",
        ORIGIN,
        "en",
        deliver=lambda _, __, link, ___: sent.append(link),
    )
    verification.start(ROOM, EMAIL, 100, 1000)
    token = urlsplit(sent[0]).fragment
    assert verification.redeem(ROOM, token, 700, 1000) is None
