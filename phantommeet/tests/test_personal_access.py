import json
import os
from io import BytesIO
from pathlib import Path
from urllib.parse import urlencode

import pytest
import yaml

from phantommeet.invitation import INVITATION_PATH, invitation_record
from phantommeet.organizer_issuer import native_invitation, personal_invitation_link
from phantommeet.personal_access import PERSONAL_PATH, personal_token
from phantommeet.schedule import Window, publish_window
from phantommeet.scheduled_access import application

pytestmark = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="requires root-owned Linux records",
)

HOST = "meet.example.test"
ORIGIN = "https://" + HOST
ROOM = "pm-s-invite-personal-example"
UID = 1500


@pytest.fixture
def operator(tmp_path):
    org = {
        "departments": [{"id": "projects"}],
        "roles": [{"id": "lead", "department": "projects"}],
        "actors": [{"id": "coordinator", "role": "lead"}],
        "humans": [{"id": "requester", "role": "lead", "telegram_user_id": 11}],
        "policies": {"phantommeet": {"convening_roles": ["lead"]}},
    }
    org_file = tmp_path / "org.yaml"
    org_file.write_text(yaml.safe_dump(org))
    key = tmp_path / "personal.key"
    key.write_bytes(b"x" * 32)
    key.chmod(0o600)
    jitsi = tmp_path / "jitsi.key"
    jitsi.write_bytes(b"y" * 32)
    writer_file = tmp_path / "writer.json"
    issued = tmp_path / "issued"
    issued.mkdir()
    common = {
        "orgFile": str(org_file),
        "scheduleDirectory": str(tmp_path),
        "invitationPersonalKeyFile": str(key),
    }
    writer_file.write_text(
        json.dumps(
            {
                **common,
                "invitationOrigin": ORIGIN,
                "defaultTimeZone": "UTC",
                "writer": ["/usr/bin/true"],
                "listeners": {
                    str(UID): {"persona": "coordinator", "phantomOrgManaged": True}
                },
            }
        )
    )
    config = {
        **common,
        "host": HOST,
        "issuer": "test",
        "keyFile": str(jitsi),
        "invitationWriterFile": str(writer_file),
        "issuedRoomsDirectory": str(issued),
        "invitationWebUid": 1600,
        "listeners": {str(UID): {"persona": "coordinator", "account": "service-a"}},
    }
    return config


def test_native_response_keeps_personal_access_out_of_email_draft(operator):
    evidence = {
        "persona": "coordinator",
        "channel": "telegram",
        "sender": "11",
        "sent_at": 100,
        "request_id": "native-request-01",
        "fields": {"subject": "Review", "starts_at": "2027-01-05T16:00"},
    }
    with pytest.raises(PermissionError, match="listener"):
        native_invitation(
            operator, evidence, (81, UID, 0), get_pid=lambda _: 80, clock=lambda: 100
        )
    result = native_invitation(
        operator, evidence, (80, UID, 0), get_pid=lambda _: 80, clock=lambda: 100
    )
    assert result["moderator"] == "requester"
    private = result["moderator_access"]["private_link"]
    assert private.startswith(ORIGIN + PERSONAL_PATH + "/") and "#" in private
    assert result["email_draft"]["body"].count(result["link"]) == 1
    assert private not in json.dumps(result["email_draft"])


def test_personal_link_opens_once_and_can_rejoin_from_same_browser(operator):
    directory = operator["scheduleDirectory"]
    window = Window(100, 400, "coordinator")
    publish_window(directory, ROOM, window)
    invitation_record(directory, ROOM).write_text(
        json.dumps(
            {
                "moderator": "requester",
                "requester": "requester",
                "persona": "coordinator",
                "department": "projects",
            }
        )
    )
    now = 99
    token = personal_token(operator, ROOM, "requester")

    def issue(path, room, value, kind):
        try:
            return personal_invitation_link(
                operator,
                {"room": room, "token": value, "kind": kind},
                (80, 1600, 0),
                clock=lambda: now,
            )
        except ValueError:
            return None

    app = application(
        {
            "jitsiHost": HOST,
            "scheduleDirectory": directory,
            "invitationIssuerSocket": directory + "/unused.sock",
            "invitationPersonalOrigin": ORIGIN,
        },
        clock=lambda: now,
        issue_personal=issue,
    )

    def request(path, data=None, origin=ORIGIN, cookie=""):
        body = urlencode(data).encode() if data else b""
        result = []
        page = app(
            {
                "REQUEST_METHOD": "POST" if data else "GET",
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(body)),
                "CONTENT_TYPE": "application/x-www-form-urlencoded",
                "wsgi.input": BytesIO(body),
                "HTTP_ORIGIN": origin,
                "HTTP_COOKIE": cookie,
            },
            lambda status, headers: result.append((status, dict(headers))),
        )
        return *result[0], b"".join(page)

    personal = PERSONAL_PATH + "/" + ROOM
    assert request(personal, {"token": token})[0].startswith("403")
    now = 100
    assert request(INVITATION_PATH + "/" + ROOM)[1]["Location"] == f"{ORIGIN}/{ROOM}"
    status, _, page = request(personal)
    assert (
        status.startswith("200") and b".submit()" in page and token.encode() not in page
    )
    assert request(personal, {"token": token}, origin="https://elsewhere.test")[
        0
    ].startswith("403")
    status, headers, _ = request(personal, {"token": token}, origin="null")
    assert status.startswith("303") and "?jwt=" in headers["Location"]
    assert (
        Path(operator["issuedRoomsDirectory"]) / ("." + ROOM + ".redeemed")
    ).is_file()
    assert not (Path(directory) / ("." + ROOM + ".redeemed")).exists()
    cookie, flags = headers["Set-Cookie"].split(";", 1)
    assert "HttpOnly" in flags
    rejected, _, error_page = request(personal, {"token": token})
    assert rejected.startswith("403")
    assert b"personal access could not be verified" in error_page
    assert request(personal, cookie=cookie)[0].startswith("303")
    now = 400
    assert request(personal, cookie=cookie)[0].startswith("410")
