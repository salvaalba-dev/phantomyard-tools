"""Systemd socket issuer for authenticated PhantomMeet organizer links."""

import argparse
import hmac
import http.server
import json
import os
import re
import socket
import stat
import struct
import subprocess  # nosec B404
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import yaml

from .invitation import INVITATION_PREFIX, invitation_record, mailbox
from .order_delegate import (
    _read_operator_file,
    claim_invitation_access,
    create_invitation,
    legacy_invitation_scope,
)
from .org_routes import conveners
from .organizer_link import HOST, ROOM, organizer_link, sign_moderator
from .personal_access import PERSONAL_PREFIX, TOKEN, consume, personal_token
from .request_defaults import _rows
from .schedule import PREFIX, read_window

ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,62}")
PERSONA = re.compile(r"[a-z0-9_-]{1,48}")
INVITATION_SLOTS = threading.BoundedSemaphore(4)


def native_routes(config):
    endpoint = HOST.fullmatch(config["host"])
    if not endpoint or (
        endpoint["port"]
        and (endpoint["port"] == "443" or int(endpoint["port"]) > 65535)
    ):
        raise ValueError("Expected a canonical HTTPS Jitsi endpoint")
    listeners = config["listeners"]
    if not isinstance(listeners, dict) or not 1 <= len(listeners) <= 32:
        raise ValueError("Expected between 1 and 32 organizer listeners")
    routes = []
    accounts, personas = set(), set()
    for uid, principal in listeners.items():
        account, persona = principal["account"], principal["persona"]
        if (
            not re.fullmatch(r"[1-9][0-9]{0,9}", uid)
            or int(uid) >= 2**32 - 1
            or not ACCOUNT.fullmatch(account)
            or not PERSONA.fullmatch(persona)
            or account in accounts
            or persona in personas
        ):
            raise ValueError("Invalid or duplicate organizer listener")
        accounts.add(account)
        personas.add(persona)
        routes.append(
            {"uid": int(uid), "persona": persona, "origin": f"https://{config['host']}"}
        )
    return routes


def record_issued_room(directory, room):
    path = Path(directory)
    info = path.lstat()
    if (
        not path.is_absolute()
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
    ):
        raise ValueError("Expected an operator-owned issued rooms directory")
    marker = path / room
    try:
        fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        info = marker.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Invalid issued room marker") from None
    else:
        os.close(fd)


def listener_pid(account):
    if not ACCOUNT.fullmatch(account):
        raise ValueError("Invalid issuer account")
    # Both the executable and the queried unit are fixed. The account is validated above.
    return int(
        subprocess.check_output(  # nosec B603
            [
                "/usr/bin/systemctl",
                "--user",
                f"--machine={account}@",
                "show",
                "phantombot.service",
                "--property=MainPID",
                "--value",
            ],
            timeout=1.5,
        )
    )


def proof_link(
    config, body, peer, *, get_pid=listener_pid, run=subprocess.check_output
):
    pid, uid, _gid = peer
    principal = config["listeners"].get(str(uid))
    if not principal or pid <= 1 or pid != get_pid(principal["account"]):
        raise ValueError("Unrecognized listener process")
    if set(body) != {"room", "persona", "channel", "sender", "sent_at"}:
        raise ValueError("Invalid native organizer request")
    room, persona, channel, sender, sent_at = (
        body["room"],
        body["persona"],
        body["channel"],
        body["sender"],
        body["sent_at"],
    )
    now = int(time.time())
    if (
        persona != principal["persona"]
        or channel not in {"telegram", "nostr"}
        or not isinstance(sender, str)
        or not isinstance(room, str)
        or not ROOM.fullmatch(room)
        or room.startswith(INVITATION_PREFIX)
        or type(sent_at) is not int
        or abs(now - sent_at) > 60
    ):
        raise ValueError("Invalid native organizer identity")
    lookup = config["orderLookup"]
    if not isinstance(lookup, list) or not lookup or not Path(lookup[0]).is_absolute():
        raise ValueError("An absolute verified order lookup is required")
    order = json.loads(run([*lookup, room], timeout=2.5, stderr=subprocess.DEVNULL))
    if order["room"] != room or order["ordered_by"] != persona:
        raise ValueError("Room order does not match the receiving persona")
    org = yaml.safe_load(Path(config["orgFile"]).read_text(encoding="utf-8"))
    requester = order["requester"]
    organizer_ids = [
        human["id"]
        for human in org["humans"]
        if isinstance(human.get("id"), str)
        and isinstance(requester, str)
        and human["id"].casefold() == requester.casefold()
    ]
    if len(organizer_ids) != 1:
        raise ValueError("Room order must identify exactly one PhantomOrg organizer")
    closes = None
    if room.startswith(PREFIX):
        window = read_window(config["scheduleDirectory"], room)
        now = int(time.time())
        if window.persona != persona or not window.contains(now):
            raise ValueError("Meeting access is outside the authorized window")
        closes = window.closes
    key = Path(config["keyFile"]).read_bytes().strip()
    link = organizer_link(
        org,
        {
            "room": room,
            "organizer": organizer_ids[0],
            "sender_channel": channel,
            "sender_id": sender,
        },
        host=config["host"],
        issuer=config["issuer"],
        key=key,
        now=now,
        closes=closes,
    )
    if "issuedRoomsDirectory" in config:
        record_issued_room(config["issuedRoomsDirectory"], room)
    return link


def _browser_peer(config, body, peer, fields):
    pid, uid, _gid = peer
    gateway = config.get("invitationWebUid")
    if (
        pid <= 1
        or type(gateway) is not int
        or gateway <= 0
        or gateway != uid
        or str(gateway) in config["listeners"]
        or set(body) != fields
    ):
        raise ValueError("Unrecognized invitation gateway")


def _browser_order(config, room, clock):
    directory = config["scheduleDirectory"]
    record = json.loads(_read_operator_file(invitation_record(directory, room)))
    window = read_window(directory, room)
    now = int(clock())
    if not window.contains(now) or window.persona != record["persona"]:
        raise ValueError("Meeting access is outside the authorized window")
    org = yaml.safe_load(_read_operator_file(Path(config["orgFile"])))
    current = conveners(org).get(window.persona)
    department = record["department"]
    scope = (current[0],) if current else ()
    if not scope and config.get("invitationWriterFile"):
        writer = json.loads(_read_operator_file(Path(config["invitationWriterFile"])))
        if (
            writer["orgFile"] != config["orgFile"]
            or writer["scheduleDirectory"] != directory
        ):
            raise ValueError("Mismatched invitation authority")
        principal = next(
            (p for p in writer["listeners"].values() if p["persona"] == window.persona),
            {},
        )
        scope, _ = legacy_invitation_scope(writer, org, principal)
    if department not in scope:
        raise ValueError("The invitation is no longer in scope")
    matches = [h for h in _rows(org, "humans") if h["id"] == record["moderator"]]
    if len(matches) != 1:
        raise ValueError("This meeting has no verified moderator")
    if record["moderator"] != record["requester"]:
        roles = {row["id"]: row for row in _rows(org, "roles")}
        if roles.get(matches[0].get("role"), {}).get("department") != department:
            raise ValueError("The moderator is no longer in scope")
    return org, record, window, now


def _browser_moderator(config, body, peer, clock):
    _browser_peer(config, body, peer, {"room", "email"})
    room, email = body["room"], mailbox(body["email"])
    if not isinstance(room, str) or room.startswith(PERSONAL_PREFIX) or not email:
        raise ValueError("Invalid email verification room or identity")
    org, record, window, now = _browser_order(config, room, clock)
    matches = [h for h in _rows(org, "humans") if mailbox(h.get("email")) == email]
    if len(matches) != 1 or matches[0]["id"] != record["moderator"]:
        raise ValueError("Browser identity is not this meeting's moderator")
    return org, record, window, now


def invitation_email_allowed(config, body, peer, *, clock=time.time):
    _browser_moderator(config, body, peer, clock)
    return True


def invitation_link(config, body, peer, *, clock=time.time):
    org, record, window, now = _browser_moderator(config, body, peer, clock)
    room, email = body["room"], mailbox(body["email"])
    result = organizer_link(
        org,
        {
            "room": room,
            "organizer": record["moderator"],
            "sender_channel": "email",
            "sender_id": email,
        },
        host=config["host"],
        issuer=config["issuer"],
        key=Path(config["keyFile"]).read_bytes().strip(),
        now=now,
        closes=window.closes,
    )
    if "issuedRoomsDirectory" in config:
        record_issued_room(config["issuedRoomsDirectory"], room)
    return result


def personal_invitation_link(config, body, peer, *, clock=time.time):
    _browser_peer(config, body, peer, {"room", "token", "kind"})
    room, token, kind = body["room"], body["token"], body["kind"]
    if (
        not isinstance(room, str)
        or not room.startswith(PERSONAL_PREFIX)
        or not isinstance(token, str)
        or not TOKEN.fullmatch(token)
        or kind not in ("link", "session")
    ):
        raise ValueError("Invalid personal access")
    _, record, window, now = _browser_order(config, room, clock)
    moderator = record["moderator"]
    if not hmac.compare_digest(token, personal_token(config, room, moderator, kind)):
        raise ValueError("Invalid personal access")
    link = sign_moderator(
        room,
        moderator,
        host=config["host"],
        issuer=config["issuer"],
        key=Path(config["keyFile"]).read_bytes().strip(),
        now=now,
        closes=window.closes,
    )
    if kind == "link":
        consume(config["issuedRoomsDirectory"], room)
    if "issuedRoomsDirectory" in config:
        record_issued_room(config["issuedRoomsDirectory"], room)
    return {"link": link, "session": personal_token(config, room, moderator, "session")}


def native_invitation(config, body, peer, *, get_pid=listener_pid, clock=time.time):
    """Only the native listener can assert the sender for a private response."""
    pid, uid, _gid = peer
    principal = config["listeners"].get(str(uid))
    if not principal or pid <= 1 or pid != get_pid(principal["account"]):
        raise PermissionError("Unrecognized invitation listener")
    now = int(clock())
    base = {"persona", "channel", "sender", "sent_at"}
    creation = set(body) == base | {"request_id", "fields"}
    if (
        (not creation and set(body) != base | {"room"})
        or body["persona"] != principal["persona"]
        or body["channel"] not in ("telegram", "nostr")
        or type(body["sent_at"]) is not int
        or abs(now - body["sent_at"]) > 60
    ):
        raise ValueError("Invalid native invitation evidence")
    writer = json.loads(_read_operator_file(Path(config["invitationWriterFile"])))
    if (
        writer.get("invitationPersonalKeyFile")
        != config.get("invitationPersonalKeyFile")
        or not writer.get("invitationPersonalKeyFile")
        or writer["orgFile"] != config["orgFile"]
        or writer["scheduleDirectory"] != config["scheduleDirectory"]
        or writer["listeners"][str(uid)]["persona"] != principal["persona"]
    ):
        raise PermissionError("Mismatched invitation authority")
    org = yaml.safe_load(_read_operator_file(Path(writer["orgFile"])))
    options = SimpleNamespace(
        sender_id=body["sender"],
        sender_channel=body["channel"],
        request_id=body.get("request_id"),
        personal_room=body.get("room"),
    )
    if creation:
        if not INVITATION_SLOTS.acquire(blocking=False):
            raise ValueError("The invitation writer is busy")
        try:
            return create_invitation(writer, org, uid, options, body["fields"], now=now)
        finally:
            INVITATION_SLOTS.release()
    return claim_invitation_access(writer, org, uid, options)


class IssuerHandler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(4)
        super().setup()

    def log_message(self, _format, *_args):
        pass

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            handlers = {
                "/organizer-link": proof_link,
                "/invitation-link": invitation_link,
                "/invitation-email": invitation_email_allowed,
                "/invitation-personal": personal_invitation_link,
                "/invitation-request": native_invitation,
            }
            maximum = 32768 if self.path == "/invitation-request" else 2048
            if self.path not in handlers or not 1 <= length <= maximum:
                raise ValueError("Invalid organizer request")
            peer = struct.unpack(
                "3i",
                self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
            )
            link = handlers[self.path](
                self.server.config, json.loads(self.rfile.read(length)), peer
            )
            body = json.dumps(
                link if isinstance(link, dict) else {"link": link}
            ).encode()
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            OSError,
            subprocess.SubprocessError,
            yaml.YAMLError,
        ):
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--render-routes", action="store_true")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8"))
    routes = native_routes(config)
    if args.render_routes:
        print(json.dumps(routes))
        return

    import pwd

    if (
        os.environ.get("LISTEN_PID") != str(os.getpid())
        or os.environ.get("LISTEN_FDS") != "1"
    ):
        raise SystemExit("Expected a systemd-activated organizer socket")
    if os.getuid() != 0:
        raise SystemExit("Expected the system organizer issuer")
    for uid, principal in config["listeners"].items():
        if int(uid) <= 0 or int(uid) != pwd.getpwnam(principal["account"]).pw_uid:
            raise SystemExit("Invalid organizer issuer account mapping")
    with http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), IssuerHandler, bind_and_activate=False
    ) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=3)
        if server.socket.family != socket.AF_UNIX or not server.socket.getsockopt(
            socket.SOL_SOCKET, socket.SO_ACCEPTCONN
        ):
            raise SystemExit("Expected a listening Unix socket")
        # HTTPServer normally expects an IP tuple. Logging is disabled, but
        # BaseHTTPRequestHandler still constructs the request address.
        server.server_name, server.server_port = "localhost", 0
        server.config = config
        server.serve_forever()


if __name__ == "__main__":
    main()
