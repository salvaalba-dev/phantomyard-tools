"""Systemd socket issuer for authenticated PhantomMeet organizer links."""

import argparse
import http.server
import json
import os
import re
import socket
import stat
import struct
import subprocess  # nosec B404
import time
from pathlib import Path

import yaml

from .organizer_link import HOST, ROOM, organizer_link
from .schedule import PREFIX, read_window

ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,62}")
PERSONA = re.compile(r"[a-z0-9_-]{1,48}")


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


class IssuerHandler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(4)
        super().setup()

    def log_message(self, _format, *_args):
        pass

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if self.path != "/organizer-link" or not 1 <= length <= 2048:
                raise ValueError("Invalid organizer request")
            peer = struct.unpack(
                "3i",
                self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
            )
            link = proof_link(
                self.server.config, json.loads(self.rfile.read(length)), peer
            )
            body = json.dumps({"link": link}).encode()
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
    with http.server.HTTPServer(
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
