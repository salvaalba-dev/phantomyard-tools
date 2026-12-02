"""Systemd socket issuer for authenticated PhantomMeet organizer links."""

import argparse
import http.server
import json
import os
import re
import socket
import struct
import subprocess  # nosec B404
import time
from pathlib import Path

import yaml

from .organizer_link import ROOM, organizer_link


def listener_pid(account):
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,62}", account):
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
    key = Path(config["keyFile"]).read_bytes().strip()
    return organizer_link(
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
    )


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
    import pwd

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    if (
        os.environ.get("LISTEN_PID") != str(os.getpid())
        or os.environ.get("LISTEN_FDS") != "1"
    ):
        raise SystemExit("Expected a systemd-activated organizer socket")
    if os.getuid() != 0:
        raise SystemExit("Expected the system organizer issuer")
    config = json.loads(args.config.read_text(encoding="utf-8"))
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
