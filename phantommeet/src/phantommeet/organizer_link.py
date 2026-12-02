"""Mint a room-bound Jitsi link from an authenticated PhantomOrg room order."""

import argparse
import base64
import hashlib
import hmac
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

import yaml

ROOM = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}")
HOST = re.compile(
    r"(?P<name>[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::(?P<port>[1-9][0-9]{0,4}))?"
)
ISSUER = re.compile(r"[a-zA-Z0-9_-]{1,64}")
CHANNEL_FIELDS = {"telegram": "telegram_user_id", "nostr": "npub", "email": "email"}
LIFETIME = 600


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def organizer_link(org, evidence, *, host, issuer, key, now, closes=None):
    endpoint = HOST.fullmatch(host) if isinstance(host, str) else None
    room, channel, sender, organizer = (
        evidence.get("room"),
        evidence.get("sender_channel"),
        evidence.get("sender_id"),
        evidence.get("organizer"),
    )
    if (
        not isinstance(room, str)
        or not ROOM.fullmatch(room)
        or channel not in CHANNEL_FIELDS
        or not isinstance(sender, str)
        or not sender
        or not endpoint
        or (
            endpoint["port"]
            and (endpoint["port"] == "443" or int(endpoint["port"]) > 65535)
        )
        or not ISSUER.fullmatch(issuer)
        or len(key) < 32
    ):
        raise ValueError("Invalid organizer link inputs")
    field = CHANNEL_FIELDS[channel]
    humans = [
        human
        for human in org.get("humans", [])
        if human.get(field) is not None
        and not isinstance(human[field], bool)
        and (str(human[field]).casefold() if channel == "email" else str(human[field]))
        == sender
    ]
    if (
        len(humans) != 1
        or not isinstance(organizer, str)
        or not organizer
        or humans[0].get("id") != organizer
        or sum(human.get("id") == organizer for human in org["humans"]) != 1
    ):
        raise ValueError("Organizer does not match the verified room order")
    return sign_moderator(
        room, organizer, host=host, issuer=issuer, key=key, now=now, closes=closes
    )


def sign_moderator(room, organizer, *, host, issuer, key, now, closes=None):
    """Issue a room token after an authenticated caller has checked its moderator."""
    endpoint = HOST.fullmatch(host)
    if (
        not ROOM.fullmatch(room)
        or not organizer
        or not endpoint
        or (
            endpoint["port"]
            and (endpoint["port"] == "443" or int(endpoint["port"]) > 65535)
        )
        or not ISSUER.fullmatch(issuer)
        or len(key) < 32
    ):
        raise ValueError("Invalid moderator signing inputs")
    opaque = hmac.new(
        key, f"phantommeet-organizer-v1\n{room}\n{organizer}".encode(), hashlib.sha256
    ).hexdigest()
    expires = now + LIFETIME
    if closes is not None:
        expires = min(expires, closes)
        if expires <= now:
            raise ValueError("Meeting access has closed")
    claims = {
        "aud": "jitsi",
        "iss": issuer,
        "sub": endpoint["name"],
        "room": room,
        "iat": now,
        "nbf": now - 5,
        "exp": expires,
        "context": {
            "user": {
                "id": opaque,
                "moderator": True,
                "phantommeet_organizer": opaque,
                "phantommeet_expires": expires,
            }
        },
    }
    encoded = (
        b64(b'{"alg":"HS256","typ":"JWT"}')
        + b"."
        + b64(json.dumps(claims, separators=(",", ":"), ensure_ascii=True).encode())
    )
    token = encoded + b"." + b64(hmac.new(key, encoded, hashlib.sha256).digest())
    return f"https://{host}/{room}?" + urlencode({"jwt": token.decode("ascii")})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("org", "host", "issuer", "key-file"):
        parser.add_argument("--" + arg, required=True)
    args = parser.parse_args()
    try:
        # A deployment-owned authenticated caller supplies the room order and
        # sender envelope, and captures stdout for that sender's private reply.
        evidence = json.loads(sys.stdin.buffer.read(8193))
        org = yaml.safe_load(Path(args.org).read_text(encoding="utf-8"))
        key = Path(args.key_file).read_bytes().strip()
        print(
            organizer_link(
                org,
                evidence,
                host=args.host,
                issuer=args.issuer,
                key=key,
                now=int(time.time()),
            )
        )
    except (OSError, ValueError, TypeError, AttributeError, KeyError, yaml.YAMLError):
        sys.exit("Unable to issue a verified organizer link")


if __name__ == "__main__":
    main()
