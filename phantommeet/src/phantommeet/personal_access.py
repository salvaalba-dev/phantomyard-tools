"""Capabilities returned privately to the verified moderator of a booked room."""

import base64
import hashlib
import hmac
import os
import re
import stat
from pathlib import Path

from .invitation import INVITATION_PREFIX
from .schedule import ACCESS_PATH, _record_path

PERSONAL_PREFIX = INVITATION_PREFIX + "personal-"
PERSONAL_PATH = ACCESS_PATH + "/personal"
COOKIE = "__Secure-phantommeet-personal"
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


def personal_token(config, room, moderator, kind="link"):
    path = Path(config["invitationPersonalKeyFile"])
    info = path.lstat()
    if (
        not path.is_absolute()
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o077
        or info.st_size != 32
    ):
        raise ValueError("Expected a root-private 32-byte invitation key")
    key = path.read_bytes()
    message = f"phantommeet-personal-v1\n{kind}\n{room}\n{moderator}".encode()
    digest = hmac.new(key, message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def personal_url(config, room, moderator):
    token = personal_token(config, room, moderator)
    return f"{config['invitationOrigin']}{PERSONAL_PATH}/{room}#{token}"


def consume(directory, room):
    path = _record_path(directory, room).with_name("." + room + ".redeemed")
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise ValueError("This personal link has already been used") from None
    os.close(fd)
