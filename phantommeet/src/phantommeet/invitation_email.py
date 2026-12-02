"""Verify an invitation moderator's mailbox with a room-bound, one-use link."""

import hashlib
import os
import re
import secrets
import smtplib
import sqlite3
import stat
from contextlib import closing
from email.message import EmailMessage
from http.cookies import CookieError, SimpleCookie
from pathlib import Path

from .invitation import INVITATION_PATH, mailbox
from .schedule import ACCESS_PATH

VERIFY_PATH = ACCESS_PATH + "/verify"
COOKIE = "__Secure-phantommeet"
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
LINK_TTL = 600


def _digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def send_mail(sender, recipient, link, language):
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    if language == "es":
        message["Subject"] = "Verifica tu acceso a PhantomMeet"
        message.set_content(
            "Confirma tu acceso a la sala con este enlace de un solo uso. "
            "Caduca en 10 minutos. Si no pediste el enlace, puedes ignorar el mensaje."
            f"\n\n{link}\n"
        )
    else:
        message["Subject"] = "Verify your PhantomMeet access"
        message.set_content(
            "Confirm access to the meeting using this one-time link. "
            "It expires in 10 minutes. You can ignore it if you did not request it."
            f"\n\n{link}\n"
        )
    with smtplib.SMTP("127.0.0.1", 25, timeout=5) as transport:
        transport.send_message(message, from_addr=sender, to_addrs=[recipient])


class EmailVerification:
    def __init__(self, directory, sender, origin, language, *, deliver=send_mail):
        root = Path(directory)
        if not root.is_absolute() or root.resolve() != root or not mailbox(sender):
            raise ValueError(
                "Expected a private verification directory and mail sender"
            )
        info = root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise ValueError(
                "Expected a verification directory private to the web service"
            )
        self.store = root / "invitation-email.sqlite"
        self.sender = sender
        self.origin = origin
        self.language = language
        self.deliver = deliver
        with closing(self._connect()) as db, db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS links (
                    room TEXT PRIMARY KEY, email TEXT NOT NULL, digest TEXT,
                    created INTEGER NOT NULL, expires INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS links_mail ON links(email, created);
                CREATE TABLE IF NOT EXISTS sessions (
                    digest TEXT PRIMARY KEY, room TEXT NOT NULL,
                    email TEXT NOT NULL, expires INTEGER NOT NULL
                );
                """
            )

    def _connect(self):
        return sqlite3.connect(self.store, timeout=3)

    def start(self, room, email, now, closes):
        """Store only a digest, and rate-limit verification mail."""
        token = secrets.token_urlsafe(32)
        digest = _digest(token)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM links WHERE created < ?", (now - 900,))
            db.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
            recent = db.execute(
                "SELECT COUNT(*) FROM links WHERE created > ?", (now - 60,)
            ).fetchone()[0]
            mailbox_limit = db.execute(
                "SELECT COUNT(*) FROM links WHERE email = ?", (email,)
            ).fetchone()[0]
            previous = db.execute(
                "SELECT created FROM links WHERE room = ?", (room,)
            ).fetchone()
            if (
                recent >= 30
                or mailbox_limit >= 3
                or (previous and previous[0] > now - 120)
            ):
                return
            db.execute(
                "INSERT OR REPLACE INTO links VALUES (?, ?, ?, ?, ?)",
                (room, email, digest, now, min(now + LINK_TTL, closes)),
            )
        link = f"{self.origin}{VERIFY_PATH}/{room}#{token}"
        try:
            self.deliver(self.sender, email, link, self.language)
        except OSError:
            with closing(self._connect()) as db, db:
                db.execute(
                    "DELETE FROM links WHERE room = ? AND digest = ?", (room, digest)
                )
            raise

    def redeem(self, room, token, now, closes):
        if not TOKEN.fullmatch(token):
            return None
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            match = db.execute(
                "SELECT email FROM links WHERE room = ? AND digest = ? AND expires > ?",
                (room, _digest(token), now),
            ).fetchone()
            if not match:
                return None
            session = secrets.token_urlsafe(32)
            db.execute("UPDATE links SET digest = NULL WHERE room = ?", (room,))
            db.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
            db.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?)",
                (_digest(session), room, match[0], closes),
            )
        return (
            f"{COOKIE}={session}; Path={INVITATION_PATH}/{room}; "
            f"Max-Age={closes - now}; Secure; HttpOnly; SameSite=Lax"
        )

    def identity(self, room, raw_cookie, now):
        try:
            token = SimpleCookie(raw_cookie).get(COOKIE)
        except (CookieError, ValueError):
            return None
        if not token or not TOKEN.fullmatch(token.value):
            return None
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT email FROM sessions WHERE digest = ? AND room = ? AND expires > ?",
                (_digest(token.value), room, now),
            ).fetchone()
        return row[0] if row else None
