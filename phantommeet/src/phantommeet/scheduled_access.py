"""Serve stable, non-credential meeting entry links behind an HTTPS proxy."""

import argparse
import json
import re
import time
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from urllib.parse import urlencode
from wsgiref.simple_server import WSGIRequestHandler, make_server

from .organizer_link import HOST
from .schedule import ACCESS_PATH, read_window

ROUTE = re.compile(ACCESS_PATH + r"/(guest|host)/([a-z0-9_-]{1,128})")
TELEGRAM = re.compile(r"[A-Za-z0-9_]{5,32}")
COPY = {
    "en": ("Join meeting", "Join as host", "Opens", "Closes", "Access is closed"),
    "es": (
        "Entrar a la reunión",
        "Entrar como anfitrión",
        "Apertura",
        "Cierre",
        "El acceso está cerrado",
    ),
}


def _show_time(epoch):
    date = datetime.fromtimestamp(epoch, timezone.utc)
    return f'<time datetime="{date.isoformat()}">{date:%Y-%m-%d %H:%M UTC}</time>'


def application(config, *, clock=time.time, lookup=read_window):
    host = config["jitsiHost"]
    directory = Path(config["scheduleDirectory"])
    contacts = config["telegramUsernames"]
    language = config.get("language", "en")
    guest_label, host_label, opens, closes, unavailable = COPY[language]
    if not HOST.fullmatch(host) or not directory.is_absolute():
        raise ValueError(
            "Expected a deployment-owned Jitsi host and schedule directory"
        )
    if not all(TELEGRAM.fullmatch(name) for name in contacts.values()):
        raise ValueError("Invalid verified Telegram route")

    def serve(environ, start_response):
        status = "404 Not Found"
        detail = ""
        if environ["REQUEST_METHOD"] not in {"GET", "HEAD"}:
            status = "405 Method Not Allowed"
        elif match := ROUTE.fullmatch(environ["PATH_INFO"]):
            route, room = match.groups()
            try:
                window = lookup(directory, room)
            except (OSError, ValueError):
                pass
            else:
                now = int(clock())
                label = guest_label if route == "guest" else host_label
                status = "403 Forbidden" if now < window.opens else "410 Gone"
                detail = (
                    f"<p>{opens} {_show_time(window.opens)}. "
                    f"{closes} {_show_time(window.closes)}.</p>"
                )
                if window.contains(now):
                    if route == "guest":
                        target = f"https://{host}/{room}"
                    elif username := contacts.get(window.persona):
                        query = urlencode({"text": f"/jitsihost {room}"})
                        target = f"https://t.me/{username}?{query}"
                    else:
                        target = None
                    if target is not None:
                        status = "200 OK"
                        detail += (
                            f'<a class="button" href="{escape(target)}">{label}</a>'
                        )
        page = (
            '<!doctype html><html lang="' + language + '"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            "<title>PhantomMeet</title><style>"
            "body{font:1rem system-ui;max-width:34rem;margin:10vh auto;padding:1.5rem}"
            ".button{display:inline-block;background:#174846;color:white;border-radius:.4rem;"
            "padding:.75rem 1rem;margin-top:.5rem}</style><main><h1>PhantomMeet</h1>"
            + (f"<p>{unavailable}</p>" if status != "200 OK" else "")
            + detail
            + "</main></html>"
        ).encode()
        start_response(
            status,
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Length", str(len(page))),
                ("Cache-Control", "no-store"),
                ("Referrer-Policy", "no-referrer"),
                ("X-Content-Type-Options", "nosniff"),
                (
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                ),
            ],
        )
        return [] if environ["REQUEST_METHOD"] == "HEAD" else [page]

    return serve


class QuietHandler(WSGIRequestHandler):
    def log_message(self, _format, *_args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    app = application(json.loads(args.config.read_text(encoding="utf-8")))
    with make_server("127.0.0.1", args.port, app, handler_class=QuietHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
