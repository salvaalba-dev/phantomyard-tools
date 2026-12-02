"""Serve stable, non-credential meeting entry links behind an HTTPS proxy."""

import argparse
import base64
import hashlib
import http.client
import json
import re
import socket
import sqlite3
import subprocess  # nosec B404
import time
from datetime import datetime, timezone
from html import escape
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from wsgiref.simple_server import WSGIRequestHandler, make_server

from .invitation import INVITATION_PATH, INVITATION_PREFIX, mailbox
from .invitation_email import VERIFY_PATH, EmailVerification
from .organizer_link import HOST, ROOM
from .personal_access import COOKIE as PERSONAL_COOKIE
from .personal_access import PERSONAL_PATH, PERSONAL_PREFIX, TOKEN
from .schedule import ACCESS_PATH, read_window

ROUTE = re.compile(ACCESS_PATH + r"/(guest|host)/([a-z0-9_-]{1,128})")
JOIN = re.compile(INVITATION_PATH + r"/(" + ROOM.pattern + r")")
VERIFY = re.compile(VERIFY_PATH + r"/(" + ROOM.pattern + r")")
PERSONAL = re.compile(PERSONAL_PATH + r"/(" + ROOM.pattern + r")")
TELEGRAM = re.compile(r"[A-Za-z0-9_]{5,32}")
VERIFY_SCRIPT = (
    "const code=location.hash.slice(1);"
    'history.replaceState(null,"",location.pathname);'
    "if(/^[A-Za-z0-9_-]{43}$/.test(code)){"
    'document.getElementById("verify-request").hidden=true;'
    'document.getElementById("verify-code").value=code;'
    'document.getElementById("verify-confirm").hidden=false;}'
)
VERIFY_HASH = base64.b64encode(hashlib.sha256(VERIFY_SCRIPT.encode()).digest()).decode()
PERSONAL_SCRIPT = (
    "const code=location.hash.slice(1);"
    "if(/^[A-Za-z0-9_-]{43}$/.test(code)){"
    'history.replaceState(null,"",location.pathname);'
    'document.getElementById("personal-token").value=code;'
    'document.getElementById("personal-form").submit();}'
)
PERSONAL_HASH = base64.b64encode(
    hashlib.sha256(PERSONAL_SCRIPT.encode()).digest()
).decode()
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


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def _browser_request(path, endpoint, fields):
    connection = UnixHTTPConnection(path)
    try:
        body = json.dumps(fields).encode()
        connection.request("POST", endpoint, body, {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status == 403:
            return None
        if response.status != 200:
            raise ValueError("Unexpected organizer response")
        return json.loads(response.read(4096))
    finally:
        connection.close()


def browser_link(path, room, email):
    result = _browser_request(path, "/invitation-link", {"room": room, "email": email})
    return result["link"] if result else None


def browser_email_allowed(path, room, email):
    result = _browser_request(path, "/invitation-email", {"room": room, "email": email})
    return result is not None and result["link"] is True


def browser_personal_link(path, room, token, kind):
    return _browser_request(
        path,
        "/invitation-personal",
        {
            "room": room,
            "token": token,
            "kind": kind,
        },
    )


def _check_destination(link, host, room):
    url = urlsplit(link)
    if (
        url.scheme != "https"
        or url.netloc != host
        or url.path != "/" + room
        or url.fragment
        or not re.fullmatch(r"jwt=[\w.-]+", url.query, re.ASCII)
    ):
        raise ValueError("Invalid room redirect")
    return link


def _redirect(start_response, target, *, cookie=None):
    headers = [
        ("Location", target),
        ("Content-Length", "0"),
        ("Cache-Control", "no-store"),
        ("Referrer-Policy", "no-referrer"),
    ]
    if cookie:
        headers.append(("Set-Cookie", cookie))
    start_response("303 See Other", headers)
    return []


def application(
    config,
    *,
    clock=time.time,
    lookup=read_window,
    issue=browser_link,
    email_allowed=browser_email_allowed,
    verification_factory=EmailVerification,
    issue_personal=browser_personal_link,
):
    host = config["jitsiHost"]
    directory = Path(config["scheduleDirectory"])
    contacts = config.get("telegramUsernames", {})
    issuer_socket = config.get("invitationIssuerSocket")
    login_path = config.get("invitationLoginPath")
    email_config = config.get("invitationEmailVerification")
    personal_origin = config.get("invitationPersonalOrigin")
    verification = None
    language = config.get("language", "en")
    guest_label, host_label, opens, closes, unavailable = COPY[language]
    if not HOST.fullmatch(host) or not directory.is_absolute():
        raise ValueError(
            "Expected a deployment-owned Jitsi host and schedule directory"
        )
    if not all(TELEGRAM.fullmatch(name) for name in contacts.values()):
        raise ValueError("Invalid verified Telegram route")
    if issuer_socket and not Path(issuer_socket).is_absolute():
        raise ValueError("Expected an absolute local issuer socket")
    if personal_origin and (
        not issuer_socket
        or not personal_origin.startswith("https://")
        or not HOST.fullmatch(personal_origin[8:])
    ):
        raise ValueError("Expected the public HTTPS origin for personal invitations")
    if login_path and (
        not issuer_socket
        or not re.fullmatch(r"/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*", login_path)
    ):
        raise ValueError("Expected a same-origin authentication path")
    if email_config is not None:
        if not issuer_socket or login_path or not isinstance(email_config, dict):
            raise ValueError(
                "Email verification needs the local issuer and its own sign-in path"
            )
        origin = email_config["origin"]
        if not origin.startswith("https://") or not HOST.fullmatch(origin[8:]):
            raise ValueError("Expected a verified public HTTPS origin")
        verification = verification_factory(
            email_config["directory"], email_config["from"], origin, language
        )

    def verify_email(environ, start_response, room):
        if room.startswith(PERSONAL_PREFIX):
            return send_page(environ, start_response, "404 Not Found", "")
        try:
            window = (
                lookup(directory, room) if room.startswith(INVITATION_PREFIX) else None
            )
        except (OSError, ValueError):
            window = None
        now = int(clock())
        if not window or not window.contains(now):
            return send_page(environ, start_response, "403 Forbidden", "")
        method = environ["REQUEST_METHOD"]
        join = INVITATION_PATH + "/" + room
        if method in {"GET", "HEAD"}:
            heading, email_label, request, confirm = (
                (
                    "Verifica tu correo",
                    "Correo registrado",
                    "Enviar enlace",
                    "Confirmar acceso",
                )
                if language == "es"
                else (
                    "Verify your email",
                    "Registered email",
                    "Send link",
                    "Confirm access",
                )
            )
            path = VERIFY_PATH + "/" + room
            detail = (
                f'<h2>{heading}</h2><form id="verify-request" method="post" action="{path}">'
                f'<label>{email_label} <input type="email" name="email" maxlength="254" required></label> '
                f'<button type="submit">{request}</button></form>'
                f'<form id="verify-confirm" method="post" action="{path}" hidden>'
                '<input type="hidden" name="code" id="verify-code">'
                f'<button type="submit">{confirm}</button></form><script>{VERIFY_SCRIPT}</script>'
            )
            return send_page(
                environ, start_response, "200 OK", detail, script_hash=VERIFY_HASH
            )
        if method != "POST" or environ.get("HTTP_ORIGIN") != verification.origin:
            return send_page(environ, start_response, "403 Forbidden", "")
        try:
            length = int(environ.get("CONTENT_LENGTH") or "0")
            if (
                not 0 < length <= 2048
                or environ.get("CONTENT_TYPE", "").split(";", 1)[0]
                != "application/x-www-form-urlencoded"
            ):
                raise ValueError("Unexpected verification body")
            form = parse_qs(
                environ["wsgi.input"].read(length).decode(), max_num_fields=1
            )
            if list(form) == ["code"]:
                cookie = verification.redeem(room, form["code"][0], now, window.closes)
                if cookie:
                    return _redirect(start_response, join, cookie=cookie)
                return send_page(environ, start_response, "403 Forbidden", "")
            if list(form) != ["email"]:
                raise ValueError("Expected a registered email")
            address = mailbox(form["email"][0])
            if address and len(address) <= 254:
                try:
                    if email_allowed(issuer_socket, room, address):
                        verification.start(room, address, now, window.closes)
                except (OSError, subprocess.SubprocessError, http.client.HTTPException):
                    # The public response must not reveal whether the address matched.
                    pass
        except (ValueError, KeyError, sqlite3.Error):
            return send_page(environ, start_response, "400 Bad Request", "")
        detail = (
            "<p>Si el correo está autorizado, recibirás un enlace de verificación.</p>"
            if language == "es"
            else "<p>If the address is authorized, you will receive a verification link.</p>"
        )
        return send_page(environ, start_response, "200 OK", detail)

    def personal_entry(environ, start_response, room):
        try:
            window = (
                lookup(directory, room) if room.startswith(PERSONAL_PREFIX) else None
            )
        except (OSError, ValueError):
            window = None
        if not window:
            return send_page(environ, start_response, "404 Not Found", "")
        now = int(clock())
        if not window.contains(now):
            status = "403 Forbidden" if now < window.opens else "410 Gone"
            return send_page(
                environ,
                start_response,
                status,
                f"<p>{opens} {_show_time(window.opens)}.</p>",
            )
        method = environ["REQUEST_METHOD"]
        invalid_link = (
            "No se pudo validar el acceso personal. Vuelve a abrir el enlace desde tu chat."
            if language == "es"
            else "The personal access could not be verified. Open the link again from your chat."
        )
        try:
            if method == "POST":
                length = int(environ.get("CONTENT_LENGTH") or "0")
                if (
                    environ.get("HTTP_ORIGIN")
                    not in (None, "", "null", personal_origin)
                    or environ.get("HTTP_SEC_FETCH_SITE")
                    not in (None, "", "none", "same-origin")
                    or not 1 <= length <= 256
                    or environ.get("CONTENT_TYPE", "").split(";", 1)[0]
                    != "application/x-www-form-urlencoded"
                ):
                    raise ValueError("Invalid personal link submission")
                form = parse_qs(
                    environ["wsgi.input"].read(length).decode(), max_num_fields=1
                )
                token, kind = form["token"][0], "link"
            elif method in ("GET", "HEAD"):
                cookie = SimpleCookie(environ.get("HTTP_COOKIE", "")).get(
                    PERSONAL_COOKIE
                )
                token, kind = (
                    (cookie.value if cookie and method == "GET" else ""),
                    "session",
                )
            else:
                return send_page(environ, start_response, "405 Method Not Allowed", "")
            if TOKEN.fullmatch(token):
                result = issue_personal(issuer_socket, room, token, kind)
                if result and TOKEN.fullmatch(result["session"]):
                    target = _check_destination(result["link"], host, room)
                    cookie = (
                        f"{PERSONAL_COOKIE}={result['session']}; Path={PERSONAL_PATH}/{room}; "
                        f"Max-Age={window.closes - now}; Secure; HttpOnly; SameSite=Lax"
                    )
                    return _redirect(start_response, target, cookie=cookie)
            if method == "POST":
                return send_page(
                    environ, start_response, "403 Forbidden", "", message=invalid_link
                )
        except (ValueError, KeyError, TypeError, CookieError):
            return send_page(
                environ, start_response, "403 Forbidden", "", message=invalid_link
            )
        except (OSError, http.client.HTTPException):
            return send_page(environ, start_response, "503 Service Unavailable", "")
        path = PERSONAL_PATH + "/" + room
        detail = (
            f'<form id="personal-form" method="post" action="{path}">'
            '<input type="hidden" name="token" id="personal-token"></form>'
            f"<script>{PERSONAL_SCRIPT}</script>"
        )
        return send_page(
            environ, start_response, "200 OK", detail, script_hash=PERSONAL_HASH
        )

    def serve(environ, start_response):
        status = "404 Not Found"
        detail = ""
        if personal_origin and (route := PERSONAL.fullmatch(environ["PATH_INFO"])):
            return personal_entry(environ, start_response, route[1])
        if verification and (route := VERIFY.fullmatch(environ["PATH_INFO"])):
            return verify_email(environ, start_response, route[1])
        if environ["REQUEST_METHOD"] not in {"GET", "HEAD"}:
            status = "405 Method Not Allowed"
        elif issuer_socket and (meeting := JOIN.fullmatch(environ["PATH_INFO"])):
            room = meeting[1]
            try:
                window = (
                    lookup(directory, room)
                    if room.startswith(INVITATION_PREFIX)
                    else None
                )
            except (OSError, ValueError):
                window = None
            if window is not None:
                now = int(clock())
                status = "403 Forbidden" if now < window.opens else "410 Gone"
                detail = (
                    f"<p>{opens} {_show_time(window.opens)}. "
                    f"{closes} {_show_time(window.closes)}.</p>"
                )
                if window.contains(now):
                    target = f"https://{host}/{room}"
                    if room.startswith(PERSONAL_PREFIX):
                        return _redirect(start_response, target)
                    # The hosting WSGI server is the sole source of this value.
                    # HTTP_REMOTE_USER and all other request headers are ignored.
                    try:
                        email = (
                            verification.identity(
                                room, environ.get("HTTP_COOKIE", ""), now
                            )
                            if verification
                            else mailbox(environ.get("REMOTE_USER"))
                        )
                    except sqlite3.Error:
                        return send_page(
                            environ, start_response, "503 Service Unavailable", ""
                        )
                    if not email and (verification or login_path):
                        sign_in = (
                            VERIFY_PATH + "/" + room
                            if verification
                            else login_path
                            + "?"
                            + urlencode({"next": INVITATION_PATH + "/" + room})
                        )
                        login_label = "Identificarse" if language == "es" else "Sign in"
                        status = "200 OK"
                        detail += (
                            f'<a class="button" href="{escape(sign_in)}">{login_label}</a> '
                            f'<a class="button" href="{escape(target)}">{guest_label}</a>'
                        )
                        return send_page(environ, start_response, status, detail)
                    try:
                        if email and environ["REQUEST_METHOD"] == "GET":
                            signed = issue(issuer_socket, room, email)
                            if signed:
                                target = _check_destination(signed, host, room)
                    except (
                        OSError,
                        ValueError,
                        TypeError,
                        KeyError,
                        http.client.HTTPException,
                    ):
                        status = "503 Service Unavailable"
                    else:
                        return _redirect(start_response, target)
        elif match := ROUTE.fullmatch(environ["PATH_INFO"]):
            route, room = match.groups()
            try:
                if room.startswith(INVITATION_PREFIX):
                    raise ValueError("Single-link room")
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
        return send_page(environ, start_response, status, detail)

    def send_page(
        environ, start_response, status, detail, *, script_hash=None, message=None
    ):
        page = (
            '<!doctype html><html lang="' + language + '"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            "<title>PhantomMeet</title><style>"
            "body{font:1rem system-ui;max-width:34rem;margin:10vh auto;padding:1.5rem}"
            ".button{display:inline-block;background:#174846;color:white;border-radius:.4rem;"
            "padding:.75rem 1rem;margin-top:.5rem}</style><main><h1>PhantomMeet</h1>"
            + (f"<p>{message or unavailable}</p>" if status != "200 OK" else "")
            + detail
            + "</main></html>"
        ).encode()
        start_response(
            status,
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Length", str(len(page))),
                ("Cache-Control", "no-store"),
                (
                    "Referrer-Policy",
                    "same-origin" if script_hash else "no-referrer",
                ),
                ("X-Content-Type-Options", "nosniff"),
                (
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
                    + (
                        f"; script-src 'sha256-{script_hash}'; form-action 'self'"
                        if script_hash
                        else ""
                    ),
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
