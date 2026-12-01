"""Upload an approved local file to a scoped presenter catalog."""

import http.client
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit


def upload_media(
    endpoint: str,
    token: str,
    room: str,
    persona: str,
    kind: str,
    alias: str,
    file: Path,
) -> None:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", room):
        raise ValueError("Invalid room name")
    if not re.fullmatch(r"[a-z0-9_-]{1,48}", persona):
        raise ValueError("Invalid persona name")
    if kind not in {"pdf", "video"} or not re.fullmatch(
        r"[a-z0-9][a-z0-9-]{0,47}", alias
    ):
        raise ValueError("Invalid media type or alias")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", token):
        raise ValueError("Set PHANTOMMEET_UPLOAD_TOKEN to a scoped upload credential")
    address = urlsplit(endpoint)
    if (
        address.scheme != "https"
        or not address.hostname
        or "@" in address.netloc
        or address.query
        or address.fragment
        or not re.fullmatch(r"(?:/[A-Za-z0-9_-]+)*/?", address.path)
    ):
        raise ValueError(
            "Expected an HTTPS upload endpoint without credentials or a query"
        )
    limit = (25 if kind == "pdf" else 100) * 1024 * 1024
    with file.open("rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= limit:
            raise ValueError("Invalid media file or size")
        connection = http.client.HTTPSConnection(
            address.hostname, address.port, timeout=120
        )
        route = f"{address.path.rstrip('/')}/v1/catalog/{room}/{persona}/{kind}/{alias}"
        try:
            connection.request(
                "POST",
                route,
                body=source,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Length": str(info.st_size),
                    "Content-Type": "application/octet-stream",
                },
            )
            response = connection.getresponse()
            if response.status != 201:
                details = {
                    401: "upload credential rejected",
                    403: "room, department or persona not authorized",
                    409: "alias already registered",
                    413: "file too large or invalid length",
                    422: "unsupported file content",
                    503: "another upload is in progress",
                }
                detail = details.get(response.status, "upload rejected")
                raise ValueError(f"{detail} (HTTP {response.status})")
        finally:
            connection.close()
