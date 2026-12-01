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
    route = media_route(room, persona, kind, alias)
    address = catalog_endpoint(endpoint, token)
    limit = (25 if kind == "pdf" else 100) * 1024 * 1024
    with file.open("rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= limit:
            raise ValueError("Invalid media file or size")
        catalog_request(
            address,
            token,
            "POST",
            route,
            201,
            body=source,
            headers={
                "Content-Length": str(info.st_size),
                "Content-Type": "application/octet-stream",
            },
        )


def catalog_endpoint(endpoint, token):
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
    return address


def room_route(room, persona):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", room):
        raise ValueError("Invalid room name")
    if not re.fullmatch(r"[a-z0-9_-]{1,48}", persona):
        raise ValueError("Invalid persona name")
    return f"/v1/catalog/{room}/{persona}"


def media_route(room, persona, kind, alias):
    if kind not in {"pdf", "video"} or not re.fullmatch(
        r"[a-z0-9][a-z0-9-]{0,47}", alias
    ):
        raise ValueError("Invalid media type or alias")
    return f"{room_route(room, persona)}/{kind}/{alias}"


def delete_catalog(endpoint, token, persona, *, room, department):
    address = catalog_endpoint(endpoint, token)
    if (room is None) == (department is None):
        raise ValueError("Specify exactly one of --room or --all-in-department")
    if room is not None:
        route = room_route(room, persona)
    else:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,79}", department):
            raise ValueError("Invalid department name")
        room_route(department, persona)
        route = f"/v1/department-catalog/{department}/{persona}"
    catalog_request(address, token, "DELETE", route, 200)


def copy_catalog_media(endpoint, token, room, persona, kind, alias, from_room):
    address = catalog_endpoint(endpoint, token)
    room_route(from_room, persona)
    route = f"{media_route(room, persona, kind, alias)}/copy/{from_room}"
    catalog_request(address, token, "POST", route, 201)


def catalog_request(
    address, token, method, route, expected, *, body=None, headers=None
):
    connection = http.client.HTTPSConnection(
        address.hostname, address.port, timeout=120
    )
    try:
        connection.request(
            method,
            address.path.rstrip("/") + route,
            body=body,
            headers={"Authorization": f"Bearer {token}", **(headers or {})},
        )
        response = connection.getresponse()
        if response.status != expected:
            details = {
                401: "catalog credential rejected",
                403: "room, department or persona not authorized",
                404: "source media or route not found",
                409: "alias already registered",
                413: "file too large or invalid length",
                422: "unsupported file content",
                503: "another catalog operation is in progress",
            }
            detail = details.get(response.status, "catalog request rejected")
            raise ValueError(f"{detail} (HTTP {response.status})")
    finally:
        connection.close()
