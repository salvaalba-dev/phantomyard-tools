#!/usr/bin/env python3
"""Serve read-only Drive PDFs over a systemd-activated private Unix socket."""

import argparse
import http.server
import importlib.util
import json
import os
import re
import socket
import sys
import urllib.parse
import urllib.request

DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.readonly"
DRIVE_API = "https://www.googleapis.com/drive/v3/files/"
DRIVE_ID = re.compile(r"[a-zA-Z0-9_-]{10,150}")
MAX_BYTES = 25 * 1024 * 1024
FOLDER = "application/vnd.google-apps.folder"
EDITABLE = {
    "application/vnd.google-apps.document",
    "application/vnd.google-apps.presentation",
    "application/vnd.google-apps.spreadsheet",
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OutsideScope(ValueError):
    pass


class DriveReader:
    def __init__(self, token, roots, open_url=None, *, excluded=()):
        self.token = token
        self.roots = frozenset(roots)
        self.excluded = frozenset(excluded)
        self.open_url = open_url or urllib.request.build_opener(NoRedirect()).open

    def read(self, file_id, parameters, limit, suffix=""):
        if not DRIVE_ID.fullmatch(file_id):
            raise ValueError("Invalid Drive ID")
        return self.request(DRIVE_API + file_id + suffix, parameters, limit)

    def request(self, url, parameters, limit):
        query = urllib.parse.urlencode(parameters)
        request = urllib.request.Request(
            url + "?" + query,
            headers={"Authorization": "Bearer " + self.token},
        )
        with self.open_url(request, timeout=12) as response:
            data = response.read(limit + 1)
        if not data or len(data) > limit:
            raise ValueError("Drive response exceeds limit or is empty")
        return data

    def metadata(self, file_id):
        data = json.loads(
            self.read(
                file_id,
                {
                    "fields": "id,name,mimeType,parents,trashed,version,capabilities(canDownload)",
                    "supportsAllDrives": "true",
                },
                65536,
            )
        )
        if data.get("id") != file_id or data.get("trashed") is not False:
            raise ValueError("Drive item unavailable")
        return data

    def scope_snapshot(self, file_id):
        snapshot = []
        seen = set()
        for _ in range(24):
            if file_id in seen or file_id in self.excluded:
                break
            seen.add(file_id)
            data = self.metadata(file_id)
            if not data.get("version") or (snapshot and data.get("mimeType") != FOLDER):
                break
            snapshot.append(data)
            if file_id in self.roots:
                return snapshot
            parents = data.get("parents")
            if not isinstance(parents, list) or len(parents) != 1:
                break
            file_id = parents[0]
        raise OutsideScope("Drive item is outside the approved folders")

    def resolve_name(self, name):
        escaped = name.replace("\\", "\\\\").replace("'", "\\'")
        parameters = {
            "q": f"trashed = false and name = '{escaped}'",
            "fields": "nextPageToken,incompleteSearch,files(id)",
            "supportsAllDrives": "true",
            "includeItemsFromAllDrives": "true",
            "pageSize": 20,
        }
        found = None
        for _ in range(3):
            page = json.loads(self.request(DRIVE_API.rstrip("/"), parameters, 65536))
            if page.get("incompleteSearch"):
                raise ValueError("Incomplete Drive search")
            for candidate in page["files"]:
                file_id = candidate["id"]
                try:
                    scope = self.scope_snapshot(file_id)
                except OutsideScope:
                    continue
                document = scope[0]
                if (
                    document.get("name") != name
                    or document.get("capabilities", {}).get("canDownload") is not True
                    or document.get("mimeType") not in EDITABLE | {"application/pdf"}
                ):
                    continue
                if found is not None and found != file_id:
                    raise ValueError("Ambiguous Drive name")
                found = file_id
            if not page.get("nextPageToken"):
                if found is None:
                    raise ValueError("Drive document unavailable")
                return found
            parameters["pageToken"] = page["nextPageToken"]
        raise ValueError("Too many Drive name matches")

    def pdf(self, file_id):
        scope = self.scope_snapshot(file_id)
        document = scope[0]
        if document.get("capabilities", {}).get("canDownload") is not True:
            raise ValueError("Drive download forbidden")
        mime_type = document.get("mimeType")
        if mime_type == "application/pdf":
            data = self.read(
                file_id, {"alt": "media", "supportsAllDrives": "true"}, MAX_BYTES
            )
        elif mime_type in EDITABLE:
            data = self.read(
                file_id, {"mimeType": "application/pdf"}, MAX_BYTES, "/export"
            )
        else:
            raise ValueError("Unsupported Drive document type")
        if not data.startswith(b"%PDF-") or self.scope_snapshot(file_id) != scope:
            raise ValueError("Drive document changed during download")
        return data


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if self.path not in {"/", "/resolve-name"} or not 1 <= size <= 800:
                raise ValueError("Invalid request")
            target = self.rfile.read(size).decode("utf-8")
            by_name = self.path == "/resolve-name"
            if by_name and (
                not target.strip()
                or len(target) > 200
                or any(ord(char) < 32 or ord(char) == 127 for char in target)
            ):
                raise ValueError("Invalid request")
            if not by_name and not DRIVE_ID.fullmatch(target):
                raise ValueError("Invalid request")
            credentials = self.server.workspace._get_creds([DRIVE_SCOPE])
            reader = DriveReader(
                credentials.token, self.server.roots, excluded=self.server.excluded
            )
            data = (
                reader.resolve_name(target).encode("ascii")
                if by_name
                else reader.pdf(target)
            )
        except Exception:  # noqa: BLE001 - keep Workspace errors and file IDs private
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain" if by_name else "application/pdf")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--root", action="append", required=True)
    parser.add_argument("--exclude", action="append", default=[])
    args = parser.parse_args()
    if (
        not os.path.isabs(args.workspace)
        or any(not DRIVE_ID.fullmatch(root) for root in args.root)
        or any(not DRIVE_ID.fullmatch(item) for item in args.exclude)
        or os.environ.get("LISTEN_PID") != str(os.getpid())
        or os.environ.get("LISTEN_FDS") != "1"
    ):
        sys.exit(
            "A workspace integration, scoped folders and a systemd socket are required"
        )
    spec = importlib.util.spec_from_file_location("presenter_workspace", args.workspace)
    workspace = importlib.util.module_from_spec(spec)
    sys.path.insert(0, os.path.dirname(args.workspace))
    spec.loader.exec_module(workspace)
    with http.server.HTTPServer(
        ("127.0.0.1", 0), Handler, bind_and_activate=False
    ) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=3)
        if server.socket.family != socket.AF_UNIX or not server.socket.getsockopt(
            socket.SOL_SOCKET, socket.SO_ACCEPTCONN
        ):
            sys.exit("Expected a listening Unix socket")
        server.workspace = workspace
        server.roots = args.root
        server.excluded = args.exclude
        server.serve_forever()


if __name__ == "__main__":
    main()
