import importlib.util
import io
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

MODULE = (
    Path(__file__).resolve().parents[2] / "phantombridge" / "presenter-drive-reader.py"
)
spec = importlib.util.spec_from_file_location("presenter_drive_reader", MODULE)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)

ROOT = "ExampleRoot123"
ITEM = "ExampleFile123"
OTHER = "OutsideRoot123"
PDF = b"%PDF-1.7\n"


@pytest.fixture
def drive():
    def item(file_id, mime_type, parent=None):
        return {
            "id": file_id,
            "parents": [parent] if parent else [],
            "mimeType": mime_type,
            "trashed": False,
            "version": "1",
            "capabilities": {"canDownload": True},
        }

    nodes = {
        ROOT: item(ROOT, reader.FOLDER),
        OTHER: item(OTHER, reader.FOLDER),
        ITEM: item(ITEM, "application/vnd.google-apps.document", ROOT),
    }
    downloads = []
    title = "Organizer's agenda.pdf"
    nodes[ITEM]["name"] = title

    def fetch(request, timeout):
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") == "Bearer synthetic"
        url = urlsplit(request.full_url)
        assert url.hostname == "www.googleapis.com"
        if url.path == "/drive/v3/files":
            assert parse_qs(url.query)["q"] == [
                "trashed = false and name = 'Organizer\\'s agenda.pdf'"
            ]
            return io.BytesIO(
                json.dumps(
                    {
                        "files": [
                            {"id": key}
                            for key, value in nodes.items()
                            if value.get("name") == title
                        ]
                    }
                ).encode()
            )
        if url.path.endswith("/export") or "alt=media" in url.query:
            downloads.append(url)
            return io.BytesIO(PDF)
        return io.BytesIO(json.dumps(nodes[url.path.split("/")[-1]]).encode())

    return reader.DriveReader("synthetic", [ROOT], fetch), nodes, downloads


def test_drive_name_requires_a_unique_item_in_scope(drive):
    service, nodes, downloads = drive
    title = nodes[ITEM]["name"]
    twin = "DuplicateFile123"
    nodes[twin] = dict(nodes[ITEM], id=twin, parents=[OTHER])
    assert service.pdf_by_name(title) == PDF
    nodes[twin]["parents"] = [ROOT]
    with pytest.raises(ValueError, match="Ambiguous"):
        service.pdf_by_name(title)
    assert len(downloads) == 1


def test_drive_exports_google_documents_and_copies_pdfs(drive):
    service, nodes, downloads = drive
    assert service.pdf(ITEM) == PDF
    assert downloads[0].path.endswith("/export")
    nodes[ITEM]["mimeType"] = "application/pdf"
    assert service.pdf(ITEM) == PDF
    assert "alt=media" in downloads[1].query


def test_drive_rejects_outside_documents_and_shortcuts_before_download(drive):
    service, nodes, downloads = drive
    nodes[ITEM]["parents"] = [OTHER]
    with pytest.raises(ValueError, match="outside"):
        service.pdf(ITEM)
    nodes[ITEM]["parents"] = [ROOT]
    nodes[ITEM]["mimeType"] = "application/vnd.google-apps.shortcut"
    with pytest.raises(ValueError, match="Unsupported"):
        service.pdf(ITEM)
    assert downloads == []


def test_drive_rechecks_scope_after_download(drive):
    service, nodes, _ = drive
    opening = service.open_url

    def move_during_export(request, timeout):
        response = opening(request, timeout)
        if "/export?" in request.full_url:
            nodes[ITEM]["parents"] = [OTHER]
        return response

    service.open_url = move_during_export
    with pytest.raises(ValueError, match="outside"):
        service.pdf(ITEM)


def test_drive_exclusions_also_deny_descendants(drive):
    service, nodes, downloads = drive
    nodes[OTHER]["parents"] = [ROOT]
    nodes[ITEM]["parents"] = [OTHER]
    restricted = reader.DriveReader(
        "synthetic", [ROOT], service.open_url, excluded=[OTHER]
    )
    with pytest.raises(ValueError, match="outside"):
        restricted.pdf(ITEM)
    assert downloads == []
