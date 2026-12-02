"""Explicit order configuration must survive validation and regeneration."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from phantommeet.apply import _persona_context, apply_manifest
from phantommeet.infra import check_persona_state
from phantommeet.manifest import ManifestError, load_manifest

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "example-org.yaml"


@pytest.mark.parametrize("writer", [None, "writer --flag", [], [""], [42], ["a\nb"]])
def test_invalid_adapter_rejected(tmp_path: Path, writer: object) -> None:
    manifest = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    manifest["invite"]["order_writer"] = writer
    source = tmp_path / "manifest.yaml"
    source.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    with pytest.raises(ManifestError, match="order_writer"):
        load_manifest(source)


@pytest.mark.parametrize("language", ["en", "es"])
def test_reapply_preserves_adapter_and_owned_sections(
    tmp_path: Path, language: str
) -> None:
    manifest = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    manifest["language"] = language
    manifest["invite"]["order_writer"] = ["python3", "/opt/example/meeting-order.py"]
    manifest["invite"]["org_file"] = "/opt/example/org.yaml"
    source = tmp_path / "manifest.yaml"
    source.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    target = tmp_path / "personas"
    for persona in manifest["roles"]:
        (target / persona).mkdir(parents=True)
    assert not apply_manifest(source, target).errors
    tool = target / "maria" / "tools" / "meeting-invite.sh"
    before = tool.read_bytes()
    kb = target / "maria" / "kb" / "procedures" / "Meetings.md"
    with kb.open("a", encoding="utf-8") as stream:
        stream.write("\nOperator-owned note.\n")
    assert not apply_manifest(source, target).errors
    assert tool.read_bytes() == before
    assert "ORDER_WRITER=(python3 /opt/example/meeting-order.py )" in tool.read_text(
        encoding="utf-8"
    )
    assert "Operator-owned note." in kb.read_text(encoding="utf-8")
    assert "--department" in kb.read_text(encoding="utf-8")
    assert "ORG_FILE=/opt/example/org.yaml" in tool.read_text(encoding="utf-8")
    assert (
        _persona_context("maria", load_manifest(source))["invite"]["order_writer"]
        == manifest["invite"]["order_writer"]
    )


@pytest.mark.parametrize("org_file", [None, "", "relative/org.yaml", 42, "/bad\npath"])
def test_invalid_org_source_rejected(tmp_path: Path, org_file: object) -> None:
    manifest = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    manifest["invite"]["order_writer"] = ["writer"]
    manifest["invite"]["org_file"] = org_file
    source = tmp_path / "manifest.yaml"
    source.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    with pytest.raises(ManifestError, match="org_file"):
        load_manifest(source)


def test_defaults_cannot_bypass_order_writer(tmp_path: Path) -> None:
    manifest = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    manifest["invite"]["org_file"] = "/opt/example/org.yaml"
    source = tmp_path / "manifest.yaml"
    source.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    with pytest.raises(ManifestError, match="order_writer"):
        load_manifest(source)


@pytest.mark.parametrize(
    "routes",
    [
        [],
        {"unknown": {}},
        {"maria": None},
        {"maria": {"fixed_department": "../bad"}},
        {"maria": {"org_file": "relative"}},
        {"maria": {"room_enroller": "/opt/example"}},
        {"maria": {"order_writer": ["unexpected"]}},
    ],
)
def test_invalid_legacy_route_rejected(tmp_path: Path, routes: object) -> None:
    manifest = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    manifest["invite"].update(
        legacy_scheduled_orders={
            "order_writer": ["/opt/example/delegate"],
            "scheduled_access_origin": "https://access.example.test",
            "routes": routes,
        },
    )
    source = tmp_path / "manifest.yaml"
    source.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    with pytest.raises(ManifestError, match="legacy_scheduled_orders"):
        load_manifest(source)


def test_reapply_preserves_legacy_routes_and_other_invite_tools(tmp_path: Path) -> None:
    manifest = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    # This check compares generated content. Unix mode checks are separate.
    manifest["invite"]["tool"].pop("chmod", None)
    manifest["invite"].update(
        roles=["maria", "pedro", "juan"],
        scheduled_access_origin="https://default.example.test",
        order_writer=["/opt/example/default-writer"],
        org_file="/etc/example/org.yaml",
        single_link=True,
        legacy_scheduled_orders={
            "order_writer": ["/opt/example/delegate"],
            "scheduled_access_origin": "https://access.example.test",
            "routes": {
                "maria": {"request_resolver": ["/opt/example/resolve"]},
                "pedro": {
                    "org_file": None,
                    "fixed_department": "project",
                    "room_enroller": ["/opt/example/enroll"],
                },
            },
        },
    )
    source = tmp_path / "manifest.yaml"
    source.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    target = tmp_path / "personas"
    for persona in manifest["roles"]:
        (target / persona).mkdir(parents=True)
    tool = Path("tools/meeting-invite.sh")
    office, project, other = (
        target / actor / tool for actor in ("maria", "pedro", "juan")
    )
    office.parent.mkdir()
    office.write_text("# Old generated tool\nregister-window\n", encoding="utf-8")

    assert not apply_manifest(source, target).errors
    installed = [path.read_bytes() for path in (office, project, other)]
    assert (
        b"ORDER_WRITER=(/opt/example/delegate --legacy-scheduled-order )"
        in installed[0]
    )
    assert b"ORG_FILE=/etc/example/org.yaml" in installed[0]
    assert b"REQUEST_RESOLVER=(/opt/example/resolve )" in installed[0]
    assert b"FIXED_DEPARTMENT=''" in installed[0]
    assert (
        b"ORDER_WRITER=(/opt/example/delegate --legacy-scheduled-order )"
        in installed[1]
    )
    assert b"FIXED_DEPARTMENT=project" in installed[1]
    assert b"ORG_FILE=''" in installed[1]
    assert b"ROOM_ENROLLER=(/opt/example/enroll )" in installed[1]
    assert b"exec /opt/example/default-writer --invitation-json" in installed[2]
    assert all(b"register-window" not in data for data in installed)

    assert not apply_manifest(source, target).errors
    assert [path.read_bytes() for path in (office, project, other)] == installed
    current = load_manifest(source)
    for actor in ("maria", "pedro", "juan"):
        (check,) = [
            check
            for check in check_persona_state(actor, target / actor, current)
            if check.name.endswith(f"tool {tool}")
        ]
        assert check.state == "ok", check


@pytest.mark.skipif(shutil.which("bash") is None, reason="Bash required")
def test_rendered_legacy_script_uses_writer_for_checks_and_orders(
    tmp_path: Path,
) -> None:
    manifest = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    writer = tmp_path / "writer.py"
    writer.write_text(
        "import json, os, sys\n"
        "with open(os.environ['TEST_WRITER_LOG'], 'a', encoding='utf-8') as log:\n"
        "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if os.environ.get('TEST_WRITER_CONFLICT'):\n"
        "    sys.exit('Meeting window occupied. Next available start: 10:02Z')\n",
        encoding="utf-8",
    )
    manifest["invite"].update(
        roles=["maria"],
        legacy_scheduled_orders={
            "order_writer": [Path(sys.executable).as_posix(), writer.as_posix()],
            "scheduled_access_origin": "https://access.example.test",
            "routes": {
                "maria": {
                    "fixed_department": "project",
                    "room_enroller": ["/bin/false"],
                }
            },
        },
    )
    source = tmp_path / "manifest.yaml"
    source.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    target = tmp_path / "personas"
    for persona in manifest["roles"]:
        (target / persona).mkdir(parents=True)
    assert not apply_manifest(source, target).errors
    script = target / "maria/tools/meeting-invite.sh"
    log = tmp_path / "writer.jsonl"
    args = [
        "bash",
        script.as_posix(),
        "--order-only",
        "--title",
        "Test order",
        "--requester",
        "member",
        "--recipients",
        "@example",
        "--datetime",
        "2030-01-01T10:00:00Z",
        "--ends-at",
        "2030-01-01T10:02:00Z",
        "--opening-minutes",
        "0",
    ]
    env = {**os.environ, "TEST_WRITER_LOG": str(log)}

    def run(*options: str, conflict: bool = False) -> subprocess.CompletedProcess:
        return subprocess.run(
            [*args, *options],
            env={**env, "TEST_WRITER_CONFLICT": "1" if conflict else ""},
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    rejected = run("--department", "different")
    assert rejected.returncode == 2, rejected
    assert not log.exists()
    preview = run("--dry-run")
    assert preview.returncode == 0, preview
    accepted = run()
    assert accepted.returncode == 0, accepted
    assert "/phantommeet/access/guest/pm-s-" in accepted.stdout
    refused = run(conflict=True)
    assert refused.returncode == 2, refused
    assert "Next available start" in refused.stderr
    assert "host link" not in refused.stdout
    preview_argv, accepted_argv, refused_argv = [
        json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()
    ]
    assert preview_argv == [*accepted_argv, "--check-only"]
    assert refused_argv == accepted_argv
    assert accepted_argv[0] == "--legacy-scheduled-order"
    assert accepted_argv[accepted_argv.index("--department") + 1] == "project"
    assert accepted_argv[-6:] == [
        "--starts-at",
        "2030-01-01T10:00:00Z",
        "--ends-at",
        "2030-01-01T10:02:00Z",
        "--opening-minutes",
        "0",
    ]
