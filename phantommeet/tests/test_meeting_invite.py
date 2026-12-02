"""Behavioural tests for the meeting-invite tool's recorder preflight (v0).

The subject under test is the REAL rendered bash tool
(``templates/tools/meeting-invite.sh.j2`` processed by ``render_tool_content``),
run as a subprocess against:

- a fake bridge ``/status`` server (``http.server`` on a background thread)
  that answers a configurable ``recorder`` verdict and requires the admin
  bearer token, like the real bridge; and
- a fake ``phantombot`` binary on ``PATH`` that records its argv, so we can
  assert exactly what was (and was not) notified.

This covers the v0 rule: refuse to invite while the recorder is not ready,
notify the responsible persona with the reason, and let ``--force`` convene
anyway.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import yaml

from phantommeet.apply import render_tool_content

REPO = Path(__file__).resolve().parents[1]
EXAMPLE = REPO / "examples" / "example-org.yaml"
PERSONA = "maria"  # in invite.roles of the example manifest
TOKEN = "test-admin-token"


def _render_script(
    bridge_url: str,
    tmp_path: Path,
    order_writer: list[str] | None = None,
    org_file: Path | None = None,
    room_enroller: list[str] | None = None,
    scheduled_access_origin: str | None = None,
) -> Path:
    """Render the invite tool for PERSONA pointing at ``bridge_url``."""
    manifest = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    manifest.setdefault("invite", {})["bridge_status_url"] = bridge_url
    if order_writer is not None:
        manifest["invite"]["order_writer"] = order_writer
    if org_file is not None:
        manifest["invite"]["org_file"] = str(org_file)
    if room_enroller is not None:
        manifest["invite"]["room_enroller"] = room_enroller
    if scheduled_access_origin is not None:
        manifest["invite"]["scheduled_access_origin"] = scheduled_access_origin
    content = render_tool_content(
        manifest["invite"]["tool"], PERSONA, manifest, manifest["language"]
    )
    assert content is not None
    script = tmp_path / "meeting-invite.sh"
    script.write_text(content, encoding="utf-8", newline="\n")
    script.chmod(0o755)
    return script


class _BridgeHandler(http.server.BaseHTTPRequestHandler):
    """Answers GET /status with a fixed body; requires the admin bearer token."""

    def do_GET(self) -> None:
        """Answer the health/status GET (http.server handler)."""
        if self.path != "/status":
            self.send_response(404)
            self.end_headers()
            return
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":false,"error":"admin token required"}')
            return
        body = self.server.body  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        return


@contextmanager
def fake_bridge(recorder: dict | None) -> Iterator[str]:
    """Start a fake bridge /status server and yield its URL."""
    body = json.dumps({"ok": True, "recorder": recorder}).encode("utf-8")
    server = http.server.HTTPServer(("127.0.0.1", 0), _BridgeHandler)
    server.body = body  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/status"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _fake_phantombot(tmp_path: Path) -> tuple[Path, Path]:
    """Write a fake ``phantombot`` that logs its argv; return (bindir, log)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    log = tmp_path / "phantombot.log"
    stub = bindir / "phantombot"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        "msg=\"${*//$'\\n'/ }\"\n"
        'printf \'%s\\n\' "$msg" >> "$FAKE_PHANTOMBOT_LOG"\n',
        encoding="utf-8",
        newline="\n",
    )
    stub.chmod(0o755)
    return bindir, log


def _run(
    script: Path,
    bindir: Path,
    log: Path,
    *,
    token: str | None = TOKEN,
    force: bool = False,
    dry_run: bool = False,
    extra_args: tuple[str, ...] = (),
) -> subprocess.CompletedProcess:
    args = [
        "--title",
        "Junta directiva",
        "--datetime",
        "2026-08-10T17:00:00",
        "--recipients",
        "@pepa,@paco",
    ]
    if force:
        args.append("--force")
    if dry_run:
        args.append("--dry-run")
    args.extend(extra_args)
    env = {**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"}
    env["FAKE_PHANTOMBOT_LOG"] = str(log)
    if token is None:
        env.pop("PHANTOMBRIDGE_ADMIN_TOKEN", None)
    else:
        env["PHANTOMBRIDGE_ADMIN_TOKEN"] = token
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


def _log_lines(log: Path) -> list[str]:
    if not log.exists():
        return []
    return [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def test_ready_sends_the_invitation(tmp_path: Path) -> None:
    """Recorder ready -> the invitation is broadcast, exit 0."""
    with fake_bridge({"ready": True, "reason": "recorder healthy and idle"}) as url:
        script = _render_script(url, tmp_path)
        bindir, log = _fake_phantombot(tmp_path)
        proc = _run(script, bindir, log)
    assert proc.returncode == 0, proc.stderr
    lines = _log_lines(log)
    assert len(lines) == 1 and lines[0].startswith("notify")
    assert "reunión" in lines[0].lower()
    assert "recorder   : ready" in proc.stdout
    assert "NOT sent" not in proc.stdout


def test_not_ready_withholds_the_invitation_and_notifies(tmp_path: Path) -> None:
    """Recorder not ready -> no invitation; the responsible persona is notified."""
    with fake_bridge(
        {"ready": False, "reason": "recorder not healthy (UNHEALTHY)"}
    ) as url:
        script = _render_script(url, tmp_path)
        bindir, log = _fake_phantombot(tmp_path)
        proc = _run(script, bindir, log)
    assert proc.returncode != 0
    lines = _log_lines(log)
    assert len(lines) == 1 and lines[0].startswith("notify")
    assert "grabadora no está disponible" in lines[0]
    assert "UNHEALTHY" in lines[0]
    assert "invitation NOT sent" in proc.stdout


def test_force_convenes_anyway_without_recording(tmp_path: Path) -> None:
    """--force overrides the gate: the invitation is sent, with a warning."""
    with fake_bridge(
        {"ready": False, "reason": "recorder busy (a recording is in progress)"}
    ) as url:
        script = _render_script(url, tmp_path)
        bindir, log = _fake_phantombot(tmp_path)
        proc = _run(script, bindir, log, force=True)
    assert proc.returncode == 0, proc.stderr
    lines = _log_lines(log)
    assert len(lines) == 1 and lines[0].startswith("notify")
    # The invitation (not the refusal) was sent; the warning names --force.
    assert "no está disponible" not in lines[0]
    assert "--force" in proc.stderr


def test_missing_token_refuses(tmp_path: Path) -> None:
    """No admin token in the environment -> refuse (never invite silently)."""
    with fake_bridge({"ready": True, "reason": "recorder healthy and idle"}) as url:
        script = _render_script(url, tmp_path)
        bindir, log = _fake_phantombot(tmp_path)
        proc = _run(script, bindir, log, token=None)
    assert proc.returncode != 0
    lines = _log_lines(log)
    assert len(lines) == 1 and "PHANTOMBRIDGE_ADMIN_TOKEN" in lines[0]
    assert "invitation NOT sent" in proc.stdout


def test_unreachable_bridge_refuses(tmp_path: Path) -> None:
    """An unreachable bridge -> refuse (we cannot confirm the recorder)."""
    script = _render_script("http://127.0.0.1:1/status", tmp_path)
    bindir, log = _fake_phantombot(tmp_path)
    proc = _run(script, bindir, log)
    assert proc.returncode != 0
    lines = _log_lines(log)
    assert len(lines) == 1 and "unreachable" in lines[0]
    assert "invitation NOT sent" in proc.stdout


def test_dry_run_previews_without_notifying(tmp_path: Path) -> None:
    """--dry-run is a pure preview: it prints the invitation and never calls
    phantombot, and it skips the recorder check entirely."""
    script = _render_script("http://127.0.0.1:1/status", tmp_path)
    bindir, log = _fake_phantombot(tmp_path)
    proc = _run(script, bindir, log, dry_run=True)
    assert proc.returncode == 0, proc.stderr
    assert _log_lines(log) == []
    assert "Reunión: Junta directiva" in proc.stdout
    assert "not checked (--dry-run)" in proc.stdout


def _order_writer(tmp_path: Path) -> list[str]:
    """Deployment adapter stub: reject unknown destinations, log exact argv."""
    writer = tmp_path / "order writer.py"
    writer.write_text(
        "import json, os, sys\n"
        "args = dict(zip(sys.argv[1::2], sys.argv[2::2]))\n"
        "if args['--department'] != 'operations': sys.exit(2)\n"
        "with open(os.environ['FAKE_PHANTOMBOT_LOG'], 'a', encoding='utf-8') as f:\n"
        "    f.write('order:' + json.dumps(args) + '\\n')\n",
        encoding="utf-8",
    )
    return [sys.executable, str(writer)]


ROUTING_ARGS = ("--department", "operations", "--requester", "Test organizer")


def test_order_only_stores_order_without_invitation_or_recorder(tmp_path: Path) -> None:
    script = _render_script(
        "http://127.0.0.1:1/status", tmp_path, _order_writer(tmp_path)
    )
    bindir, log = _fake_phantombot(tmp_path)
    result = _run(script, bindir, log, extra_args=(*ROUTING_ARGS, "--order-only"))
    assert result.returncode == 0, result.stderr
    (order,) = _log_lines(log)
    assert order.startswith("order:")
    assert "link " in result.stdout


def test_scheduled_invitation_returns_two_links_but_broadcasts_only_guest(tmp_path):
    with fake_bridge({"ready": True}) as bridge:
        script = _render_script(
            bridge,
            tmp_path,
            _order_writer(tmp_path),
            scheduled_access_origin="https://access.example.test",
        )
        bindir, log = _fake_phantombot(tmp_path)
        result = _run(
            script,
            bindir,
            log,
            extra_args=(
                *ROUTING_ARGS,
                "--datetime",
                "2026-08-10T17:00:00Z",
                "--ends-at",
                "2026-08-10T18:00:00Z",
                "--opening-minutes",
                "30",
            ),
        )
    assert result.returncode == 0, result.stderr
    lines = _log_lines(log)
    order = json.loads(lines[0].removeprefix("order:"))
    assert order["--starts-at"] == "2026-08-10T17:00:00Z"
    assert order["--ends-at"] == "2026-08-10T18:00:00Z"
    assert order["--opening-minutes"] == "30"
    assert order["--room"].startswith("pm-s-")
    assert f"/phantommeet/access/guest/{order['--room']}" in lines[1]
    assert "/phantommeet/access/host/" not in lines[1]
    assert f"/phantommeet/access/host/{order['--room']}" in result.stdout


def test_group_enrollment_between_order_and_notice(tmp_path: Path, monkeypatch) -> None:
    """A failed enrollment withholds the invitation, and dry run has no side effects."""
    monkeypatch.setenv("PHANTOMMEET_INVITE_SCOPE", "1")
    enroller = tmp_path / "enroll.py"
    enroller.write_text(
        "import os, sys\n"
        "with open(os.environ['FAKE_PHANTOMBOT_LOG'], 'a', encoding='utf-8') as f:\n"
        "    f.write('enroll:' + sys.argv[1] + '\\n')\n"
        "sys.exit(int(os.environ.get('ENROLL_EXIT', '0')))\n",
        encoding="utf-8",
    )
    with fake_bridge({"ready": True}) as url:
        script = _render_script(
            url,
            tmp_path,
            _order_writer(tmp_path),
            room_enroller=[sys.executable, str(enroller)],
        )
        bindir, log = _fake_phantombot(tmp_path)
        preview = _run(script, bindir, log, dry_run=True, extra_args=ROUTING_ARGS)
        assert preview.returncode == 0 and not _log_lines(log)
        success = _run(script, bindir, log, extra_args=ROUTING_ARGS)
        assert success.returncode == 0, success.stderr
        order, enrollment, notice = _log_lines(log)
        assert (
            enrollment == "enroll:" + json.loads(order.removeprefix("order:"))["--room"]
        )
        assert notice.startswith("notify")
        log.unlink()
        monkeypatch.setenv("ENROLL_EXIT", "1")
        failed = _run(script, bindir, log, extra_args=ROUTING_ARGS)
        assert failed.returncode == 2
        assert len(_log_lines(log)) == 2
        assert "invitation withheld" in failed.stderr


def test_order_precedes_invitation_and_preserves_literal_values(tmp_path: Path) -> None:
    """The configured adapter receives the exact room and literal values first."""
    with fake_bridge({"ready": True}) as url:
        script = _render_script(url, tmp_path, _order_writer(tmp_path))
        bindir, log = _fake_phantombot(tmp_path)
        requester = "Test 'organizer'; $(touch should-not-exist)"
        proc = _run(
            script,
            bindir,
            log,
            extra_args=("--department", "operations", "--requester", requester),
        )
    assert proc.returncode == 0, proc.stderr
    lines = _log_lines(log)
    assert len(lines) == 2 and lines[1].startswith("notify")
    order = json.loads(lines[0].removeprefix("order:"))
    room = next(
        line.split(": ", 1)[1]
        for line in proc.stdout.splitlines()
        if line.startswith("room ")
    )
    assert order == {
        "--room": room,
        "--title": "Junta directiva",
        "--requester": requester,
        "--department": "operations",
        "--ordered-by": PERSONA,
    }
    assert not (REPO / "should-not-exist").exists()


def test_missing_routing_context_never_notifies(tmp_path: Path) -> None:
    script = _render_script(
        "http://127.0.0.1:1/status", tmp_path, _order_writer(tmp_path)
    )
    bindir, log = _fake_phantombot(tmp_path)
    for args in ((), ("--department", "operations"), ("--requester", "Test organizer")):
        proc = _run(script, bindir, log, force=True, extra_args=args)
        assert proc.returncode == 2
        assert "ask the requester" in proc.stderr
        assert _log_lines(log) == []


def test_rejected_department_withholds_even_with_force(tmp_path: Path) -> None:
    with fake_bridge({"ready": False, "reason": "busy"}) as url:
        script = _render_script(url, tmp_path, _order_writer(tmp_path))
        bindir, log = _fake_phantombot(tmp_path)
        proc = _run(
            script,
            bindir,
            log,
            force=True,
            extra_args=("--department", "unknown", "--requester", "Test organizer"),
        )
    assert proc.returncode == 2
    assert "order was not verified" in proc.stderr
    assert _log_lines(log) == []


def test_missing_writer_withholds_invitation(tmp_path: Path) -> None:
    with fake_bridge({"ready": True}) as url:
        script = _render_script(url, tmp_path, [str(tmp_path / "missing-writer")])
        bindir, log = _fake_phantombot(tmp_path)
        proc = _run(script, bindir, log, extra_args=ROUTING_ARGS)
    assert proc.returncode == 2
    assert _log_lines(log) == []


def test_routing_dry_run_calls_neither_writer_nor_notify(tmp_path: Path) -> None:
    script = _render_script(
        "http://127.0.0.1:1/status", tmp_path, _order_writer(tmp_path)
    )
    bindir, log = _fake_phantombot(tmp_path)
    proc = _run(script, bindir, log, dry_run=True, extra_args=ROUTING_ARGS)
    assert proc.returncode == 0, proc.stderr
    assert "writer not called, destination not verified" in proc.stdout
    assert _log_lines(log) == []


def test_routing_flags_without_adapter_fail_closed(tmp_path: Path) -> None:
    script = _render_script("http://127.0.0.1:1/status", tmp_path)
    bindir, log = _fake_phantombot(tmp_path)
    proc = _run(script, bindir, log, dry_run=True, extra_args=ROUTING_ARGS)
    assert proc.returncode == 2
    assert "require invite.order_writer" in proc.stderr
    assert _log_lines(log) == []


def test_unready_recorder_does_not_write_order(tmp_path: Path) -> None:
    with fake_bridge({"ready": False, "reason": "busy"}) as url:
        script = _render_script(url, tmp_path, _order_writer(tmp_path))
        bindir, log = _fake_phantombot(tmp_path)
        proc = _run(script, bindir, log, extra_args=ROUTING_ARGS)
    assert proc.returncode != 0
    lines = _log_lines(log)
    assert len(lines) == 1 and lines[0].startswith("notify")
    assert "busy" in lines[0]


def _write_org(tmp_path: Path) -> Path:
    source = tmp_path / "org.yaml"
    source.write_text(
        yaml.safe_dump(
            {
                "departments": [{"id": "operations", "name": "Operations"}],
                "roles": [{"id": "operator", "department": "operations"}],
                "humans": [
                    {"id": "organizer", "role": "operator", "telegram_user_id": 101}
                ],
            }
        ),
        encoding="utf-8",
    )
    return source


def test_verified_sender_defaults_reach_order_before_notification(
    tmp_path: Path,
) -> None:
    with fake_bridge({"ready": True}) as url:
        script = _render_script(
            url, tmp_path, _order_writer(tmp_path), _write_org(tmp_path)
        )
        bindir, log = _fake_phantombot(tmp_path)
        proc = _run(
            script,
            bindir,
            log,
            extra_args=("--sender-channel", "telegram", "--sender-id", "101"),
        )
    assert proc.returncode == 0, proc.stderr
    lines = _log_lines(log)
    assert len(lines) == 2 and lines[1].startswith("notify")
    order = json.loads(lines[0].removeprefix("order:"))
    assert order["--requester"] == "organizer"
    assert order["--department"] == "operations"
    assert order["--ordered-by"] == PERSONA


def test_unknown_sender_blocks_before_order_and_notification(tmp_path: Path) -> None:
    script = _render_script(
        "http://127.0.0.1:1/status",
        tmp_path,
        _order_writer(tmp_path),
        _write_org(tmp_path),
    )
    bindir, log = _fake_phantombot(tmp_path)
    proc = _run(
        script,
        bindir,
        log,
        force=True,
        extra_args=("--sender-channel", "telegram", "--sender-id", "unknown"),
    )
    assert proc.returncode == 2
    assert "context unresolved" in proc.stderr
    assert _log_lines(log) == []


def test_defaults_dry_run_reads_org_without_external_calls(tmp_path: Path) -> None:
    script = _render_script(
        "http://127.0.0.1:1/status",
        tmp_path,
        _order_writer(tmp_path),
        _write_org(tmp_path),
    )
    bindir, log = _fake_phantombot(tmp_path)
    proc = _run(
        script,
        bindir,
        log,
        dry_run=True,
        extra_args=("--sender-channel", "telegram", "--sender-id", "101"),
    )
    assert proc.returncode == 0, proc.stderr
    assert "department=operations" in proc.stdout
    assert _log_lines(log) == []
