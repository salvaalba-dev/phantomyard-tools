"""Real systemd, protected profiles and wrappers; synthetic transport, no providers."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

from phantomdocs import notify_adapter

TEMPLATES = (
    Path(__file__).resolve().parents[1] / "contrib/bridge-policy/disabled-alerts"
)
ENABLED = os.environ.get("PHANTOM_POLICY_SYSTEMD_TRIAL") == "1"


def render(text, code, config, home):
    return (
        text.replace("/usr/local/lib/example-alerts", str(code))
        .replace("/etc/example-alerts", str(config))
        .replace("/home/example-user", str(home))
        .replace("User=example-user", "User=65534")
        .replace("Group=example-user", "Group=65534")
    )


def test_disabled_template_has_no_install_or_automatic_activation():
    text = (TEMPLATES / "example-policy-alert@.service.disabled").read_text()
    directives = [s for s in text.splitlines() if s and not s.startswith("#")]
    assert "[Install]" not in directives
    assert "User=example-user" in directives and "Group=example-user" in directives
    assert "ConditionPathExists=/etc/example-alerts/delivery-enabled" in directives
    assert not any(
        s.startswith(("OnFailure=", "WantedBy=", "RequiredBy=", "Wants=", "Requires="))
        for s in directives
    )


@pytest.mark.skipif(
    not ENABLED, reason="explicit disposable root/systemd trial required"
)
def test_real_systemd_limits_persistent_alerts_across_retries_and_reboot():
    assert sys.platform == "linux" and os.geteuid() == 0
    assert Path("/proc/1/comm").read_text().strip() == "systemd"
    tag = "pd-alert-budget-" + uuid.uuid4().hex
    unit = Path("/run/systemd/system") / (tag + ".service")

    def ctl(*args):
        return subprocess.run(
            ["/usr/bin/systemctl", "--no-pager", *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    with tempfile.TemporaryDirectory(prefix=tag, dir="/var/lib") as folder:
        root = Path(folder)
        root.chmod(0o755)
        state = root / "state"
        state.mkdir(mode=0o700)
        os.chown(state, 65534, 65534)
        for name in ("workflow_policy_alert.py", "workflow_policy_incidents.py"):
            shutil.copyfile(Path(notify_adapter.__file__).with_name(name), root / name)
        control = root / "clock.json"
        handler = root / "synthetic-handler"
        handler.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            "root = Path(__file__).parent\n"
            "config = json.loads((root / 'clock.json').read_text())\n"
            "event = json.load(sys.stdin)\n"
            "assert event['schema_version'] == 2\n"
            "with (root / 'state' / 'attempts').open('a') as log:\n"
            "    print(config['time'], event['notification_id'], file=log)\n"
            "if config['accept']:\n"
            "    print(json.dumps({'delivered': True, 'receipt': 'synthetic:accepted'}))\n"
            "else:\n"
            "    sys.exit(1)\n"
        )
        handler.chmod(0o755)
        launcher = root / "trial.py"
        launcher.write_text(
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "import workflow_policy_alert as alert\n"
            "root = Path(__file__).parent\n"
            "config = json.loads((root / 'clock.json').read_text())\n"
            "real_pulse, real_notify = alert.incidents.pulse, alert.notify\n"
            "def pulse(*args, **kwargs):\n"
            "    return real_pulse(*args, boot=config['boot'],\n"
            "        clock=lambda: config['monotonic'] * alert.incidents.SECOND, **kwargs)\n"
            "def notify(*args, **kwargs):\n"
            "    result = real_notify(*args, **kwargs)\n"
            "    if config['crash']:\n"
            "        os._exit(17)\n"
            "    return result\n"
            "alert.incidents.pulse, alert.notify = pulse, notify\n"
            "sys.argv.extend(['--state-dir', str(root / 'state'),\n"
            "    '--handler', str(root / 'synthetic-handler')])\n"
            "sys.argv.extend(config['options'])\n"
            "alert.main()\n"
        )
        with unit.open("x") as stream:
            stream.write(
                "[Unit]\nStartLimitIntervalSec=0\n"
                "[Service]\nType=oneshot\nUser=65534\nGroup=65534\n"
                "PrivateNetwork=yes\nNoNewPrivileges=yes\nUMask=0077\n"
                f"ExecStart=/usr/bin/python3 -EsB {launcher}\n"
            )

        def step(
            at, *, reboot=False, crash=False, accept=False, status=0, options=None
        ):
            control.write_text(
                json.dumps(
                    {
                        "time": at,
                        "monotonic": at - 2730 if reboot else at,
                        "boot": ("b" if reboot else "a") * 32,
                        "crash": crash,
                        "accept": accept,
                        "options": options
                        if options is not None
                        else [
                            "--unit",
                            f"synthetic-{at % 2}.service",
                            "--cause",
                            "POLICY_SOURCE_DRIFT",
                            "--invocation-id",
                            f"{at:032x}",
                        ],
                    }
                )
            )
            result = ctl("start", unit.name)
            actual = ctl("show", unit.name, "-p", "ExecMainStatus", "--value")
            assert (result.returncode == 0) == (status == 0), result.stderr
            assert actual.stdout.strip() == str(status), (actual.stdout, actual.stderr)

        try:
            assert ctl("daemon-reload").returncode == 0
            step(0, options=["--initialize-state"])
            step(0, crash=True, accept=True, status=17)
            step(10)
            step(909)
            step(910, status=2, options=["--drain"])
            step(1810, status=2)
            step(2710, status=2)
            step(2729)
            step(2730, reboot=True)
            step(6329, reboot=True)
            step(6330, reboot=True, accept=True, options=["--drain"])
            step(6331, reboot=True)
            rows = [
                line.split() for line in (state / "attempts").read_text().splitlines()
            ]
            times = [int(stamp) for stamp, _ in rows]
            assert times == [0, 910, 1810, 2710, 6330]
            assert all(
                later - earlier > 3600 for earlier, later in zip(times, times[4:])
            )
            assert len({notification for _, notification in rows}) == 1
            print(
                f"systemd synthetic handler launches (seconds): {times}; maximum 4 per rolling hour"
            )
        finally:
            ctl("stop", unit.name)
            ctl("reset-failed", unit.name)
            unit.unlink()
            ctl("daemon-reload")


@pytest.mark.skipif(
    not ENABLED, reason="explicit disposable root/systemd trial required"
)
def test_disabled_wrappers_routes_and_real_unit_fail_closed_without_network():
    assert sys.platform == "linux" and os.geteuid() == 0
    assert Path("/proc/1/comm").read_text().strip() == "systemd"
    tag = "pd-disabled-alert-" + uuid.uuid4().hex
    unit = Path("/run/systemd/system") / (tag + "@.service")
    instance = tag + "@synthetic-failed.service.service"

    def ctl(*args):
        return subprocess.run(
            ["/usr/bin/systemctl", "--no-pager", *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    with tempfile.TemporaryDirectory(prefix=tag, dir="/var/lib") as folder:
        root = Path(folder)
        root.chmod(0o711)
        code, config, ledger, home = (
            root / n for n in ("code", "config", "ledger", "home")
        )
        for path in (code, home):
            path.mkdir(mode=0o755)
        config.mkdir(mode=0o750)
        os.chown(config, 0, 65534)
        ledger.mkdir(mode=0o700)
        os.chown(ledger, 65534, 65534)
        for name in (
            "notify_adapter.py",
            "workflow_policy_alert.py",
            "workflow_policy_alert_routes.py",
            "workflow_policy_incidents.py",
        ):
            shutil.copyfile(Path(notify_adapter.__file__).with_name(name), code / name)
        initialized = subprocess.run(
            [
                "/usr/bin/python3",
                str(code / "workflow_policy_alert.py"),
                "--state-dir",
                str(ledger),
                "--initialize-state",
            ],
            user=65534,
            group=65534,
            extra_groups=[],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert initialized.returncode == 0, (initialized.stdout, initialized.stderr)
        # Replace only the provider-facing entry point. The reviewed config reader,
        # schema, root path checks, routing, wrapper exec and ledger remain real.
        (code / "synthetic_transport.py").write_text(
            "import argparse,json,os,sys\n"
            "from notify_adapter import read_runtime_config,validate_runtime,append_ledger\n"
            "p=argparse.ArgumentParser();p.add_argument('--runtime-config',required=True)\n"
            "r=read_runtime_config(p.parse_args().runtime_config);validate_runtime(r)\n"
            "e=json.load(sys.stdin)\n"
            "assert e['recipient']==r['telegram_chat' if e['channel']=='telegram' else 'mail_to']\n"
            "assert os.geteuid()==65534 and os.getegid()==65534\n"
            "assert os.environ['HOME']==" + repr(str(home)) + "\n"
            "assert not any(k.startswith(('GOOGLE_','PHANTOMBOT_','PYTHON')) or k=='VAULT_SENTINEL' for k in os.environ)\n"
            "append_ledger(r['ledger_path'],dict(channel=e['channel'],recipient=e['recipient'],message=e['message']))\n"
            "print(json.dumps(dict(delivered=True,recipient=e['recipient'],receipt='synthetic:accepted')))\n"
        )
        for name in ("notify-adapter", "deliver-policy-alert"):
            text = render(
                (TEMPLATES / (name + ".example")).read_text(), code, config, home
            )
            if name == "notify-adapter":
                text = text.replace("/notify_adapter.py", "/synthetic_transport.py")
            (code / name).write_text(text)
            (code / name).chmod(0o755)
        runtime = {
            "schema_version": 1,
            "data_dir": str(home),
            "config_path": str(home / "config.toml"),
            "ledger_path": str(ledger / "sends.jsonl"),
            "telegram_chat": "123456789",
            "mail_to": "operator@example.invalid",
            "workspace_send_args": notify_adapter.WORKSPACE_SEND_ARGS,
            "workspace_sha256": "a" * 64,
            "workspace_receipt": "message-id-line",
        }
        routes = {
            "schema_version": 1,
            "host": "synthetic.invalid",
            "telegram_chat": runtime["telegram_chat"],
            "mail_to": runtime["mail_to"],
            "telegram_handler": str(code / "notify-adapter"),
            "mail_handler": str(code / "notify-adapter"),
        }
        for name, data in (
            ("notify-runtime.json", runtime),
            ("alert-routes.json", routes),
        ):
            path = config / name
            path.write_text(json.dumps(data))
            os.chown(path, 0, 65534)
            path.chmod(0o640)
        unit_text = render(
            (TEMPLATES / "example-policy-alert@.service.disabled").read_text(),
            code,
            config,
            home,
        ).replace("/var/lib/example-policy-alerts", str(ledger))
        # Network isolation is rehearsal-only; even an accidental provider call
        # cannot leave this disposable service's private network namespace.
        unit_text += (
            "\nPrivateNetwork=yes\nEnvironment=VAULT_SENTINEL=must-not-inherit\n"
        )
        marker = config / "delivery-enabled"
        receipt = ledger / "sends.jsonl"
        with unit.open("x") as stream:
            stream.write(unit_text)
        try:
            verified = subprocess.run(
                ["/usr/bin/systemd-analyze", "verify", str(unit)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert verified.returncode == 0, verified.stderr
            assert ctl("daemon-reload").returncode == 0
            assert ctl("is-enabled", instance).stdout.strip() == "static"
            # No marker: systemd skips, and direct invocation cannot bypass it.
            assert ctl("start", instance).returncode == 0
            assert (
                ctl("show", instance, "-p", "ConditionResult", "--value").stdout.strip()
                == "no"
            )
            assert not receipt.exists()
            for name in ("notify-adapter", "deliver-policy-alert"):
                result = subprocess.run(
                    [str(code / name)],
                    user=65534,
                    group=65534,
                    extra_groups=[],
                    input="{}",
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                assert result.returncode == 78 and "disabled" in result.stderr
            assert not receipt.exists()
            # This marker is only in the generated fixture, never a host profile.
            marker.touch(mode=0o600)
            assert ctl("start", instance).returncode == 0
            assert not receipt.exists()
            result = ctl("start", instance)
            assert result.returncode == 0, (
                result.stderr + ctl("status", instance).stdout
            )
            rows = [json.loads(line) for line in receipt.read_text().splitlines()]
            assert [r["channel"] for r in rows] == ["telegram", "email"]
            assert all("units=synthetic-failed.service" in r["message"] for r in rows)
            assert receipt.stat().st_uid == 65534
            assert receipt.stat().st_mode & 0o777 == 0o600
            before = receipt.read_bytes()

            def direct_route():
                # Exercise the protected router's validation in isolation.
                # The unit's shared limiter would defer these synthetic checks.
                return subprocess.run(
                    [str(code / "deliver-policy-alert")],
                    user=65534,
                    group=65534,
                    extra_groups=[],
                    input=json.dumps(
                        {
                            "schema_version": 1,
                            "kind": "policy-alert-probe",
                            "unit": "synthetic-failed.service",
                        }
                    ),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )

            # Group-readable runtime is accepted, world-readable runtime fails.
            (config / "notify-runtime.json").chmod(0o644)
            assert direct_route().returncode != 0
            assert receipt.read_bytes() == before
            (config / "notify-runtime.json").chmod(0o640)
            # A user-controlled route parent cannot authorize either destination.
            os.chown(config, 65534, 65534)
            assert direct_route().returncode != 0
            assert receipt.read_bytes() == before
            os.chown(config, 0, 65534)
            # Non-root wrapper ownership is refused by the real handler guard.
            os.chown(code / "notify-adapter", 65534, 65534)
            assert direct_route().returncode != 0
            assert receipt.read_bytes() == before
            os.chown(code / "notify-adapter", 0, 0)
            # Removing the fixture gate leaves no armed service or queued retry.
            marker.unlink()
            assert ctl("start", instance).returncode == 0
            assert receipt.read_bytes() == before
        finally:
            ctl("stop", instance)
            ctl("reset-failed", instance)
            assert unit.parent == Path("/run/systemd/system") and unit.name.startswith(
                tag
            )
            unit.unlink()
            ctl("daemon-reload")
        assert not unit.exists()
        assert ctl("is-active", instance).stdout.strip() == "inactive"
