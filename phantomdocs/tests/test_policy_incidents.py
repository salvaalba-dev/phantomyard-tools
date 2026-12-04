import json
import subprocess
import sys
from pathlib import Path

import pytest

from phantomdocs import workflow_policy_alert as alert
from phantomdocs import workflow_policy_alert_routes as routes
from phantomdocs import workflow_policy_incidents as incidents

BOOT = "a" * 32
NEXT_BOOT = "b" * 32
REFRESH = "example-policy-refresh.service"
COLLECT = "example-policy-collect.service"
CONFIG = {
    "schema_version": 1,
    "host": "synthetic.invalid",
    "telegram_chat": "123",
    "mail_to": "alerts@example.invalid",
    "telegram_handler": "/example/telegram",
    "mail_handler": "/example/mail",
}


def observation(
    unit, invocation, *, healthy=False, cause="POLICY_SOURCE_DRIFT", cycle=30
):
    return unit, "example", cause, f"{invocation:032x}", cycle, healthy


def assert_hourly_limit(times):
    assert times == sorted(times)
    assert all(later - earlier > 3600 for earlier, later in zip(times, times[4:]))


def test_persistent_units_timeout_retries_and_reboot_reach_but_never_exceed_four(
    tmp_path, monkeypatch
):
    telegram = []
    notifications = []
    current_time = 0
    boot_offset = 0

    def clock():
        return (current_time - boot_offset) * incidents.SECOND

    def transport(handler, payload):
        if payload["channel"] == "telegram":
            telegram.append(current_time)
            if len(telegram) <= 6:
                # The provider may already have accepted the send.
                raise subprocess.TimeoutExpired(handler, 25)
        return "mock:accepted"

    monkeypatch.setattr(routes, "_deliver", transport)

    def send(unit, incident, _lock):
        notifications.append(incident)
        routes.route(
            CONFIG,
            dict(schema_version=2, kind="policy-unit-failed", unit=unit, **incident),
            state="failed",
        )

    incidents.pulse(tmp_path, send, initialize=True, boot=BOOT, clock=clock)
    for current_time in range(0, 24 * 3600, 30):
        boot = BOOT
        if current_time >= 2730:
            boot = NEXT_BOOT
            boot_offset = 2730
        incidents.pulse(
            tmp_path,
            send,
            observation=observation(REFRESH, current_time),
            boot=boot,
            clock=clock,
        )
        if current_time % 300 == 0:
            incidents.pulse(
                tmp_path,
                send,
                observation=observation(COLLECT, current_time, cycle=300),
                boot=boot,
                clock=clock,
            )
        incidents.pulse(tmp_path, send, boot=boot, clock=clock)

    assert telegram[:4] == [0, 900, 1800, 2700]
    assert telegram[4] == 6330
    assert len(telegram) > 20
    assert_hourly_limit(telegram)
    assert len({row["notification_id"] for row in notifications[:7]}) == 1
    assert len({row["incident_id"] for row in notifications}) == 1
    assert notifications[1]["units"] == [REFRESH, COLLECT]
    assert notifications[-1]["phase"] == "reminder"


def test_probe_budget_is_shared_across_independent_processes_and_crash(tmp_path):
    marks = tmp_path / "attempts"
    code = """
import os
import sys
from pathlib import Path
from phantomdocs.workflow_policy_incidents import SECOND, pulse
folder, stamp, action = sys.argv[1:]
def send(unit, event, fd):
    with (Path(folder) / 'attempts').open('a') as log:
        log.write(stamp + '\\n')
    if action == 'crash':
        os._exit(17)
print(pulse(folder, send, boot='a' * 32, clock=lambda: int(stamp) * SECOND,
            initialize=action == 'init', probe='synthetic.service'))
"""

    def start(at, action="send"):
        return subprocess.Popen(
            [sys.executable, "-c", code, str(tmp_path), str(at), action],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def check(process, code=0):
        output, error = process.communicate(timeout=30)
        assert process.returncode == code, (output, error)
        return output.strip()

    assert check(start(0, "init")) == "initialized"
    check(start(0, "crash"), 17)
    for at in (10, 909, 910, 1810, 2710, 3600, 3610, 3611):
        workers = [start(at) for _ in range(5)]
        outcomes = [check(worker) for worker in workers]
        assert outcomes.count("acknowledged") <= 1
    times = list(map(int, marks.read_text().splitlines()))
    assert times == [0, 910, 1810, 2710, 3611]
    assert_hourly_limit(times)


def test_missing_corrupt_or_backdated_state_blocks_delivery(tmp_path):
    def send(*_args):
        pytest.fail("unavailable state may not reach the handler")

    def pulse(now, **options):
        return incidents.pulse(tmp_path, send, clock=lambda: now, boot=BOOT, **options)

    with pytest.raises(OSError):
        pulse(5, probe=REFRESH)
    pulse(5, initialize=True)
    with pytest.raises(ValueError, match="clock moved backward"):
        pulse(4, probe=REFRESH)
    state = tmp_path / incidents.STATE_NAME
    state.write_text("{}")
    with pytest.raises(ValueError, match="invalid incident state"):
        pulse(5, probe=REFRESH)
    state.unlink()
    with pytest.raises(OSError):
        pulse(5, probe=REFRESH)
    with pytest.raises(FileExistsError):
        pulse(5, initialize=True)


def test_recovery_requires_distinct_health_checks_for_all_affected_units(tmp_path):
    sent = []

    def send(_unit, incident, _lock):
        sent.append(incident)

    def pulse(at, obs=None, **options):
        return incidents.pulse(
            tmp_path,
            send,
            observation=obs,
            boot=BOOT,
            clock=lambda: at * incidents.SECOND,
            **options,
        )

    pulse(0, initialize=True)
    pulse(0, observation(REFRESH, 1))
    pulse(5, observation(COLLECT, 2, cycle=300))
    pulse(10, observation(REFRESH, 3, healthy=True))
    pulse(40, observation(REFRESH, 3, healthy=True))
    pulse(41, observation(REFRESH, 4, healthy=True))
    pulse(100, observation(COLLECT, 5, healthy=True, cycle=300))
    pulse(250, observation(COLLECT, 6, cycle=300))
    pulse(251, observation(COLLECT, 7, healthy=True, cycle=300))
    pulse(551, observation(COLLECT, 8, healthy=True, cycle=300))
    pulse(900)
    assert [row["phase"] for row in sent] == ["opening"]
    pulse(901, observation(REFRESH, 9, healthy=True))
    pulse(931, observation(REFRESH, 10, healthy=True))
    assert [row["phase"] for row in sent] == ["opening", "recovery"]
    assert sent[0]["incident_id"] == sent[1]["incident_id"]
    pulse(950, observation(REFRESH, 11))
    pulse(1831)
    assert sent[-1]["phase"] == "opening"
    assert sent[-1]["incident_id"] != sent[0]["incident_id"]


def test_cli_persists_suspicion_and_ignores_duplicate_invocation(tmp_path, monkeypatch):
    sent = []
    original = incidents.pulse
    monkeypatch.setattr(
        incidents, "pulse", lambda *a, **kw: original(*a, boot=BOOT, **kw)
    )
    monkeypatch.setattr(alert, "notify", lambda *a, **kw: sent.append((a, kw)))

    def run(*options):
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "alert",
                "--state-dir",
                str(tmp_path),
                "--handler",
                "/example/router",
                *options,
            ],
        )
        alert.main()

    def report(invocation, *options):
        run("--unit", REFRESH, "--invocation-id", f"{invocation:032x}", *options)

    run("--initialize-state")
    report(1)
    report(1)
    report(2, "--healthy")
    report(3)
    assert not sent
    report(4)
    assert sent[0][1]["incident"]["phase"] == "opening"
    state = json.loads((Path(tmp_path) / incidents.STATE_NAME).read_text())
    assert len(state["attempts"]) == 1
