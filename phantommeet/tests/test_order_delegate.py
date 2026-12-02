import os
import subprocess
import sys
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from phantommeet import order_delegate
from phantommeet.order_delegate import writer_argv

CONFIG = {
    "writer": [sys.executable, "/opt/orders/writer.py"],
    "listeners": {"1500": {"persona": "organizer"}},
}
ORG = {
    "departments": [{"id": "operations"}, {"id": "finance"}],
    "roles": [{"id": "staff", "department": "operations"}, {"id": "external"}],
    "actors": [{"id": "organizer", "role": "staff"}],
    "humans": [
        {
            "id": "host",
            "role": "external",
            "counterpart_persona": "organizer",
            "telegram_user_id": 11,
        },
        {"id": "member", "role": "staff", "npub": "example"},
        {"id": "stranger", "role": "external", "telegram_user_id": 12},
    ],
}
ORDER = {
    "room": "test-room",
    "title": "-literal title",
    "requester": "Host",
    "department": "operations",
    "ordered_by": "organizer",
}


def test_delegate_uses_current_department_and_canonical_requester():
    assert writer_argv(CONFIG, ORG, 1500, ORDER) == [
        *CONFIG["writer"],
        "--room=test-room",
        "--title=-literal title",
        "--requester=host",
        "--department=operations",
        "--ordered-by=organizer",
    ]
    assert "--requester=member" in writer_argv(
        CONFIG, ORG, 1500, dict(ORDER, requester="member")
    )


@pytest.mark.parametrize(
    ("uid", "changes"),
    [
        (1501, {}),
        (1500, {"department": "finance"}),
        (1500, {"ordered_by": "other"}),
        (1500, {"requester": "stranger"}),
        (1500, {"room": "../other"}),
    ],
)
def test_delegate_rejects_out_of_scope_requests(uid, changes):
    with pytest.raises(ValueError):
        writer_argv(CONFIG, ORG, uid, dict(ORDER, **changes))


def test_office_grant_requires_the_exact_verified_person_role_and_department():
    org = deepcopy(ORG)
    chair = org["humans"][2]
    chair["role"] = "Board Chair"
    org["humans"].append(dict(chair, id="other-chair", telegram_user_id=13))
    config = deepcopy(CONFIG)
    grant = {"requester": "stranger", "role": "Board Chair", "department": "operations"}
    config["listeners"]["1500"]["requesterGrants"] = [grant]
    order = dict(ORDER, requester="Stranger")
    assert "--requester=stranger" in writer_argv(config, org, 1500, order)
    with pytest.raises(ValueError):
        writer_argv(config, org, 1500, dict(order, requester="other-chair"))
    org["roles"][0]["department"] = "finance"
    with pytest.raises(ValueError):
        writer_argv(config, org, 1500, dict(order, department="finance"))
    org["roles"][0]["department"] = "operations"
    chair["role"] = "Former Chair"
    with pytest.raises(ValueError):
        writer_argv(config, org, 1500, order)
    chair["role"] = "Board Chair"
    del chair["telegram_user_id"]
    with pytest.raises(ValueError):
        writer_argv(config, org, 1500, order)
    del grant["department"]
    with pytest.raises(ValueError, match="Invalid verified requester grants"):
        writer_argv(config, org, 1500, ORDER)


@pytest.mark.skipif(sys.platform != "linux", reason="Scheduled delegate is Linux-only")
def test_legacy_scheduled_order_uses_shared_window_and_existing_workspace(
    tmp_path, monkeypatch
):
    import json
    import pwd

    import yaml

    config = deepcopy(CONFIG)
    org = deepcopy(ORG)
    org["humans"][0]["name"] = "Verified Host"
    config.update(
        orgFile="/test/org.yaml",
        legacyInvitationCatalog="/test/catalog.json",
        invitationPersonalKeyFile="/test/personal.key",
        scheduleDirectory=str(tmp_path),
        allowConcurrentMeetings=0,
    )
    config["listeners"]["1500"].update(
        legacyInvitation={"role": "staff", "department": "operations"},
        legacyScheduledWriter={
            "credentialsFile": "/test/credentials.json",
            "subject": "project@example.org",
        },
    )
    files = {
        "/test/writer.json": json.dumps(config),
        "/test/org.yaml": yaml.safe_dump(org),
        "/test/catalog.json": json.dumps(
            {"departments": {"operations": {}, "finance": {}}}
        ),
    }
    monkeypatch.setattr(order_delegate, "_read_operator_file", lambda p: files[str(p)])
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        pwd,
        "getpwuid",
        lambda uid: SimpleNamespace(
            pw_name="delegate", pw_gid=1600, pw_dir="/home/delegate"
        ),
    )
    monkeypatch.setattr(os, "getgrouplist", lambda name, gid: [gid, 1700])
    monkeypatch.setenv("SUDO_UID", "1500")
    lstat = Path.lstat

    def operator_owned_test_record(path):
        info = lstat(path)
        if path == tmp_path or path.parent == tmp_path:
            info = os.stat_result((*info[:4], 0, *info[5:]))
        return info

    monkeypatch.setattr(Path, "lstat", operator_owned_test_record)
    calls = []

    def writer(argv, **kwargs):
        calls.append((argv, kwargs))
        if "--title=fail" in argv:
            raise subprocess.CalledProcessError(1, argv)

    monkeypatch.setattr(subprocess, "run", writer)

    def schedule(
        room,
        *,
        title="test",
        department="operations",
        requester="Verified Host",
        check=False,
    ):
        args = [
            "/test/writer.json",
            "--legacy-scheduled-order",
            f"--room={room}",
            f"--title={title}",
            f"--requester={requester}",
            f"--department={department}",
            "--ordered-by=organizer",
            "--starts-at=2030-01-01T10:00:00Z",
            "--ends-at=2030-01-01T10:02:00Z",
            "--opening-minutes=0",
        ]
        if check:
            args.append("--check-only")
        return order_delegate.main(args)

    assert schedule("pm-s-check", check=True) == 0
    assert "--dry-run" in calls[-1][0]
    assert not list(tmp_path.iterdir())
    assert schedule("pm-s-failed", title="fail") == 2
    assert not list(tmp_path.iterdir())
    assert schedule("pm-s-created") == 0
    argv, execution = calls[-1]
    assert "--requester=host" in argv
    assert execution["user"] == 1500
    assert execution["group"] == 1600
    assert execution["env"]["GOOGLE_WORKSPACE_SUBJECT"] == "project@example.org"
    assert (
        execution["env"]["GOOGLE_APPLICATION_CREDENTIALS"] == "/test/credentials.json"
    )
    assert schedule("pm-s-conflict") == 2
    assert schedule("pm-s-other-dept", department="finance") == 2
    assert schedule("pm-s-bad-requester", requester="unknown") == 2
    assert len(calls) == 3
    assert [entry.name for entry in tmp_path.iterdir()] == ["pm-s-created"]
