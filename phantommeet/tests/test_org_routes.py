import sys
from copy import deepcopy

import pytest

from phantommeet.order_delegate import writer_argv
from phantommeet.org_routes import derive_routes
from phantommeet.schedule import Window
from phantommeet.scheduled_access import application


@pytest.fixture
def deployment():
    org = {
        "departments": [{"id": "projects"}, {"id": "training"}],
        "roles": [
            {"id": "coordinator", "department": "projects"},
            {"id": "trainer", "department": "training"},
        ],
        "actors": [
            {"id": "project", "role": "coordinator", "telegram_bot": "@Project_Bot"},
            {"id": "trainer", "role": "trainer"},
        ],
        "humans": [{"id": "host", "role": "coordinator", "telegram_user_id": 11}],
        "policies": {"phantommeet": {"convening_roles": ["coordinator", "trainer"]}},
    }
    common = {"orgFile": "/srv/org.yaml", "scheduleDirectory": "/srv/schedule"}
    writer = {**common, "writer": [sys.executable], "listeners": {}}
    issuer = {
        **common,
        "host": "meet.example.test",
        "listeners": {
            "1500": {"account": "service-a", "persona": "project"},
            "1600": {"account": "service-b", "persona": "trainer"},
        },
    }
    access = {
        "jitsiHost": issuer["host"],
        "scheduleDirectory": common["scheduleDirectory"],
        "telegramUsernames": {"legacy": "Legacy_Bot"},
    }
    return org, writer, issuer, access


def test_routes_are_scoped_idempotent_and_removed_after_revocation(deployment):
    org, writer, issuer, access = deployment
    result = derive_routes(*deployment)
    assert set(result["writer"]["listeners"]) == {"1500", "1600"}
    assert result["access"]["telegramUsernames"] == {
        "project": "Project_Bot",
        "legacy": "Legacy_Bot",
    }
    assert derive_routes(org, result["writer"], issuer, result["access"]) == result

    revoked = deepcopy(org)
    revoked["policies"]["phantommeet"]["convening_roles"] = ["trainer"]
    result = derive_routes(revoked, result["writer"], issuer, result["access"])
    assert set(result["writer"]["listeners"]) == {"1600"}
    assert result["access"]["telegramUsernames"] == {"legacy": "Legacy_Bot"}
    assert writer["listeners"] == {}
    assert access["telegramUsernames"] == {"legacy": "Legacy_Bot"}


def test_delegate_checks_managed_policy_and_requester_on_each_order(deployment):
    org, *_ = deployment
    writer = derive_routes(*deployment)["writer"]
    order = {
        "room": "example-room",
        "title": "Project review",
        "department": "projects",
        "requester": "host",
        "ordered_by": "project",
    }
    assert "--department=projects" in writer_argv(writer, org, 1500, order)
    with pytest.raises(ValueError, match="department"):
        writer_argv(writer, org, 1500, dict(order, department="training"))
    with pytest.raises(ValueError, match="order or persona"):
        writer_argv(writer, org, 1600, order)
    org["humans"][0]["role"] = "trainer"
    with pytest.raises(ValueError, match="no verified route"):
        writer_argv(writer, org, 1500, order)
    del org["policies"]["phantommeet"]
    with pytest.raises(ValueError, match="no longer authorized"):
        writer_argv(writer, org, 1500, order)


def test_conflicting_local_route_is_refused(deployment):
    org, writer, issuer, access = deployment
    access["telegramUsernames"]["project"] = "Other_Bot"
    with pytest.raises(ValueError, match="differs from PhantomOrg"):
        derive_routes(org, writer, issuer, access)


def test_generated_contact_is_used_by_the_host_page(deployment, tmp_path):
    access = derive_routes(*deployment)["access"]
    access["scheduleDirectory"] = str(tmp_path)
    app = application(
        access, clock=lambda: 150, lookup=lambda *_: Window(100, 200, "project")
    )
    statuses = []
    body = b"".join(
        app(
            {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/phantommeet/access/host/example-room",
            },
            lambda status, _: statuses.append(status),
        )
    )
    assert statuses == ["200 OK"]
    assert b"https://t.me/Project_Bot?text=%2Fjitsihost+example-room" in body
