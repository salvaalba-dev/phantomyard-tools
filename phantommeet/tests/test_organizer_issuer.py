import base64
import json
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from phantommeet.organizer_issuer import native_routes, proof_link
from phantommeet.schedule import Window


@pytest.fixture
def issuer(tmp_path):
    org = tmp_path / "org.yaml"
    org.write_text(
        "humans:\n  - id: human\n    telegram_user_id: 931\n", encoding="utf-8"
    )
    key = tmp_path / "issuer.key"
    key.write_bytes(b"synthetic-key-for-test-only-0123456789")
    config = {
        "orgFile": org,
        "keyFile": key,
        "host": "meet.example.test",
        "issuer": "phantommeet",
        "listeners": {"1500": {"account": "alma", "persona": "alma"}},
        "orderLookup": [str(tmp_path / "verified-order")],
    }
    request = {
        "room": "isolated-room",
        "persona": "alma",
        "channel": "telegram",
        "sender": "931",
        "sent_at": int(time.time()),
    }
    order = {"room": "isolated-room", "requester": "human", "ordered_by": "alma"}
    return config, request, order


def issue(issuer, peer=(123, 1500, 1000)):
    config, request, order = issuer

    def lookup(argv, **_kwargs):
        assert argv == [*config["orderLookup"], request["room"]]
        return json.dumps(order)

    return proof_link(config, request, peer, get_pid=lambda account: 123, run=lookup)


def test_native_listener_and_verified_order_issue_room_bound_link(issuer):
    url = urlsplit(issue(issuer))
    assert (url.scheme, url.hostname, url.path) == (
        "https",
        "meet.example.test",
        "/isolated-room",
    )
    assert url.query.startswith("jwt=")


def test_order_requester_case_resolves_to_the_same_canonical_id(issuer):
    expected = issue(issuer)
    issuer[2]["requester"] = "Human"
    assert issue(issuer) == expected


def test_case_insensitive_requester_collision_fails_closed(issuer):
    with issuer[0]["orgFile"].open("a", encoding="utf-8") as org:
        org.write("  - id: Human\n    telegram_user_id: 932\n")
    with pytest.raises(ValueError):
        issue(issuer)


def test_native_routes_share_the_lookup_personas_and_jitsi_endpoint(issuer):
    config = issuer[0]
    config["listeners"]["1501"] = {"account": "pepa", "persona": "pepa"}
    assert native_routes(config) == [
        {"uid": 1500, "persona": "alma", "origin": "https://meet.example.test"},
        {"uid": 1501, "persona": "pepa", "origin": "https://meet.example.test"},
    ]
    config["listeners"]["1501"]["persona"] = "alma"
    with pytest.raises(ValueError):
        native_routes(config)


def test_only_successfully_authorized_links_register_room(issuer, monkeypatch):
    recorded = []
    monkeypatch.setattr(
        "phantommeet.organizer_issuer.record_issued_room",
        lambda directory, room: recorded.append((directory, room)),
    )
    issuer[0]["issuedRoomsDirectory"] = "/var/lib/phantommeet/organizers"
    issue(issuer)
    issuer[1]["sender"] = "932"
    with pytest.raises(ValueError):
        issue(issuer)
    assert recorded == [("/var/lib/phantommeet/organizers", "isolated-room")]


def test_scheduled_host_link_is_gated_and_expires_at_close(issuer, monkeypatch):
    config, request, order = issuer
    config["scheduleDirectory"] = "/meet/windows"
    request["room"] = order["room"] = "pm-s-test"
    now = request["sent_at"]
    monkeypatch.setattr("phantommeet.organizer_issuer.time.time", lambda: now)
    for window in (Window(now + 1, now + 60, "alma"), Window(now - 60, now, "alma")):
        monkeypatch.setattr(
            "phantommeet.organizer_issuer.read_window", lambda *_, value=window: value
        )
        with pytest.raises(ValueError, match="outside"):
            issue(issuer)
    monkeypatch.setattr(
        "phantommeet.organizer_issuer.read_window",
        lambda *_: Window(now, now + 60, "alma"),
    )
    payload = parse_qs(urlsplit(issue(issuer)).query)["jwt"][0].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert claims["exp"] == claims["context"]["user"]["phantommeet_expires"] == now + 60


@pytest.mark.parametrize("peer", [(999, 1500, 1000), (123, 1501, 1000)])
def test_rejects_other_process_or_user(issuer, peer):
    with pytest.raises(ValueError):
        issue(issuer, peer)


@pytest.mark.parametrize(
    ("source", "field", "value"),
    [
        (1, "persona", "pepa"),
        (1, "sender", "932"),
        (1, "sent_at", 1),
        (2, "room", "another-room"),
        (2, "ordered_by", "pepa"),
        (2, "requester", "another"),
    ],
)
def test_rejects_mismatched_sender_persona_or_order(issuer, source, field, value):
    issuer[source][field] = value
    with pytest.raises(ValueError):
        issue(issuer)
