import base64
import hashlib
import hmac
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from phantommeet.organizer_link import organizer_link

ORG = {
    "humans": [
        {"id": "operator", "telegram_user_id": 931, "npub": "synthetic-npub"},
        {"id": "another", "telegram_user_id": 932},
    ]
}
EVIDENCE = {
    "room": "test-meeting",
    "organizer": "operator",
    "sender_channel": "telegram",
    "sender_id": "931",
}
KEY = b"synthetic-key-for-test-only-0123456789"
CONFIG = {
    "host": "meet.example.test",
    "issuer": "phantommeet",
    "key": KEY,
    "now": 1800000000,
}


def decode(encoded):
    return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))


def test_link_binds_phantomorg_human_without_exposing_channel_identity():
    url = urlsplit(organizer_link(ORG, EVIDENCE, **CONFIG))
    assert url.path == "/test-meeting"
    header, payload, signature = parse_qs(url.query)["jwt"][0].split(".")
    assert (
        decode(signature)
        == hmac.new(KEY, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    )
    claims = json.loads(decode(payload))
    assert claims["room"] == "test-meeting"
    assert claims["exp"] - claims["iat"] == 600
    assert set(claims["context"]["user"]) == {
        "id",
        "moderator",
        "phantommeet_organizer",
        "phantommeet_expires",
    }
    assert claims["context"]["user"]["moderator"] is True
    alternate = dict(EVIDENCE, sender_channel="nostr", sender_id="synthetic-npub")
    other_url = urlsplit(organizer_link(ORG, alternate, **CONFIG))
    assert parse_qs(url.query)["jwt"] == parse_qs(other_url.query)["jwt"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"room": "*"},
        {"organizer": "another"},
        {"sender_id": "932"},
        {"sender_id": "operator"},
        {"sender_channel": "email"},
    ],
)
def test_link_rejects_mismatched_sender_and_room(overrides):
    with pytest.raises(ValueError):
        organizer_link(ORG, dict(EVIDENCE, **overrides), **CONFIG)


def test_link_preserves_https_port_but_signs_only_the_jitsi_domain():
    url = urlsplit(
        organizer_link(ORG, EVIDENCE, **dict(CONFIG, host="meet.example.test:8791"))
    )
    assert url.port == 8791
    _, payload, _ = parse_qs(url.query)["jwt"][0].split(".")
    assert json.loads(decode(payload))["sub"] == "meet.example.test"


@pytest.mark.parametrize(
    "host",
    ["meet.example.test:0443", "meet.example.test:443", "meet.example.test:65536"],
)
def test_link_rejects_invalid_or_noncanonical_ports(host):
    with pytest.raises(ValueError):
        organizer_link(ORG, EVIDENCE, **dict(CONFIG, host=host))
