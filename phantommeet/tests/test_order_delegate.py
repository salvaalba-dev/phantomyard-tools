import sys

import pytest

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
