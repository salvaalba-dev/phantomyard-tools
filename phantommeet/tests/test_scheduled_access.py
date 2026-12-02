import pytest

from phantommeet.schedule import Window, plan
from phantommeet.scheduled_access import application


@pytest.mark.parametrize("margin", [5, 10, 30, 60])
def test_window_uses_explicit_time_zone_and_exclusive_close(margin):
    window = plan(
        "2027-01-05T15:00:00+01:00", "2027-01-05T15:30:00+01:00", margin, "agent"
    )
    assert window.closes - window.opens == (30 + margin) * 60
    assert not window.contains(window.opens - 1)
    assert window.contains(window.opens)
    assert window.contains(window.closes - 1)
    assert not window.contains(window.closes)


def test_times_without_zone_and_reverse_window_are_refused():
    with pytest.raises(ValueError):
        plan("2027-01-05T15:00:00", "2027-01-05T15:30:00+01:00", 10, "agent")
    with pytest.raises(ValueError):
        plan("2027-01-05T15:00:00Z", "2027-01-05T15:30:00+01:00", 10, "agent")


@pytest.mark.parametrize(
    ("now", "status"),
    [(99, "403 Forbidden"), (100, "200 OK"), (199, "200 OK"), (200, "410 Gone")],
)
@pytest.mark.parametrize("role", ["guest", "host"])
def test_public_access_links_at_window_boundaries(now, status, role):
    config = {
        "jitsiHost": "meet.example.test",
        "scheduleDirectory": "/var/lib/meet/windows",
        "telegramUsernames": {"agent": "ExampleMeetingBot"},
    }
    app = application(
        config, clock=lambda: now, lookup=lambda *_: Window(100, 200, "agent")
    )
    response = {}
    body = b"".join(
        app(
            {
                "PATH_INFO": f"/phantommeet/access/{role}/pm-s-test",
                "REQUEST_METHOD": "GET",
            },
            lambda status, headers: response.update(
                status=status, headers=dict(headers)
            ),
        )
    )
    assert response["status"] == status
    assert response["headers"]["Cache-Control"] == "no-store"
    assert b"jwt" not in body
    guest = b"https://meet.example.test/pm-s-test"
    host = b"https://t.me/ExampleMeetingBot?text=%2Fjitsihost+pm-s-test"
    assert (guest in body) is (status == "200 OK" and role == "guest")
    assert (host in body) is (status == "200 OK" and role == "host")
