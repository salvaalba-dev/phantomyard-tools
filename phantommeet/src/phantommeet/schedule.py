"""The schedule shared by the invitation writer, web page and Jitsi."""

import os
import re
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .organizer_link import ROOM

PREFIX = "pm-s-"
ACCESS_PATH = "/phantommeet/access"
PERSONA = re.compile(r"[a-z0-9_-]{1,48}")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})")
RECORD = re.compile(r"([0-9]{1,12}) ([0-9]{1,12}) ([a-z0-9_-]{1,48})\n")


@dataclass(frozen=True)
class Window:
    opens: int
    closes: int
    persona: str

    def __post_init__(self):
        if not 0 <= self.opens < self.closes <= 253402300799 or not PERSONA.fullmatch(
            self.persona
        ):
            raise ValueError("Invalid meeting window")

    def contains(self, now):
        return self.opens <= now < self.closes

    def record(self):
        return f"{self.opens} {self.closes} {self.persona}\n"


def plan(start, end, opening_minutes, persona):
    if not DATE.fullmatch(start) or not DATE.fullmatch(end):
        raise ValueError("Scheduled start and end require an explicit time zone")
    if type(opening_minutes) is not int or not 0 <= opening_minutes <= 1440:
        raise ValueError("Opening margin must be between 0 and 1440 minutes")
    starts = int(datetime.fromisoformat(start.replace("Z", "+00:00")).timestamp())
    closes = int(datetime.fromisoformat(end.replace("Z", "+00:00")).timestamp())
    if closes <= starts:
        raise ValueError("Meeting end must follow the start")
    return Window(starts - opening_minutes * 60, closes, persona)


def _record_path(directory, room):
    if not ROOM.fullmatch(room) or not room.startswith(PREFIX):
        raise ValueError("Invalid scheduled room")
    root = Path(directory)
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError("Expected an absolute operator-owned schedule directory")
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("Expected an operator-owned schedule directory")
    return root / room


def read_window(directory, room):
    file = _record_path(directory, room)
    info = file.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
        or info.st_size > 80
    ):
        raise ValueError("Invalid meeting window file")
    match = RECORD.fullmatch(file.read_text(encoding="ascii"))
    if not match:
        raise ValueError("Malformed meeting window")
    return Window(int(match[1]), int(match[2]), match[3])


class ScheduleConflict(ValueError):
    def __init__(self, next_window):
        super().__init__("The meeting window is occupied")
        self.next_window = next_window


def next_free_window(requested, windows):
    opens, closes = requested.opens, requested.closes
    for window in sorted(windows, key=lambda window: window.opens):
        if window.opens >= closes:
            break
        if opens < window.closes:
            closes += window.closes - opens
            opens = window.closes
    return Window(opens, closes, requested.persona)


@contextmanager
def reserve_window(directory, room, window, *, allow_concurrent=0, check_only=False):
    """Serialize availability checks, order writes and publication across callers."""
    import fcntl

    if type(allow_concurrent) is not int or allow_concurrent not in (0, 1):
        raise ValueError("allowConcurrentMeetings must be 0 or 1")
    file = _record_path(directory, room)
    fd = os.open(file.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            existing = read_window(directory, room)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if existing != window:
                raise ValueError("An existing room has a different window")
        elif allow_concurrent == 0:
            occupied = (
                read_window(directory, entry.name)
                for entry in file.parent.iterdir()
                if entry.name.startswith(PREFIX) and ROOM.fullmatch(entry.name)
            )
            available = next_free_window(window, occupied)
            if available != window:
                raise ScheduleConflict(available)
        yield existing is not None
        if existing is None and not check_only:
            publish_window(directory, room, window)
    finally:
        os.close(fd)


def publish_window(directory, room, window):
    """Make a complete window visible atomically, accepting identical retries."""
    file = _record_path(directory, room)
    with tempfile.NamedTemporaryFile(dir=file.parent, prefix=".window-") as staged:
        staged.write(window.record().encode("ascii"))
        staged.flush()
        os.fchmod(staged.fileno(), 0o644)
        try:
            os.link(staged.name, file)
        except FileExistsError:
            if read_window(directory, room) != window:
                raise ValueError("An existing room has a different window") from None
