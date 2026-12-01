"""Read a verified room order through the existing deployment routing library."""

import argparse
import json
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--routing-directory", required=True, type=Path)
    parser.add_argument("room")
    args = parser.parse_args()
    if not args.routing_directory.is_absolute():
        raise SystemExit("Expected an absolute routing library directory")
    sys.path.insert(0, str(args.routing_directory))
    try:
        from routing_common import Drive, room_name, validate_order

        room = room_name(args.room)
        drive = Drive()
        match = drive.find(room)
        if not match:
            raise ValueError("No matching order")
        verified = validate_order(drive.read_order(match["id"]), room, full=True)
        print(
            json.dumps(
                {key: verified[key] for key in ("room", "requester", "ordered_by")}
            )
        )
    except Exception:  # noqa: BLE001 - prevent workflow data appearing in logs
        raise SystemExit("Unable to read a unique organizer order") from None


if __name__ == "__main__":
    main()
