# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT

"""Reads and writes a file of events (SPEC.md § 18) with the Python library's `SqliteEventHub`, for the test that the
same file opens on both sides (store_file_test.dart).

    python3 test/support/events.py read|write PATH

`read` prints one JSON document of what the file holds; `write` fills it with what the Dart test expects to read.
Every name and title in it is fictional.
"""

import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "python" / "src"))

from lantern._generated.models import Rating  # noqa: E402
from lantern.server.events import LibraryChange  # noqa: E402
from lantern.server.sqlite_events import SqliteEventHub  # noqa: E402

TITLE = "0100ABCD00010000"


def fill(hub: SqliteEventHub) -> None:
    def save() -> None:
        hub.emit(
            "save",
            {"schema": 1, "title_id": TITLE, "device": "été"},
            lambda _: "s_first",
            scope="saves",
            user="lea",
            platform="switch",
            title_id=TITLE,
        )

    save()
    hub.emit(
        "library",
        {"schema": 1},
        lambda _: "s_second",
        scope="library",
        changes=[
            LibraryChange("apps", "switch", TITLE),
            LibraryChange("homebrew", "switch", None, (Rating(system="pegi", rating="12", extra={"since": 2026}),)),
        ],
    )
    save()


def main() -> None:
    action, path = sys.argv[1:]
    with SqliteEventHub(path, keep=2) as hub:
        if action == "write":
            fill(hub)
            return
        events = [dataclasses.asdict(e) for e in hub.after(0)]
        print(json.dumps({"epoch": hub.epoch, "seq": hub.seq, "floor": hub.floor, "events": events}))


if __name__ == "__main__":
    main()
