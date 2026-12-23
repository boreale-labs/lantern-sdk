# SPDX-License-Identifier: MIT
"""Reads and writes a file of events (SPEC.md § 18) with the Python library's SqliteEventHub, for
TestTheFilesOfThePythonStores.

    python3 testdata/events.py write|read FILE

`read` prints one JSON document of what the file holds, and whether the ids in it are tokens this library takes, sealed
with the secret both sides have. Every name in it is fictional."""

import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "python" / "src"))

from lantern._generated.models import Rating  # noqa: E402
from lantern.server.events import LibraryChange  # noqa: E402
from lantern.server.paging import Sealer, SinceTokens  # noqa: E402
from lantern.server.sqlite_events import SqliteEventHub  # noqa: E402

tokens = SinceTokens(Sealer(b"s" * 32))
action, path = sys.argv[1:]
with SqliteEventHub(path, keep=3) as hub:
    if action == "write":

        def token(seq: int) -> str:
            return tokens.give("s", "", 0, (hub.epoch, seq))

        hub.emit("sync", {"schema": 1, "collection": "wishes", "rev": 1}, token, scope="sync.read", user="lea")
        request = {"schema": 1, "platform": "switch", "title_id": "0100000000000001", "status": "Été"}
        about = {"scope": "requests", "user": "lea", "platform": "switch", "title_id": "0100000000000001"}
        hub.emit("request", request, token, **about)
        hub.emit("message", {"schema": 1, "id": "m_1", "from": "server", "unread": {"lea": 2}}, token, scope="messages")
        rated = (Rating(system="PEGI", rating="7", extra={"region": "EU"}),)
        changes = [LibraryChange("titles", "switch", "0100000000000001"), LibraryChange("homebrew", "ps5", None, rated)]
        hub.emit("library", {"schema": 1}, token, scope="library", changes=changes)
    else:
        kept = [dataclasses.asdict(e) for e in hub.after(0)]
        for e in kept:
            e["id"] = tokens.events("s", e["id"]) == (hub.epoch, e["seq"])
        print(json.dumps({"seq": hub.seq, "floor": hub.floor, "events": kept}))
