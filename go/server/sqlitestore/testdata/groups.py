# SPDX-License-Identifier: MIT
"""Reads and writes a file of one account's devices together (SPEC.md § 28) with the Python library's SqliteGroups,
for TestTheFilesOfThePythonStores.

    python3 testdata/groups.py write|read FILE

`read` prints one JSON document of what the file holds. Every name in it is fictional."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "python" / "src"))

from lantern.server.groups import StoredGroupDocument  # noqa: E402
from lantern.server.sqlite_groups import SqliteGroups  # noqa: E402

action, path = sys.argv[1:]
with SqliteGroups(path) as store:
    if action == "write":
        store.keep(
            [
                StoredGroupDocument("lea", "org.example.frostline", "d_1", "day", 100, "c2VhbGVkIDE="),
                StoredGroupDocument("lea", "org.example.frostline", "d_2", "presence", 101, "c2VhbGVkIDI="),
            ]
        )
        store.saw("d_1", "2026-11-07T11:00:00Z")
    else:
        documents = sorted(store.documents("lea"), key=lambda d: d.device)
        print(
            json.dumps(
                {
                    "documents": [[d.homebrew, d.device, d.name, d.seq, d.sealed, d.change] for d in documents],
                    "change": store.change(),
                    "seen": store.seen("d_1"),
                }
            )
        )
