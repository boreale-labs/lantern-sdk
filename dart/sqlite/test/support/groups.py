# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT

"""Reads the groups file the Dart store wrote, and writes into it, with the Python library's store."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "python" / "src"))

from lantern.server.groups import StoredGroupDocument  # noqa: E402
from lantern.server.sqlite_groups import SqliteGroups  # noqa: E402

with SqliteGroups(sys.argv[1]) as store:
    for d in store.documents("lea"):
        print(d.device, d.name, d.seq, d.change)
    store.keep([StoredGroupDocument("lea", "org.example.frostline", "d_py", "day", 8, "c2VhbGVk")])
