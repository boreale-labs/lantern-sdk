# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT

"""What the telemetry file of the Python library's store holds for the rankings (SPEC.md § 5.10), for the test that the
same file opens on both sides (store_file_test.dart).

    python3 test/support/rankings.py read PATH
    python3 test/support/rankings.py write PATH RANKINGS

`read` prints the number of accounts and the uses of each entry, and the rankings kept, as one JSON document; `write`
fills the file with an entry whose user was told 3 accounts, and with RANKINGS. Every name in it is fictional.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "python" / "src"))

from lantern.server.rankings import Rankings  # noqa: E402
from lantern.server.sqlite_telemetry import SqliteTelemetry  # noqa: E402
from lantern.server.telemetry import StoredTelemetry  # noqa: E402


def read(path: str) -> None:
    with SqliteTelemetry(path) as store:
        entries, kept = [*store.entries()], store.rankings()
        assert Rankings.from_json(kept) is not None, "not rankings to the Python library"
        found = {
            "accounts": [e.rankings_accounts for e in entries],
            "uses": [[*e.uses] for e in entries],
            "rankings": kept,
        }
        print(json.dumps(found))


def write(path: str, rankings: str) -> None:
    with SqliteTelemetry(path) as store:
        entry = StoredTelemetry(
            user="ada",
            console="k7Xc2Rj9TqLw4VbZs81NfA",
            homebrew="org.example.exampleshelf",
            platform="switch",
            consent="Zk3vQ0s1T9bXhR7mWc2LpA",
            received="2026-12-22T19:30:00Z",
            device="Console",
            device_id="d_1",
            uses=("rankings",),
            sections=("play",),
            refused=(),
            stopped=(),
            size=10,
            rankings_accounts=3,
        )
        store.save(entry, {"app": {}}, None)
        store.keep_rankings(json.loads(rankings))


if __name__ == "__main__":
    {"read": read, "write": write}[sys.argv[1]](*sys.argv[2:])
