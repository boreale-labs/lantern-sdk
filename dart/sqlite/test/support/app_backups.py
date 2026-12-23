# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT

"""Reads and writes a folder of the apps' own backups (SPEC.md § 9.5) with the Python library's `FileAppBackups`, for
the test that the same folder opens on both sides (store_file_test.dart).

    python3 test/support/app_backups.py read|write FOLDER

`read` prints one JSON document of what the folder holds; `write` fills it with what the Dart test expects to read.
Every name and key in it is fictional.
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "python" / "src"))

from lantern._generated.models import AppBackup  # noqa: E402
from lantern.server.app_backups import FileAppBackups  # noqa: E402

DATA = b"a picture"


def sealed(backup_id: str, homebrew: str) -> AppBackup:
    return AppBackup.from_json(
        {
            "platform": "switch",
            "homebrew": homebrew,
            "backup_id": backup_id,
            "created": "2026-11-07T11:00:00Z",
            "size": len(DATA),
            "sha256": hashlib.sha256(DATA).hexdigest(),
            "device": "Console du salon d'été",
            "device_id": "d_1",
            "encryption": {"scheme": "lantern-app-e2e-1", "key_id": "0a1b2c3d4e5f6071"},
        }
    )


def main() -> None:
    action, folder = sys.argv[1:]
    store = FileAppBackups(folder)
    if action == "write":
        store.keep("lea", sealed("b_1", "org.example.exampleshelf"), DATA)
        store.keep("ada", sealed("b_2", "org.example.exampleshelf"), DATA)
        store.keep("lea", sealed("b_3", "org.example.frostline-notes"), DATA)
        store.drop("ada", {"b_2"})
        return
    print(json.dumps({"index": store.index, "lea": [b.entry.to_json() for b in store.backups("lea")]}))
    for backup in store.backups("lea"):
        file = store.archive("lea", backup.entry.backup_id)
        assert file is not None
        print(Path(file.path).read_bytes().decode())


if __name__ == "__main__":
    main()
