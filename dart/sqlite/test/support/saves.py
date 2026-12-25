# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT

"""Reads and writes a folder of save backups (SPEC.md § 9) with the Python library's `FileSaveStore`, for the test that
the same folder opens on both sides (store_file_test.dart).

    python3 test/support/saves.py read|write FOLDER

`read` prints one JSON document of what the folder holds; `write` fills it with what the Dart test expects to read.
Every name and key in it is fictional.
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "python" / "src"))

from lantern._generated.models import Save  # noqa: E402
from lantern.server.saves import FileSaveStore, UploadSession  # noqa: E402

DATA = b"a picture"


def archived(save_id: str) -> Save:
    return Save.from_json(
        {
            "platform": "switch",
            "title_id": "0100ABCD00010000",
            "save_id": save_id,
            "created": "2026-11-07T11:00:00Z",
            "size": len(DATA),
            "sha256": hashlib.sha256(DATA).hexdigest(),
            "slot": "main",
            "kind": "account",
            "game_version_code": 65536,
            "note": "Avant l'été",
            "device": "Console du salon d'été",
            "encryption": {"scheme": "lantern-save-e2e-1", "key_id": "0a1b2c3d4e5f6071"},
        }
    )


def sending(upload_id: str) -> UploadSession:
    return UploadSession(upload_id, "lea", archived("s_0"), "2026-11-07T12:00:00Z")


def main() -> None:
    action, folder = sys.argv[1:]
    store = FileSaveStore(folder)
    if action == "write":
        store.keep("lea", archived("s_1"), DATA)
        store.keep("ada", archived("s_2"), DATA)
        store.open_upload(sending("u_1"))
        store.append("u_1", DATA)
        store.keep_upload("u_1", archived("s_3"))
        store.drop("ada", "s_2")
        store.open_upload(sending("u_2"))
        store.append("u_2", DATA[:4])
        return
    print(json.dumps({"index": store.index, "lea": [s.to_json() for s in store.saves("lea")]}))
    for upload in store.uploads():
        print(upload.id, upload.user, upload.expires, upload.offset, json.dumps(upload.save.to_json()))
    for save in store.saves("lea"):
        file = store.archive("lea", save.save_id)
        assert file is not None
        print(Path(file.path).read_bytes().decode())


if __name__ == "__main__":
    main()
