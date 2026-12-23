"""Reads and writes the folders that keep saves (SPEC.md § 9) and the apps' own backups (§ 9.5) with the Python library's
stores, for the C# test that the same folder opens on both sides (FolderStoreTests.cs).

    python3 folder_stores.py read|write saves|app-backups FOLDER

`read` prints one JSON document of what the folder holds, then the bytes of its archives; `write` fills it with what the
C# test expects to read. Every name and key in it is fictional.
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "python" / "src"))

from lantern._generated.models import AppBackup, Save
from lantern.server.app_backups import FileAppBackups
from lantern.server.saves import FileSaveStore, UploadSession

DATA = b"a backup"
CREATED, EXPIRES = "2026-11-07T11:00:00Z", "2026-11-08T11:00:00Z"
SEALED = {"scheme": "lantern-app-e2e-1", "key_id": "0a1b2c3d4e5f6071"}


def held() -> dict[str, object]:
    return {"platform": "switch", "created": CREATED, "size": len(DATA), "sha256": hashlib.sha256(DATA).hexdigest()}


def save(save_id: str) -> Save:
    return Save.from_json({**held(), "title_id": "0100000000000001", "save_id": save_id, "note": "avant l'été"})


def backup(backup_id: str) -> AppBackup:
    more = {"homebrew": "org.example.exampleshelf", "device": "Console du salon d'été", "device_id": "d_1"}
    return AppBackup.from_json({**held(), **more, "backup_id": backup_id, "encryption": SEALED})


def write_saves(store: FileSaveStore) -> None:
    store.keep("lea", save("s_1"), DATA)
    store.keep("ada", save("s_2"), DATA)
    for upload_id in ("u_1", "u_2"):
        store.open_upload(UploadSession(upload_id, "lea", save(""), EXPIRES))
        store.append(upload_id, DATA)
    store.keep_upload("u_1", save("s_3"))
    store.drop("ada", "s_2")


def write_app_backups(store: FileAppBackups) -> None:
    for user, backup_id in (("lea", "b_1"), ("ada", "b_2"), ("lea", "b_3")):
        store.keep(user, backup(backup_id), DATA)
    store.drop("ada", {"b_2"})


def main() -> None:
    action, kind, folder = sys.argv[1:]
    if kind == "saves":
        store = FileSaveStore(folder)
        if action == "write":
            return write_saves(store)
        ids = [s.save_id for s in store.saves("lea")]
        print(json.dumps([store.index, ids, [(u.id, u.offset, u.expires) for u in store.uploads()]]))
    else:
        store = FileAppBackups(folder)
        if action == "write":
            return write_app_backups(store)
        ids = [b.entry.backup_id for b in store.backups("lea")]
        print(json.dumps([store.index, ids]))
    for kept in ids:
        file = store.archive("lea", kept)
        assert file is not None
        print(Path(file.path).read_bytes().decode())
    return None


if __name__ == "__main__":
    main()
