# SPDX-License-Identifier: MIT
"""Reads and writes a folder of save backups (SPEC.md § 9) with the Python library's FileSaveStore, for
TestTheFilesOfThePythonStores.

    python3 testdata/saves.py write|read FOLDER

`read` prints one JSON document of what the folder holds. Every name in it is fictional."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "python" / "src"))

from lantern._generated.models import Encryption, Save  # noqa: E402
from lantern.digest import sha256_hex  # noqa: E402
from lantern.server.saves import FileSaveStore, UploadSession  # noqa: E402


def backup(save_id: str, data: bytes, **more: object) -> Save:
    return Save(
        platform="switch",
        title_id="0100000000000001",
        save_id=save_id,
        created="2026-11-07T11:00:00Z",
        size=len(data),
        sha256=sha256_hex(data),
        **more,  # type: ignore[arg-type]
    )


action, folder = sys.argv[1:]
store = FileSaveStore(folder)
if action == "write":
    store.keep("lea", backup("s_1", b"one", kind="account", device="Console du salon d'été", note="Été"), b"one")
    store.keep("ada", backup("s_2", b"two"), b"two")
    sealed = Encryption(scheme="lantern-save-e2e-1", key_id="0a1b2c3d4e5f6071")
    store.open_upload(UploadSession("u_1", "lea", backup("s_u", b"in two parts", encryption=sealed), "2099-01-01T00:00:00Z"))
    store.append("u_1", b"in two")
else:
    archives = {}
    for user in ("lea", "ada"):
        for save in store.saves(user):
            file = store.archive(user, save.save_id)
            assert file is not None
            archives[save.save_id] = Path(file.path).read_bytes().decode()
    print(
        json.dumps(
            {
                "saves": {user: [s.to_json() for s in store.saves(user)] for user in ("lea", "ada")},
                "archives": archives,
                "uploads": [[u.id, u.user, u.save.to_json(), u.expires, u.offset] for u in store.uploads()],
            }
        )
    )
