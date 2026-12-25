#!/usr/bin/env python3
"""The Python side of the Rust library's tests of the stores that both open (rust/tests/sqlite_cross.rs), for those
that typescript/test/fixtures/sqlite_cross.py does not have: the events in a SQLite file, the saves and the apps' own
backups in a folder.

    python3 stores.py write|read events|saves|app-backups PATH

`read` prints one JSON document of what the store holds, the bytes of its files in hex and, for the events, whether
their ids are tokens sealed with the secret both sides have. Every name and game in it is fictional."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "python" / "src"))

from lantern._generated.models import AppBackup, AppEncryption, Encryption, Rating, Save  # noqa: E402
from lantern.server.app_backups import FileAppBackups  # noqa: E402
from lantern.server.events import LibraryChange  # noqa: E402
from lantern.server.http import ProblemError  # noqa: E402
from lantern.server.paging import Sealer, SinceTokens  # noqa: E402
from lantern.server.saves import FileSaveStore, UploadSession  # noqa: E402
from lantern.server.sqlite_events import SqliteEventHub  # noqa: E402

GAME = "0100000000000001"
AT = "2026-11-07T11:00:00Z"
tokens = SinceTokens(Sealer(b"s" * 32))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_events(path: str) -> None:
    with SqliteEventHub(path, keep=3) as hub:

        def token(seq: int) -> str:
            return tokens.give("s", "", 0, (hub.epoch, seq))

        hub.emit("sync", {"schema": 1, "collection": "wishes", "rev": 1}, token, scope="sync.read", user="lea")
        request = {"schema": 1, "platform": "switch", "title_id": GAME, "status": "Été"}
        hub.emit("request", request, token, scope="requests", user="lea", platform="switch", title_id=GAME)
        unread = {"schema": 1, "unread": {"ana": 1, "lea": 2}, "unread_quiet": {"lea": 1}}
        hub.emit("message", unread, token, scope="messages")
        rated = (Rating(system="PEGI", rating="7", extra={"region": "EU"}),)
        changes = [LibraryChange("titles", "switch", GAME), LibraryChange("homebrew", "ps5", None, rated)]
        hub.emit("library", {"schema": 1}, token, scope="library", changes=changes)


def sealed(token: str, place: tuple[str, int]) -> bool:
    try:
        return tokens.events("s", token) == place
    except ProblemError:
        return False


def read_events(path: str) -> object:
    with SqliteEventHub(path) as hub:
        kept = [dataclasses.asdict(e) for e in hub.after(0)]
        for event in kept:
            event["id"] = sealed(event["id"], (hub.epoch, event["seq"]))
        return {"seq": hub.seq, "floor": hub.floor, "events": kept}


def save(save_id: str, data: bytes, **fields: object) -> Save:
    return Save(platform="switch", title_id=GAME, save_id=save_id, created=AT, size=len(data), sha256=digest(data),
                **fields)  # type: ignore[arg-type]


def write_saves(path: str) -> None:
    store = FileSaveStore(path)
    store.keep("lea", save("s_1", b"PK one", slot="main", note="Été", device="console"), b"PK one")
    sealed = Encryption(scheme="lantern-save-e2e-1", key_id="00112233445566ff")
    store.keep("lea", save("s_2", b"sealed", encryption=sealed), b"sealed")
    store.keep("ana", save("s_3", b"PK two"), b"PK two")
    store.drop("lea", "s_1")
    for n, user in enumerate(("lea", "ana"), 1):
        store.open_upload(UploadSession(f"u_{n}", user, save("", b"PK three"), AT, 0))
        store.append(f"u_{n}", b"PK ")
    store.append("u_1", b"three")
    store.keep_upload("u_1", save("s_4", b"PK three", kind="account"))


def read_saves(path: str) -> object:
    store = FileSaveStore(path)
    return {
        "saves": {user: [s.to_json() for s in store.saves(user)] for user in ("ana", "lea")},
        "bytes": {f.name: f.read_bytes().hex() for folder in ("archives", "uploads")
                  for f in sorted((Path(path) / folder).iterdir())},
        "uploads": [{**dataclasses.asdict(u), "save": u.save.to_json()} for u in store.uploads()],
        "schema": store.index["schema"],
    }


def write_app_backups(path: str) -> None:
    store = FileAppBackups(path)
    sealed = AppEncryption(scheme="lantern-app-e2e-1", key_id="00112233445566ff")
    for n, user in enumerate(("lea", "ana", "lea"), 1):
        data = bytes([n]) * 5
        store.keep(user, AppBackup(platform="switch", homebrew="org.example.frostline", backup_id=f"b_{n}", created=AT,
                                   size=5, sha256=digest(data), device="Été", device_id="d_1", encryption=sealed), data)
    store.drop("lea", ["b_1"])


def read_app_backups(path: str) -> object:
    store = FileAppBackups(path)
    return {
        "backups": {user: [[b.seq, b.entry.to_json()] for b in store.backups(user)] for user in ("ana", "lea")},
        "bytes": {f.name: f.read_bytes().hex() for f in sorted((Path(path) / "data").iterdir())},
        "schema": store.index["schema"],
        "count": store.index["count"],
    }


KINDS = {
    "events": (write_events, read_events),
    "saves": (write_saves, read_saves),
    "app-backups": (write_app_backups, read_app_backups),
}

if __name__ == "__main__":
    action, kind, where = sys.argv[1:4]
    write, read = KINDS[kind]
    if action == "write":
        write(where)
    else:
        print(json.dumps(read(where)))
