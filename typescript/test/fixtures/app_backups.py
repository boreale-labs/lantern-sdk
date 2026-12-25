"""What the TypeScript tests of an app's own backups (SPEC.md § 9.5) meet that TypeScript did not write.

    python3 app_backups.py serve open|closed          the specification's reference server, until its input closes
    python3 app_backups.py seal KEY HOMEBREW          the backup, in hex, that the Python library makes of its input (hex)
    python3 app_backups.py open KEY HOMEBREW          what the Python library reads, in hex, in the backup of its input
    python3 app_backups.py client URL TOKEN KEY HOMEBREW
                                                      the Python library's client: prints what every backup of the homebrew
                                                      holds (a JSON array of hex), then sends one that holds its input (hex)
    python3 app_backups.py keep FOLDER HOMEBREW      keeps the bytes of its input (hex) in the folder of the Python
                                                      toolkit's FileAppBackups, for lea
    python3 app_backups.py held FOLDER                what that folder holds for lea: a JSON array of [seq, homebrew, hex]

`serve` prints one JSON line once it listens: `url`, `token` (of the fictional lea, bound to a device key) and
`seed` (that key's, base64). KEY is a save key in hex.
"""

import base64
import hashlib
import json
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SPEC = ROOT / "spec"
for folder in (SPEC / "tests", SPEC, ROOT / "python" / "src"):
    sys.path.insert(0, str(folder))

SCOPES = ["library", "account", "app_backups"]
SEED = hashlib.sha256(b"Lea's fictional console key").digest()


def serve(mode: str) -> None:
    import library as fiction  # spec/tests/library.py
    from lantern.ed25519 import public_key
    from server import lantern_server as ls

    ls.log = lambda message: None
    with tempfile.TemporaryDirectory(prefix="lantern-reference-") as folder:
        root = Path(folder)
        users = root / "users.json"
        lea = {"name": "lea", "password": ls.hash_password("frost-lantern", 1024), "scopes": SCOPES, "state": "active"}
        users.touch(0o600)
        users.write_text(json.dumps({"schema": 1, "public": False, "users": [lea]}), encoding="utf-8")
        server = ls.LanternServer(
            ("127.0.0.1", 0),
            ls.Library(fiction.make(root / "library"), root / "state.json"),
            ls.Accounts(users),
            rescan=0,
            quiet=True,
            app_backups=ls.AppBackups(root / "app-backups", new=mode == "open"),
        )
        said = {
            "url": f"http://127.0.0.1:{server.server_address[1]}/",
            "token": server.tokens.issue("lea", "Lea's console", SCOPES, key=public_key(SEED)),
            "seed": base64.b64encode(SEED).decode(),
        }
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print(json.dumps(said), flush=True)
        sys.stdin.read()
        server.shutdown()
        server.server_close()


def client(url: str, token: str, key_hex: str, homebrew: str) -> None:
    from lantern import e2e
    from lantern.client import LanternClient

    key = e2e.SaveKey(bytes.fromhex(key_hex))
    with LanternClient(url, platform="switch", token=token) as c:
        assert c.app_backups_open() is True
        print(json.dumps([c.open_app_backup(homebrew, b, key).hex() for b in c.iter_app_backups(homebrew)]))
        sealed = e2e.encrypt(key, bytes.fromhex(sys.stdin.read()), homebrew=homebrew)
        kept = c.send_app_backup(homebrew, sealed)
        assert c.send_app_backup(homebrew, sealed) == kept


def keep(folder: str, homebrew: str) -> None:
    from lantern._generated.models import AppBackup, AppEncryption
    from lantern.server import FileAppBackups

    data = bytes.fromhex(sys.stdin.read())
    entry = AppBackup(
        platform="switch",
        homebrew=homebrew,
        backup_id="b_python",
        created="2026-12-22T10:00:00Z",
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        device="Lea's console",
        device_id="d_1",
        encryption=AppEncryption(scheme="lantern-app-e2e-1", key_id=data[8:16].hex()),
    )
    FileAppBackups(folder).keep("lea", entry, data)


def held(folder: str) -> None:
    from lantern.server import FileAppBackups

    store = FileAppBackups(folder)
    out = []
    for b in store.backups("lea"):
        file = store.archive("lea", b.entry.backup_id)
        assert file is not None
        out.append([b.seq, b.entry.homebrew, Path(file.path).read_bytes().hex()])
    print(json.dumps(out))


def main() -> None:
    what, *rest = sys.argv[1:]
    if what == "serve":
        serve(*rest)
        return
    if what in ("client", "keep", "held"):
        {"client": client, "keep": keep, "held": held}[what](*rest)
        return
    from lantern import e2e

    key, homebrew = e2e.SaveKey(bytes.fromhex(rest[0])), rest[1]
    data = bytes.fromhex(sys.stdin.read())
    print((e2e.encrypt if what == "seal" else e2e.decrypt)(key, data, homebrew=homebrew).hex())


if __name__ == "__main__":
    main()
