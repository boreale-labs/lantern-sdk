# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT

"""What the Dart tests of an app's own backups (SPEC.md § 9.5) meet that Dart did not write.

    python3 app_backups.py serve open|closed   the specification's reference server, until its input closes
    python3 app_backups.py seal KEY HOMEBREW   the backup, in hex, that the Python library makes of its input (hex)
    python3 app_backups.py open KEY HOMEBREW   what the Python library reads, in hex, in the backup of its input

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
    import library as fiction
    from lantern.ed25519 import public_key
    from server import lantern_server as ls

    ls.log = lambda message: None
    with tempfile.TemporaryDirectory(prefix="lantern-reference-") as folder:
        root = Path(folder)
        users = root / "users.json"
        lea = {
            "name": "lea",
            "password": ls.hash_password("frost-lantern", 1024),
            "scopes": SCOPES,
            "state": "active",
        }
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


def main() -> None:
    what, *rest = sys.argv[1:]
    if what == "serve":
        serve(*rest)
        return
    from lantern import e2e

    key, homebrew = e2e.SaveKey(bytes.fromhex(rest[0])), rest[1]
    data = bytes.fromhex(sys.stdin.read())
    print((e2e.encrypt if what == "seal" else e2e.decrypt)(key, data, homebrew=homebrew).hex())


if __name__ == "__main__":
    main()
