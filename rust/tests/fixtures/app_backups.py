#!/usr/bin/env python3
"""The Python side of the Rust library's tests of an app's own backups (SPEC.md § 9.5), in
rust/tests/app_backups_cross.rs.

    python3 app_backups.py serve [--closed]
    python3 app_backups.py client URL TOKEN KEY HOMEBREW

`serve` is the specification's reference server (spec/server) with the family on, over its fictional library: it prints
one JSON line, {"url", "token", "seed"}, of lea's console, then serves until its standard input is closed. `client` is
the Python library's client: it opens every backup of the homebrew, prints them, then sends one, twice. KEY is a save key
in hex. Every name, key and game in it is fictional.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import tempfile
import threading
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[3]
SPEC = REPOSITORY / "spec"
for folder in (SPEC, SPEC / "tests", REPOSITORY / "python" / "src"):
    sys.path.insert(0, str(folder))

from lantern import e2e  # noqa: E402

SCOPES = ["library", "account", "app_backups"]
SEED = hashlib.sha256(b"Lea's fictional console key").digest()


def serve(closed: bool) -> None:
    import library as fiction  # spec/tests/library.py
    from lantern.ed25519 import public_key
    from server import lantern_server as ls

    ls.log = lambda msg: None
    with tempfile.TemporaryDirectory(prefix="lantern-app-backups-") as folder:
        root = Path(folder)
        users = root / "users.json"
        users.write_text(json.dumps({"schema": 1, "public": False, "users": [
            {"name": "lea", "password": ls.hash_password("frost-lantern", 1024), "scopes": SCOPES, "state": "active"}]}))
        server = ls.LanternServer(
            ("127.0.0.1", 0), ls.Library(fiction.make(root / "library"), root / "state.json"), ls.Accounts(users),
            rescan=0, quiet=True, app_backups=ls.AppBackups(root / "app-backups", size=1 << 20, kept=2, new=not closed))
        token = server.tokens.issue("lea", "Lea's console", SCOPES, key=public_key(SEED))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_address[1]}/", "token": token,
                          "seed": base64.b64encode(SEED).decode()}), flush=True)
        sys.stdin.read()
        server.shutdown()
        server.server_close()


def client(url: str, token: str, key: e2e.SaveKey, homebrew: str) -> None:
    from lantern.client import LanternClient

    with LanternClient(url, platform="switch", token=token) as c:
        assert c.app_backups_open() is True
        print(json.dumps([c.open_app_backup(homebrew, b, key).decode() for b in c.iter_app_backups(homebrew)]))
        sealed = e2e.encrypt(key, b"sent by Python", homebrew=homebrew)
        kept = c.send_app_backup(homebrew, sealed)
        assert c.send_app_backup(homebrew, sealed) == kept


def main() -> None:
    what, *rest = sys.argv[1:]
    if what == "serve":
        serve("--closed" in rest)
    elif what == "client":
        client(rest[0], rest[1], e2e.SaveKey(bytes.fromhex(rest[2])), rest[3])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
