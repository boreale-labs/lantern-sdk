# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT

"""The Python side of the tests of the rankings (SPEC.md § 5.10, § 6.5), in rankings_test.dart.

    python3 test/support/rankings.py serve ACCOUNTS
    python3 test/support/rankings.py client URL TOKEN WEEK TITLE_ID...

`serve` is the specification's reference server (spec/server) with the uses view and rankings, of games that ACCOUNTS
accounts or more play or have, over its fictional library: it prints one JSON line, {"url", "tokens": [lea's console,
noa's], "games": {title id: its newest base apps, one of which stands for it}}, then serves until its standard input is closed. `client` is the
Python library's client: it agrees to the rankings, says that its console played these games in WEEK and has them, and
prints the rankings it is then given, {kind: its section}. Every name, key and game in it is fictional.
"""

import json
import sys
import tempfile
import threading
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[3]
SPEC = REPOSITORY / "spec"
for folder in (SPEC, SPEC / "tests", REPOSITORY / "python" / "src"):
    sys.path.insert(0, str(folder))

SCOPES = ["library", "account"]


def serve(accounts: str) -> None:
    import library as fiction  # spec/tests/library.py
    from server import lantern_server as ls

    ls.log = lambda msg: None
    with tempfile.TemporaryDirectory(prefix="lantern-rankings-") as folder:
        root = Path(folder)
        users = root / "users.json"
        password = ls.hash_password("frost-lantern", 1024)
        people = [{"name": n, "password": password, "scopes": SCOPES, "state": "active"} for n in ("lea", "noa")]
        users.write_text(json.dumps({"schema": 1, "public": False, "users": people}))
        server = ls.LanternServer(
            ("127.0.0.1", 0),
            ls.Library(fiction.make(root / "library"), root / "state.json"),
            ls.Accounts(users),
            rescan=0,
            quiet=True,
            telemetry_options={"uses": ["view", "rankings"], "rankings_accounts": int(accounts)},
        )
        tokens = [server.tokens.issue(n, f"{n}'s console", SCOPES) for n in ("lea", "noa")]
        apps = [e["doc"] for e in server.library.apps.values()]
        bases = [a for a in apps if (a["platform"], a["type"]) == ("switch", "base")]
        newest: dict[str, int] = {}
        for a in bases:
            newest[a["title_id"]] = max(a["version_code"], newest.get(a["title_id"], 0))
        games = {t: [a["id"] for a in bases if (a["title_id"], a["version_code"]) == (t, v)] for t, v in newest.items()}
        threading.Thread(target=server.serve_forever, daemon=True).start()
        ready = {"url": f"http://127.0.0.1:{server.server_address[1]}/", "tokens": tokens, "games": games}
        print(json.dumps(ready), flush=True)
        sys.stdin.read()
        server.shutdown()
        server.server_close()


def client(url: str, token: str, week: str, *games: str) -> None:
    from lantern import telemetry as tm
    from lantern.client import LanternClient
    from lantern.models import ClientApp, TelemetryApp, TelemetryPlay

    with LanternClient(url, platform="switch", token=token) as c:
        first = c.plan_telemetry()
        assert first.ask is not None
        agreed = first.answered(first.ask.sections, first.ask.uses)
        played = [{"title_id": g, "weeks": {week: 60}} for g in games]
        document = tm.document(
            c.plan_telemetry(agreed),
            ClientApp(name="ExampleShelf", version="2.7.0"),
            apps=[TelemetryApp(title_id=g, app_id=g, type="base", version_code=0) for g in games],
            play=TelemetryPlay.from_json({"first_week": week, "last_week": week, "titles": played}),
        )
        assert document is not None
        c.send_telemetry("Hq3mUe5YpB0dWt6KoGx9Cr", "org.example.exampleshelf", document, agreed)
        print(json.dumps({tm.ranking_of(s): s.to_json() for s in c.sections().sections if tm.ranking_of(s)}))


if __name__ == "__main__":
    {"serve": serve, "client": client}[sys.argv[1]](*sys.argv[2:])
