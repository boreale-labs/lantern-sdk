"""The families the Python toolkit's demo offers a paired console that holds every scope, as JSON: what the SDK's table
of families (README.md) is checked against (tools/check_matrix.py). Run from python/."""

from __future__ import annotations

import json
import sys

sys.path.insert(0, "tests")

from demo import EVERY_SCOPE, DemoCompanions, demo_accounts, make_lantern
from lantern import ed25519
from lantern.server.library import Account
from lantern.vocabulary import FAMILIES

# Its token is bound to its key, without which there is no permit (SPEC.md § 27) and no companion (§ 26).
console = Account(name="mira", scopes=frozenset(EVERY_SCOPE), device="console", key=ed25519.public_key(bytes(32)))
offered = make_lantern(accounts=demo_accounts(), companions=DemoCompanions()).features(console)
print(json.dumps({"families": list(FAMILIES), "server": [f for f in FAMILIES if offered.get(f)]}))
