#!/usr/bin/env python3
"""Keeps the repository's Actions caches under GitHub's 10 GB, after a run on main.

    ci_caches.py <caches.json>

<caches.json> is the repository's caches, one per line
(`gh api --paginate repos/.../actions/caches --jq '.actions_caches[]'`).
Prints the ids to delete, one per line, and on stderr what they were:

- of each of main's ccaches (`ccache-<name>-<commit>`), all but the newest:
  the older ones are never restored again, yet count until GitHub evicts
  something, which may well be another cache that is still read;
- the language caches (Go, npm, NuGet) that a pull request wrote and has not
  read for a day: only that pull request could ever read them.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

MAIN = "refs/heads/main"
CCACHE = re.compile(r"^(ccache-.+)-[0-9a-f]{40}$")
PULL_REQUEST_ONLY = ("setup-go-", "node-cache-", "Linux-nuget-", "Windows-nuget-")


def stale(caches: list[dict], now: datetime) -> list[dict]:
    newest: dict[str, dict] = {}
    older: list[dict] = []
    for cache in sorted(caches, key=lambda one: one["created_at"], reverse=True):
        found = CCACHE.match(cache["key"])
        if found and cache["ref"] == MAIN:
            if found[1] in newest:
                older.append(cache)
            else:
                newest[found[1]] = cache
        elif cache["ref"].startswith("refs/pull/") and cache["key"].startswith(PULL_REQUEST_ONLY):
            read = datetime.fromisoformat(cache["last_accessed_at"][:19] + "+00:00")
            if now - read > timedelta(days=1):
                older.append(cache)
    return older


def main(argv: list[str]) -> int:
    caches = [json.loads(line) for line in Path(argv[1]).read_text(encoding="utf-8").splitlines() if line.strip()]
    old = stale(caches, datetime.now(timezone.utc))
    for cache in old:
        print(cache["id"])
    total = sum(cache["size_in_bytes"] for cache in caches)
    freed = sum(cache["size_in_bytes"] for cache in old)
    print(f"Caches: {total / 1e9:.1f} GB in {len(caches)}; {len(old)} to delete, "
          f"{freed / 1e9:.1f} GB: {(total - freed) / 1e9:.1f} GB left of GitHub's 10", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
