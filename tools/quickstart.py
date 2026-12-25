#!/usr/bin/env python3
"""Runs the site's first programs (site/quickstart/) as a visitor does: from an empty folder, with the lines the page
gives, against the last release and the public demo library.

    python3 tools/quickstart.py [read|serve] [language ...]    # everything without arguments
    python3 tools/quickstart.py --write read python            # and keeps what the program printed

`read` prints what site/quickstart/read.txt holds, which the page shows as the result. `serve` answers the handshake on
127.0.0.1:8080 and lists its one app. It needs each language's own tools and the network, so CI does not run it: run
it when a program, a line of quickstart.json or a release changes. Python's standard library only.
"""
from __future__ import annotations

import json
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOLDER = ROOT / "site" / "quickstart"
REPO = "https://github.com/boreale-labs/lantern-sdk"
BASE = "http://127.0.0.1:8080"


def filled(line: str, version: str) -> str:
    return (line.replace("{rel}", f"{REPO}/releases/download/v{version}").replace("{repo}", REPO).replace("{v}", version))


def script(one: dict, version: str) -> tuple[str, str]:
    """What the visitor types: up to the program's files, then to run it."""
    lines = [filled(line, version) for line in one["get"]]
    for path, source in one["files"].items():
        folder = os.path.dirname(path)
        lines += [f"mkdir -p {shlex.quote(folder)}"] if folder else []
        text = filled((FOLDER / source).read_text(encoding="utf-8"), version)
        lines.append(f"cat > {shlex.quote(path)} <<'QUICKSTART'\n{text}QUICKSTART")
    return "\n".join(lines), "\n".join(one["run"])


def get(path: str) -> dict:
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(BASE + path, timeout=5) as answer:
        return json.loads(answer.read())


def serves(process: subprocess.Popen) -> str | None:
    """None once the server answered, or what is wrong."""
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return f"the server stopped ({process.returncode})"
        try:
            name = get("/.well-known/lantern").get("name")
            apps = [app["name"] for app in get("/api/lantern/v1/apps?platform=switch")["items"]]
        except urllib.error.HTTPError as error:
            return f"it answered {error.code} to {error.url}"
        except OSError:  # not listening yet
            time.sleep(0.5)
            continue
        return None if (name, apps) == ("My shelf", ["Frost Garden"]) else f"it answered {name!r}, {apps!r}"
    return "no answer after ten minutes"


def check(kind: str, language: str, one: dict, version: str, write: bool) -> str | None:
    first, run = script(one, version)
    with tempfile.TemporaryDirectory(prefix=f"quickstart-{language}-") as folder:
        if language == "python":  # the visitor's own environment, not this one's
            first = f"python3 -m venv .venv\n. .venv/bin/activate\n{first}"
        shell = ["bash", "-euo", "pipefail", "-c"]
        if kind == "read":
            done = subprocess.run([*shell, f"{{\n{first}\n}} >&2\n{run}"], cwd=folder, capture_output=True, text=True, check=False)
            if done.returncode:
                return done.stderr[-2000:]
            printed = done.stdout[done.stdout.rfind("Lantern demo library"):]
            if write:
                (FOLDER / "read.txt").write_text(printed, encoding="utf-8")
            expected = (FOLDER / "read.txt").read_text(encoding="utf-8")
            return None if printed == expected else f"it printed:\n{printed}"
        with open(Path(folder) / "log.txt", "w", encoding="utf-8") as log:
            process = subprocess.Popen([*shell, f"{first}\n{run}"], cwd=folder, stdout=log, stderr=log, start_new_session=True)
            try:
                wrong = serves(process)
            finally:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        return wrong and f"{wrong}\n" + (Path(folder) / "log.txt").read_text(encoding="utf-8")[-2000:]


def main() -> None:
    args = sys.argv[1:]
    write = "--write" in args
    args = [a for a in args if a != "--write"]
    manifest = json.loads((FOLDER / "quickstart.json").read_text(encoding="utf-8"))
    version = json.loads((ROOT / "sdk.json").read_text(encoding="utf-8"))["sdk"]["release"]
    kinds = [args.pop(0)] if args and args[0] in ("read", "serve") else ["read", "serve"]
    failed = 0
    for kind in kinds:
        for language, one in manifest[kind].items():
            if args and language not in args:
                continue
            wrong = check(kind, language, one, version, write)
            failed += bool(wrong)
            print(f"{kind} {language}: {'ok' if wrong is None else wrong}", flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
