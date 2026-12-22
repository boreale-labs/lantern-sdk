#!/usr/bin/env python3
"""The libraries this repository takes as submodules, on a release of theirs.

A release of the SDK follows releases of our libraries: each submodule under
library/ must be pinned on the commit of a vX.Y.Z tag of its repository.
Between releases main may follow any commit, so only release-gate.yml runs
this, on a release pull request labelled release-ready:

    python3 tools/release_pins.py

The specification (spec/) is not a library: the SDK follows its drafts, which
the release notes list, and its pin is only printed. A repository whose tags
cannot be read fails the check.

Standard library only.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASE = re.compile(r"refs/tags/(v\d+\.\d+\.\d+)(?:\^\{\})?")


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True, timeout=60).stdout


def submodules() -> list[tuple[str, str]]:
    """Each submodule of .gitmodules: its path and its repository."""
    out = []
    for line in git("config", "-f", ".gitmodules", "--get-regexp", r"^submodule\..*\.path$").splitlines():
        key, path = line.split(" ", 1)
        out.append((path, git("config", "-f", ".gitmodules", "--get", key.removesuffix(".path") + ".url").strip()))
    return out


def release_of(commit: str, listed: str) -> str | None:
    """The vX.Y.Z tag on this commit, in what `git ls-remote --tags` lists."""
    for line in listed.splitlines():
        sha, _, ref = line.partition("\t")
        tag = RELEASE.fullmatch(ref)
        if tag and sha == commit:
            return tag.group(1)
    return None


def main() -> int:
    status = 0
    for path, url in submodules():
        commit = git("rev-parse", f"HEAD:{path}").strip()
        if not path.startswith("library/"):
            print(f"{path}: {commit[:12]} (not a library, no release needed)")
            continue
        try:
            tag = release_of(commit, git("ls-remote", "--tags", url))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            print(f"::error::{path}: the tags of {url} cannot be read ({error})")
            status = 1
            continue
        if tag:
            print(f"{path}: {tag}")
        else:
            print(f"::error::{path} is on {commit[:12]}, which is no vX.Y.Z tag of {url}")
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
