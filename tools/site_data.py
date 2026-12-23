#!/usr/bin/env python3
"""Writes and checks sdk.json: what the SDK says about itself, for the SDK's website (site/README.md).

    python3 tools/site_data.py            # prints the document
    python3 tools/site_data.py --write    # writes sdk.json at the root
    python3 tools/site_data.py --check    # fails unless sdk.json is what the sources say

The file is a format read by another program (the site's build), so it carries `schema` (1) as every such format
does: a field added keeps it, a field that changes meaning raises it, and a reader skips what it does not know.

    schema     1
    sdk        version, spec_draft, c_api_version, c_abi_version, release (the last one in CHANGELOG.md; null before the first),
               repository, releases (the page of releases)
    languages  [id, name, folder (null: planned), status (complete | building | planned), role (client | both),
               package, install (null until the package is on its registry), requires, adapters, readme, doc_languages?]
    families   [family, support: {language: {client, server}}]  (yes | partial | no, from the libraries' READMEs)
    levels     {language: "Lantern Core +titles …"} the levels the language's server reaches in CI
    calls      [id, spec, calls: {language: name | null}, where: {language: file}]  (tools/sdk-calls.json)
    examples   [id, language, path, title, source]  (the files of each language's examples/ folder)

Everything is read from the sources (versions, the READMEs' tables, the files of examples/, the calls' names),
so it cannot drift; what is said by hand (a language's role, its install line) is in LANGUAGES below.
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "sdk.json"
SCHEMA = 1
REPOSITORY = "https://github.com/boreale-labs/lantern-sdk"

#: What cannot be read from the sources: how each language is used. `install` stays None until the package is on its
#: registry: the page shows it as a line to copy.
LANGUAGES: list[dict[str, Any]] = [
    {
        "id": "cpp", "name": "C++23", "folder": "cpp", "status": "complete", "role": "both",
        "package": "lantern", "install": None, "adapters": ["libcurl", "mbedTLS", "POSIX sockets"],
    },
    {
        "id": "c", "name": "C", "folder": "c", "status": "complete", "role": "client",
        "package": "lantern (C ABI)", "install": None, "adapters": ["Swift", "Kotlin (JNI)"],
    },
    {
        "id": "python", "name": "Python", "folder": "python", "status": "complete", "role": "both",
        "package": "lantern-protocol", "install": None, "adapters": ["Flask", "FastAPI", "httpx"],
    },
    {
        "id": "typescript", "name": "TypeScript", "folder": "typescript", "status": "complete", "role": "both",
        "package": "lantern-protocol", "install": None, "adapters": ["node:http", "Hono (web Requests)"],
    },
    {
        "id": "go", "name": "Go", "folder": "go", "status": "building", "role": "both",
        "package": "github.com/boreale-labs/lantern-sdk/go", "install": None,
        "adapters": ["net/http"],
    },
    {
        "id": "rust", "name": "Rust", "folder": "rust", "status": "building", "role": "both",
        "package": "lantern-protocol", "install": None, "adapters": [],
    },
    {
        "id": "dart", "name": "Dart", "folder": "dart", "status": "building", "role": "both",
        "package": "lantern_protocol", "install": None, "adapters": ["dart:io (pinned TLS)", "fetch (web)", "shelf"],
    },
    {
        "id": "dotnet", "name": "C#", "folder": "dotnet", "status": "building", "role": "both",
        "package": "Lantern.Protocol", "install": None, "adapters": ["HttpClient (pinned TLS)", "ASP.NET Core"],
    },
]
#: Where each language's calls are looked for.
SOURCES = {"cpp": "cpp/include", "c": "c/include", "python": "python/src", "typescript": "typescript/src", "dart": "dart/lib",
           "dotnet": "dotnet/src"}
SUFFIXES = {"cpp": {".hpp"}, "c": {".h"}, "python": {".py"}, "typescript": {".ts"}, "dart": {".dart"}, "dotnet": {".cs"}}
EXAMPLES = {"cpp": ("cpp/examples", {".cpp"}), "c": ("c/examples", {".c"}), "python": ("python/examples", {".py"}),
            "typescript": ("typescript/examples", {".ts"}), "dart": ("dart/example", {".dart"}), "dotnet": ("dotnet/examples", {".cs"})}
LEVEL_FILES = {
    "python": ("python/tests/test_conformance.py", r'^LEVELS = "(.*)"(?:  # noqa: E501)?$'),
    "typescript": ("typescript/test/integration/conformance.test.ts", r'^const LEVELS =\s*"(.*)";$'),
    "go": ("go/server/conformance_test.go", r'^const LEVELS = "(.*)"$'),
    "rust": ("rust/tests/server_conformance.rs", r'^const LEVELS: &str = "(.*)";$'),
    "dart": ("dart/test/server_conformance_test.dart", r"^const String levels =\s*'(.*)';$"),
    "dotnet": ("dotnet/tests/Lantern.Protocol.Tests/ServerConformanceTests.cs", r'^    public const string Levels = "(.*)";$'),
}
SUPPORT = {"✓": "yes", "◐": "partial", "–": "no"}


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def one(pattern: str, path: str) -> str:
    found = re.search(pattern, text(path), re.M)
    if found is None:
        sys.exit(f"site_data.py: {path}: no match for {pattern}")
    return found.group(1)


def release() -> str | None:
    """The last release: release-please writes it at the top of CHANGELOG.md, in the pull request that releases it."""
    found = re.search(r"^## \[?(\d+\.\d+\.\d+)", text("CHANGELOG.md"), re.M)
    return found.group(1) if found else None


def sdk() -> dict[str, Any]:
    return {
        "version": one(r'^__version__ = "([^"]+)"', "python/src/lantern/_version.py"),
        "spec_draft": one(r'^SPEC_DRAFT = "([^"]+)"', "python/src/lantern/_version.py"),
        "c_api_version": int(one(r"^#define LANTERN_C_API_VERSION (\d+)", "c/include/lantern/lantern.h")),
        "c_abi_version": int(one(r"^#define LANTERN_C_ABI_VERSION (\d+)", "c/include/lantern/lantern.h")),
        "release": release(),
        "repository": REPOSITORY,
        "releases": f"{REPOSITORY}/releases",
    }


def requires() -> dict[str, str]:
    pyproject = tomllib.loads(text("python/pyproject.toml"))
    node = json.loads(text("typescript/package.json"))["engines"]["node"]
    return {
        "cpp": "C++23 (CMake 3.28)",
        "c": "C11, over the C++ library",
        "python": f"Python {pyproject['project']['requires-python'].removeprefix('>=')}+",
        "typescript": f"Node {node.removeprefix('>=')}+ or a browser",
        "go": f"Go {one(r'^go (\S+)$', 'go/go.mod')}+",
        "rust": f"Rust {one(r'^rust-version = "(.*)"', 'rust/Cargo.toml')}+",
        "dart": f"Dart {one(r'^  sdk: \^(\S+)$', 'dart/pubspec.yaml')}+ (Flutter included)",
        "dotnet": f".NET {one(r'<TargetFramework>net(\d+)\.0</TargetFramework>', 'dotnet/Directory.Build.props')}+",
    }


def languages() -> list[dict[str, Any]]:
    needs = requires()
    out = []
    for entry in LANGUAGES:
        folder = entry["folder"]
        out.append({**entry, "requires": needs[entry["id"]], "readme": f"{folder}/README.md" if folder else None})
    return out


def families() -> list[dict[str, Any]]:
    support: dict[str, dict[str, dict[str, str]]] = {}
    for language in LANGUAGES:
        readme = f"{language['folder']}/README.md"
        found = re.search(r"<!-- families:start -->(.*?)<!-- families:end -->", text(readme), re.S)
        if found is None:
            sys.exit(f"site_data.py: {readme} has no table of families")
        for row in [line for line in found.group(1).splitlines() if line.startswith("|")][2:]:
            family, client, server = (cell.strip() for cell in row.strip("|").split("|"))
            support.setdefault(family.strip("`"), {})[language["id"]] = {"client": SUPPORT[client], "server": SUPPORT[server]}
    return [{"family": family, "support": cells} for family, cells in support.items()]


def levels() -> dict[str, str]:
    return {lang: one(pattern, path) for lang, (path, pattern) in LEVEL_FILES.items()}


def calls() -> list[dict[str, Any]]:
    gestures = json.loads(text("tools/sdk-calls.json"))["gestures"]
    sources = {
        lang: [p for p in sorted((ROOT / folder).rglob("*")) if p.suffix in SUFFIXES[lang] and not {"obj", "bin"} & set(p.relative_to(ROOT).parts)]
        for lang, folder in SOURCES.items()
    }
    out = []
    for gesture in gestures:
        where: dict[str, str] = {}
        for lang, name in gesture["calls"].items():
            if name is None:
                continue
            word = re.compile(rf"\b{re.escape(name)}\b")
            hits = [p for p in sources[lang] if word.search(p.read_text(encoding="utf-8"))]
            if not hits:
                sys.exit(f"site_data.py: {gesture['id']}: {lang} has no `{name}` in {SOURCES[lang]}")
            where[lang] = hits[0].relative_to(ROOT).as_posix()
        out.append({"id": gesture["id"], "spec": gesture["spec"], "calls": gesture["calls"], "where": where})
    return out


def title_of(source: str) -> str:
    """The first sentence of a file's leading comment or docstring."""
    lines = []
    for line in source.lstrip().splitlines():
        if line.startswith("#:"):  # a C# file-based program's directives (`#:project …`), not prose
            continue
        bare = re.sub(r"^\s*(?:/\*\*?|\*/|\*|//|\"\"\"|#)", "", line).strip().strip('"')
        if not bare:
            if lines:
                break
            continue
        lines.append(bare)
    joined = " ".join(lines)
    return re.split(r"(?<=[a-z)`])\.(?:\s|$)", joined, maxsplit=1)[0].strip().rstrip(".:")


def examples() -> list[dict[str, Any]]:
    out = []
    for lang, (folder, suffixes) in EXAMPLES.items():
        for path in sorted((ROOT / folder).iterdir()):
            if path.suffix in suffixes and not path.name.startswith(("_", "CMake")):
                source = path.read_text(encoding="utf-8")
                out.append({
                    "id": path.stem.replace("_", "-"), "language": lang,
                    "path": path.relative_to(ROOT).as_posix(), "title": title_of(source), "source": source,
                })
    return out


def document() -> dict[str, Any]:
    return {
        "schema": SCHEMA, "sdk": sdk(), "languages": languages(), "families": families(),
        "levels": levels(), "calls": calls(), "examples": examples(),
    }


def render() -> str:
    out = json.dumps(document(), indent=2, ensure_ascii=False) + "\n"
    # A blank line between two languages' levels: git merges two pull requests that each raise one, which it does not
    # when the lines touch.
    return re.sub(r'(?m)^(    "\w+": "Lantern Core.*",)$', r"\1\n", out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--write", action="store_true", help="write sdk.json")
    parser.add_argument("--check", action="store_true", help="fail unless sdk.json is what the sources say")
    args = parser.parse_args(argv)
    now = render()
    if args.write:
        OUT.write_text(now, encoding="utf-8")
        print(f"wrote {OUT.relative_to(ROOT)}")
    elif args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != now:
            print("::error file=sdk.json::sdk.json is not what the sources say: python3 tools/site_data.py --write", file=sys.stderr)
            return 1
        print("sdk.json is up to date")
    else:
        sys.stdout.write(now)
    return 0


if __name__ == "__main__":
    sys.exit(main())
