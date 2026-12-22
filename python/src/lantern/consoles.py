"""The console a package is made for, where a platform has several (SPEC.md § 6.1 `consoles`, § 8.2
`console_packages`, Annex A.1: `switch1` and `switch2`). Test vectors: `vectors/consoles.json`.

A client that knows its own console asks before it downloads, and again once it holds the file, which has the
last word (L-6.1-14, L-6.1-15):

    package = pick_for_console(entry, "switch2")
    if console_check(package, "switch2") == "other":
        ...                                          # say so, then refuse or let the user choose
    data = client.download_package(package, path).read_bytes()
    if console_check(package, "switch2", program_console(data[:PROGRAM_HEAD])) == "other":
        ...                                          # say so before it installs

A package that names no console is one whose console is not known: nothing is said, and it installs as before
(L-6.1-12). A name this library does not know is another console's (L-6.1-13)."""

from __future__ import annotations

import io
import re
import zipfile
from typing import Literal, Protocol

from lantern._generated.models import Homebrew, Package
from lantern.limits import CONSOLES
from lantern.profiles import profile

__all__ = [
    "CONSOLE",
    "PROGRAM_HEAD",
    "ConsoleCheck",
    "archive_console",
    "console_check",
    "consoles_of",
    "package_consoles",
    "pick_for_console",
    "program_console",
]

#: A console's name (SPEC.md § 6.1).
CONSOLE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}\Z")
#: How much of a program program_console() needs: all of it is in its first 4 KiB (Annex A.1).
PROGRAM_HEAD = 4096
#: The formats of a program that may state its console (Annex A.1).
PROGRAMS = ("nro", "ovl")

#: What console_check() says: `unsaid` (nothing to say), `listed` (made for this console), `other` (made for
#: another one: say so, then refuse it or leave the choice to the user).
ConsoleCheck = Literal["unsaid", "listed", "other"]


class _Made(Protocol):
    """An app or a homebrew's package."""

    @property
    def consoles(self) -> list[str] | None: ...


def _word(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 4], "little")


def program_console(head: bytes) -> str | None:
    """The console a Switch program (`.nro`, `.ovl`) states, from its first PROGRAM_HEAD bytes: `switch1`,
    `switch2`, or None when it states none, as most programs of the first Switch do (Annex A.1): never read None
    as `switch1`."""
    head = head[:PROGRAM_HEAD]
    if len(head) < 0x80 or head[0x10:0x14] != b"NRO0":
        return None
    mod = _word(head, 4)
    if head[mod : mod + 4] != b"MOD0":
        return None
    for at in range(mod + 0x1C, mod + 0x1C + 8 * 12, 12):
        record = head[at : at + 12]
        if len(record) == 12 and record[:4] == b"OUN0":
            return {1: "switch1", 2: "switch2"}.get(_word(record, 4))
        if record[:3] != b"LNY":
            return None
    return None


def archive_console(data: bytes) -> str | None:
    """The console every program of a zip archive states; None when it holds none, when one states nothing, or
    when they differ (L-8.2-10)."""
    found: set[str | None] = set()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for member in z.infolist():
            if not member.is_dir() and member.filename.lower().endswith(tuple("." + p for p in PROGRAMS)):
                with z.open(member) as f:
                    found.add(program_console(f.read(PROGRAM_HEAD)))
    return found.pop() if len(found) == 1 else None


def package_consoles(platform: str, fmt: str, data: bytes) -> list[str] | None:
    """What a server gives as a homebrew package's `consoles`: what its file states, and nothing else
    (L-6.1-10); None on a platform whose profile names no consoles (L-6.1-11)."""
    prof = profile(platform)
    if prof is None or not prof.consoles:
        return None
    stated = (
        program_console(data[:PROGRAM_HEAD]) if fmt in PROGRAMS else archive_console(data) if fmt == "zip" else None
    )
    return [stated] if stated in prof.consoles else None


def consoles_of(package: _Made) -> list[str] | None:
    """The consoles a package gives, or None when it gives none that a client can read (absent, empty, too many,
    or a name not of its form): not known, never the platform's first console (L-6.1-12)."""
    named = package.consoles
    if not named or len(named) > CONSOLES or not all(CONSOLE.match(c) for c in named):
        return None
    return named


def console_check(package: _Made, mine: str | None, stated: str | None = None) -> ConsoleCheck:
    """What a client on the console `mine` says of an app or a homebrew's package. `mine` None: it cannot tell
    its own console, and says nothing. `stated`: what the file it received states (program_console()), which
    holds over the field (L-6.1-15); None before the download, or when the file states nothing."""
    named = [stated] if stated is not None else consoles_of(package)
    if mine is None or named is None:
        return "unsaid"
    return "listed" if mine in named else "other"


def pick_for_console(entry: Homebrew, mine: str | None) -> Package:
    """The package of a homebrew that a client on the console `mine` takes (L-8.2-13): of `package` and
    `console_packages`, the one that lists it, else `package`, which console_check() then speaks of."""
    packages = [entry.package, *(entry.console_packages or [])]
    if mine is not None:
        for p in packages:
            if mine in (consoles_of(p) or ()):
                return p
    return entry.package
