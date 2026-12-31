"""Packages a device cannot use, and variants of one game (SPEC.md § 6.1,
Annex B.15).

An app lists the package `format` it is in, the `requires` tokens a device
must provide to use it (Annex A names those of each platform: on the Switch
`fs-compression`, `sigpatch`, `ncz-sparse` and `ncz-lz4`), and the versions it
`includes`. The same game may be listed in several *variants*: the same
`app_id` and `version_code`, differing in format, in `requires` or in `consoles`.

A client keeps three rules (the conformance suite cannot see them):

- **L-6.1-3, L-6.1-4**: it MUST NOT install an app of a format or with a
  `requires` token it does not know or cannot satisfy. It may list it as
  unavailable and say why. `install_decision` applies it: pass the formats
  your client reads and the tokens it knows *and* the device provides.
- **L-6.1-5**: it MUST NOT install an update that an installed app already
  `includes`, at its version or above. `included` and `install_decision` apply it.
- Which variant to install by default is the client's choice; `prefer_variant`
  is the one Annex B.15 recommends (one made for the device's console, then one
  that names none; the fewest `requires`, then the smallest file).

    from lantern.variants import install_decision, prefer_variant

    verdict, why = install_decision(app, {"nsp", "nsz"}, {"fs-compression"}, installed=on_device)
    if verdict == "unavailable":
        print("cannot install:", "; ".join(why))
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

from lantern._generated.models import App
from lantern.consoles import console_check

INSTALL = "install"
UNAVAILABLE = "unavailable"

#: What a file system forbids in a name (Annex A.1, L-A.1-2): `/ \\ : " * ? < > |` and control characters.
_NUP_FORBIDDEN = re.compile(r'[/\\:"*?<>|\x00-\x1f\x7f]')
#: A file on FAT32 holds 4 GiB - 1 bytes at most (L-A.1-4).
NUP_PART = 4294967295
#: The formats a client may place for a launcher (L-A.1-7).
LAUNCHER_FORMATS = ("nsp", "nsz", "xci", "xcz")
_NAME_MAX = 255


def included(app: App, installed: Iterable[App]) -> bool:
    """Whether `app` is an update that an installed app includes at its version or above (L-6.1-5).
    `installed` are the apps (documents of § 6.1) the device has installed; only `update` apps can be included."""
    if app.type != "update":
        return False
    return any(
        i.app_id == app.app_id and i.version_code >= app.version_code for a in installed for i in a.includes or []
    )


def install_decision(
    app: App, formats: Collection[str], satisfies: Collection[str], installed: Iterable[App] = ()
) -> tuple[str, list[str]]:
    """Whether a client installs `app` (SPEC.md § 6.1): ("install", []) or ("unavailable", [reasons…]).

    `formats` are the package formats the client knows, `satisfies` the `requires` tokens it knows and the device
    provides, `installed` the apps the device has installed. A format or a token the client does not know is
    refused as one it cannot satisfy (L-6.1-3, L-6.1-4), and so is an update an installed app includes (L-6.1-5)."""
    why: list[str] = []
    if app.format not in formats:
        why.append(f"format {app.format!r}")
    why += [f"requires {t!r}" for t in app.requires or [] if t not in satisfies]
    if included(app, installed):
        why.append("already included by an installed app")
    return (UNAVAILABLE, why) if why else (INSTALL, [])


_BY_CONSOLE = {"listed": 0, "unsaid": 1, "other": 2}


def prefer_variant(variants: Iterable[App], console: str | None = None) -> App:
    """The variant a client installs by default among apps that share an `app_id` and a `version_code`
    (Annex B.15): on the device's `console` (`switch2`; None when the client cannot tell), one whose `consoles` lists
    it, then one without `consoles`, then the others (which console_check() warns of); among those, the fewest
    `requires`, then the smallest `size`, then the smaller `id`, so that two clients agree."""
    return min(variants, key=lambda a: (_BY_CONSOLE[console_check(a, console)], len(a.requires or []), a.size, a.id))


def _file_name(title: str, budget: int) -> str:
    """`title` as a file name of `budget` bytes at most (L-A.1-2): `game` when nothing is left."""
    name = _NUP_FORBIDDEN.sub("", title).strip(" .")
    while len(name.encode()) > budget:
        name = name[:-1]
    return name.rstrip(" .") or "game"


def _parts(base: str, size: int, as_folder: bool) -> list[tuple[str, int]]:
    """The parts of a file over `NUP_PART` bytes: `base.001`, `.002`…, or `base/00`, `01`… (`as_folder`)."""
    count = (size + NUP_PART - 1) // NUP_PART
    names = (f"{base}/{n:02d}" if as_folder else f"{base}.{n + 1:03d}" for n in range(count))
    return [(name, min(NUP_PART, size - n * NUP_PART)) for n, name in enumerate(names)]


def nup_files(
    title: str, app_id: str, version_code: int, size: int, fat32: bool, *, as_folder: bool = False
) -> list[tuple[str, int]]:
    """Where a client writes a `nup` and in which parts (Annex A.1): [(path, size), …].

    One file `/Games/<name> [<app_id>][v<version_code>].nup`, or on FAT32 (`fat32`) a file over `NUP_PART`
    bytes in parts of `NUP_PART` bytes at most, `….nup.001`, `….nup.002` and so on, in order (L-A.1-2, L-A.1-4).
    `<name>` is `title` without the characters the file systems forbid, the spaces and dots at its ends trimmed,
    and cut so that every name stays under 255 bytes (`game` when nothing is left). With `as_folder`, the parts are
    `….nup/00`, `01` and so on, in a folder of that name, for a launcher that reads no `.001`. The file is written
    as `<path>.part` first (the folder itself, in that form) and renamed once its SHA-256 is checked (L-A.1-3, not
    in this list)."""
    suffix = f" [{app_id}][v{version_code}].nup"
    split = fat32 and size > NUP_PART
    extra = len(".part" if as_folder else ".001") if split else 0
    base = f"/Games/{_file_name(title, _NAME_MAX - len(suffix.encode()) - extra)}{suffix}"
    return _parts(base, size, as_folder) if split else [(base, size)]


def launcher_placeable(app: App, can_install: bool) -> bool:
    """Whether a client may place `app` in a launcher's folder instead of installing it (Annex A.1, L-A.1-7):
    only where it cannot install (`can_install` False), an `nsp`, `nsz`, `xci` or `xcz` of the first Switch with no
    `requires`."""
    return (
        not can_install
        and app.format in LAUNCHER_FORMATS
        and not app.requires
        and app.app_id.startswith("01")
        and "switch1" in (app.consoles or ["switch1"])
    )


def launcher_files(
    folder: str,
    title: str,
    app_id: str,
    version_code: int,
    *,
    fmt: str,
    size: int,
    fat32: bool,
    as_folder: bool = False,
) -> list[tuple[str, int]]:
    """Where a client places a package for a launcher (Annex A.1, L-A.1-8 to L-A.1-11): [(path, size), …].

    One file `<folder>/<name> [<app_id>][v<version_code>].<fmt>`, or on FAT32 (`fat32`) a file over `NUP_PART` bytes
    in parts, `….001`, `….002` and so on, or with `as_folder` `00`, `01`… in a folder of that name, whichever the
    launcher reads. `folder` is the one the user agreed to, `title` the base game's, for its updates and add-ons too.
    What is written keeps `.part` until the SHA-256 of the whole file is checked, which these paths do not show
    (L-A.1-10, L-A.1-11)."""
    suffix = f" [{app_id}][v{version_code}].{fmt}"
    split = fat32 and size > NUP_PART
    extra = len(".part") + (len(".001") if split and not as_folder else 0)
    name = _file_name(title, _NAME_MAX - len(suffix.encode()) - extra)
    base = f"{folder.rstrip('/')}/{name}{suffix}"
    return _parts(base, size, as_folder) if split else [(base, size)]


__all__ = [
    "INSTALL",
    "LAUNCHER_FORMATS",
    "NUP_PART",
    "UNAVAILABLE",
    "included",
    "install_decision",
    "launcher_files",
    "launcher_placeable",
    "nup_files",
    "prefer_variant",
]
