"""The system version a package asks of the device (SPEC.md § 6.1 `min_system`, Annex A.1): what a client says
before it downloads a package the device's system is too old for, and when it may refuse it. Test vectors:
`vectors/min-system.json`.

`check_min_system(app, "17.0.2")` decides, with no network; `LanternClient.download_app(…, system="17.0.2",
on_system=ask)` says so before it reads a byte and refuses only a version the package states itself
(`exact: true`), never a floor the server worked out (L-6.1-8, L-6.1-9)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from lantern.errors import LanternError
from lantern.homebrew import compare_dotted

__all__ = [
    "NO_CALLBACK",
    "OnSystem",
    "SystemCheck",
    "SystemTooOld",
    "check_min_system",
    "ensure_system",
    "system_version_from_packed",
]

_DOTTED = re.compile(r"[0-9]+(\.[0-9]+){0,3}")


class SystemTooOld(LanternError):
    """An app whose `min_system` (SPEC.md § 6.1) is above the device's system version, and that was not
    downloaded: its version is exact (the package states it) and nothing said to go on, or the user stopped it
    (L-6.1-9). `says` is what was said, with both versions."""

    def __init__(self, says: str) -> None:
        super().__init__(says)
        self.says = says


@dataclass(frozen=True)
class SystemCheck:
    """What a client does about an app's `min_system` on a device (L-6.1-8, L-6.1-9). `decision`: `ok` (nothing to
    say), `warn` (say so before the download: a floor the server worked out, never a reason to refuse) or
    `refusable` (say so: the package states this version itself, so the client may refuse it). `says` is what to
    tell the user, with both versions (`system 18.1.0 or later; this device has 17.0.2`); empty for `ok`."""

    decision: Literal["ok", "warn", "refusable"]
    says: str


#: Told, before a download, that the device is below the app's `min_system`; returns False to stop (SystemTooOld),
#: anything else goes on. With no callback a floor goes on and an exact version is refused.
OnSystem = Callable[[SystemCheck], Any]

_OK = SystemCheck("ok", "")


def check_min_system(app: object, device: str | None) -> SystemCheck:
    """Compares an app's `min_system` with the device's system version, in the profile's own numbering (`device`:
    dotted, `18.1.0`). A client that cannot read the device's version (None), or an app with no `min_system`, says
    nothing and installs as it would without the field (SPEC.md § 6.1)."""
    want = getattr(app, "min_system", None)
    if want is None or not isinstance(device, str) or not _DOTTED.fullmatch(device):
        return _OK
    version, exact = want.version, want.exact
    if not isinstance(version, str) or not isinstance(exact, bool) or not _DOTTED.fullmatch(version):
        return _OK
    if compare_dotted(device, version) >= 0:
        return _OK
    return SystemCheck("refusable" if exact else "warn", f"system {version} or later; this device has {device}")


def ensure_system(check: SystemCheck, answer: object) -> None:
    """SystemTooOld when `check` is not to be downloaded: `answer` is what `on_system` gave (None: no callback or
    no opinion), and `False` stops; with no callback (`answer` is the sentinel `NO_CALLBACK`) an exact version
    is refused."""
    if check.decision == "ok":
        return
    if answer is False or (answer is NO_CALLBACK and check.decision == "refusable"):
        raise SystemTooOld(check.says)


class _NoCallback:
    def __repr__(self) -> str:
        return "NO_CALLBACK"


#: `ensure_system()`'s answer when the caller gave no `on_system`.
NO_CALLBACK = _NoCallback()


def system_version_from_packed(value: int) -> str | None:
    """The dotted version a Switch `RequiredSystemVersion` reads as (SPEC.md Annex A.1): the major version in bits
    26 to 31, the minor in bits 20 to 25, the micro in bits 16 to 19; the release step of the low 16 bits is no
    part of it. None for a value below 65536 (it asks nothing) or not a 32-bit integer."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0x10000 <= value <= 0xFFFFFFFF:
        return None
    return f"{value >> 26}.{(value >> 20) & 63}.{(value >> 16) & 15}"
