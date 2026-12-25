"""Games left for a console (SPEC.md § 23): what a console does with one, and the steps of its state. No I/O.

A pickup waits on the server until the console comes for it. It is no order: it gives no right and skips no check, and
the console, and whoever holds it, has the last word.

    client.say_what_pickups_do("ask")                  # once its user chose, on that console
    for left in client.iter_pickups(console="current", state="open"):
        does = pickup_action(left, console=me, accept="ask", capped=capped, held=installed)
        if does == "ask":
            ...                                        # show the game and `left.by`, then:
            client.say_pickup(left.id, "queued")       # or "declined"

Test vectors: `vectors/pickups.json`. The server's side is in `lantern.server.pickups`."""

from __future__ import annotations

from collections.abc import Collection
from typing import TYPE_CHECKING, Literal

from lantern._base import JSONValue
from lantern.profiles import served, title_id_ok
from lantern.vocabulary import PLATFORM

if TYPE_CHECKING:  # the models read their lists with usable_pickups()
    from lantern._generated.models import Pickup

__all__ = [
    "ACCEPTS",
    "CONSOLES_LIMIT",
    "FAILURES",
    "FINAL",
    "OPEN",
    "SAID",
    "STATES",
    "TITLES_LIMIT",
    "Does",
    "pickup_action",
    "pickup_step",
    "said_ok",
    "usable_pickups",
]

#: What a console does with a pickup (SPEC.md § 23.1): takes none, asks its user before each, or queues them.
ACCEPTS: tuple[str, ...] = ("none", "ask", "auto")
#: The states of a pickup the console has not finished with, then the final ones (SPEC.md § 23.3).
OPEN: tuple[str, ...] = ("waiting", "seen", "queued")
FINAL: tuple[str, ...] = ("installed", "declined", "failed", "expired")
STATES: tuple[str, ...] = (*OPEN, *FINAL)
#: The states a console says; the server alone gives `waiting` and `expired`.
SAID: tuple[str, ...] = ("seen", "queued", "installed", "declined", "failed")
#: Why a pickup failed: no room, this console cannot run it, the server no longer gives it…
FAILURES: tuple[str, ...] = ("space", "incompatible", "gone", "download", "install", "other")
#: The games, and the consoles, of one request (SPEC.md § 23.2).
TITLES_LIMIT, CONSOLES_LIMIT = 8, 32

_STEPS: dict[str, tuple[str, ...]] = {"waiting": SAID, "seen": SAID[1:], "queued": SAID[2:]}

Does = Literal["skip", "decline", "installed", "ask", "queue"]


def said_ok(state: object, reason: object = None) -> bool:
    """Whether a console may say `state` with that `reason`: `failed` has one of FAILURES, no other has any."""
    if state not in SAID:
        return False
    return reason in FAILURES if state == "failed" else reason is None


def pickup_step(state: str, to: object, reason: object = None) -> Literal["change", "same", "conflict", "bad"]:
    """What a server does when the console of a pickup in `state` says `to`: change it, nothing for the state it already
    has, refuse the step (409, L-23.3-1), or the request (400, L-23.3-2)."""
    if not said_ok(to, reason):
        return "bad"
    if to == state:
        return "same"
    return "change" if to in _STEPS.get(state, ()) else "conflict"


def _names_a_game(platform: JSONValue, title_id: JSONValue) -> bool:
    if not (isinstance(platform, str) and isinstance(title_id, str) and PLATFORM.match(platform)):
        return False
    return served(platform) and title_id_ok(platform, title_id)


def usable_pickups(value: JSONValue) -> JSONValue:
    """Of a list of pickups, those that name a game this library can read (L-23.3-7); anything else as it is."""
    if not isinstance(value, list):
        return value
    return [p for p in value if isinstance(p, dict) and _names_a_game(p.get("platform"), p.get("title_id"))]


def pickup_action(
    pickup: Pickup | JSONValue, console: str, accept: str, *, capped: bool = False, held: Collection[str] = ()
) -> Does:
    """What the client on `console` (its id, § 23.1) does with a pickup it reads (SPEC.md § 23.4): `skip` it, say
    `declined`, say `installed` (the game is there already), `ask` its user, or `queue` it.

    `accept` is what its user chose on this console, never what the server says; `capped`, whether its token has a
    rating cap, which `auto` does not go with; `held`, the title ids installed. A game queued is then held to all that
    one its user asked for there meets (L-23.4-3)."""
    doc = pickup if isinstance(pickup, (dict, list, str, int, float, type(None))) else pickup.to_json()
    if not isinstance(doc, dict):
        return "skip"
    title_id = doc.get("title_id")
    if not _names_a_game(doc.get("platform"), title_id):
        return "skip"
    if doc.get("console") != console or doc.get("state") not in ("waiting", "seen"):
        return "skip"
    if accept not in ("ask", "auto"):
        return "decline"
    if title_id in held:
        return "installed"
    return "queue" if accept == "auto" and not capped else "ask"
