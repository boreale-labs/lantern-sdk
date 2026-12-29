"""What a server asks for (SPEC.md § 5.10), and where a pairing stands (§ 5.2), on the client's side.

A server's owner may **propose** a choice of telemetry, a section or a use, or **require** it: the handshake says so to
every caller in `asks`, before any token. A client then asks its user before it asks for a code:

    plan = pairing_plan_of(client.handshake(), reads=("system", "play"))
    if plan.why == "older":
        ...                                   # this server requires what this version does not know: update the app
    elif plan.screen is not None:             # the server requires something: the screen first
        accepted = show(plan.screen)          # the choices accepted; () when they refused
        plan = pairing_plan_of(client.hello, reads=("system", "play"), answer=accepted)
    if plan.pair:
        pairing = client.pair("Lea's Switch", ["library"], agreed=plan.agreed)

While the code is shown, `Pairing.progress` says the state in words and the seconds left (`pairing_state()` is the
rule behind it).
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass

from lantern._base import JSONObject, JSONValue
from lantern._generated.models import Asks, Handshake
from lantern.telemetry import SECTIONS, USES

#: The longest life of a code, in seconds (SPEC.md § 5.2): an `expires` beyond it is not read.
CODE_LIFE = 600

#: The states a client shows while a device pairs: the first two while it waits, the others once it is over.
PAIRING_STATES = ("waiting", "seen", "paired", "refused", "expired", "ended")


@dataclass(frozen=True, slots=True)
class AsksRead:
    """What a client reads of `asks`: the choices of telemetry that the server requires and those it proposes, among
    the ones this version knows, and `older`: whether it requires one that this version does not know, in telemetry
    or in a member that came later (L-5.10-71)."""

    required: tuple[str, ...] = ()
    proposed: tuple[str, ...] = ()
    older: bool = False


def _strings(value: JSONValue) -> list[str]:
    return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []


def read_asks(asks: Asks | Mapping[str, JSONValue] | None) -> AsksRead:
    """`asks` as a client reads it, from the handshake's (`Handshake.asks`) or from a problem's
    (`AgreementRequired.asks`); nothing is asked where it is None. What is not known and not required is skipped."""
    if asks is None:
        return AsksRead()
    doc: Mapping[str, JSONValue] = asks.to_json() if isinstance(asks, Asks) else asks
    known = SECTIONS + USES
    required: tuple[str, ...] = ()
    proposed: tuple[str, ...] = ()
    older = False
    for member, said in doc.items():
        wanted = said.get("required") if isinstance(said, dict) else None
        if member != "telemetry" or not isinstance(said, dict):
            older = older or bool(wanted)
            continue
        needed, offered_too = _strings(wanted), _strings(said.get("proposed"))
        offered = [c for c in known if c in _strings(said.get("sections")) + _strings(said.get("uses"))]
        older = older or any(c not in known for c in needed)
        required = tuple(c for c in offered if c in needed)
        proposed = tuple(c for c in offered if c in offered_too and c not in needed)
    return AsksRead(required, proposed, older)


@dataclass(frozen=True, slots=True)
class AsksScreen:
    """What a client asks before the code, where the server requires something (L-5.10-69): `required`, the lines
    it marks and locks, saying that to refuse one is not to use this server; `unread`, the required sections that
    this app does not read, which are not asked and are no refusal; `proposed`, the lines that may start at "Yes",
    saying that the server proposes them; `optional`, the others, which start at "No" as before.

    `history_days` counts only with the choice `history` on the screen: the days it is kept, None without a limit,
    which the screen says, and 0 where history is not on it. `rankings_accounts` is there with `rankings`: how many
    accounts a game needs to be in a list (absent in `asks`, 1: L-5.10-47)."""

    required: tuple[str, ...]
    unread: tuple[str, ...]
    proposed: tuple[str, ...]
    optional: tuple[str, ...]
    history_days: int | None = 0
    rankings_accounts: int | None = None

    def to_json(self) -> JSONObject:
        """As the specification's vectors write it (`vectors/asks.json`)."""
        out: JSONObject = {
            "required": [*self.required],
            "unread": [*self.unread],
            "proposed": [*self.proposed],
            "optional": [*self.optional],
        }
        if self.history_days != 0:
            out["history_days"] = self.history_days
        if self.rankings_accounts is not None:
            out["rankings_accounts"] = self.rankings_accounts
        return out


@dataclass(frozen=True, slots=True)
class PairingPlan:
    """What a client does before it asks for a code (L-5.10-69 to L-5.10-72): `screen`, what to ask first, None where
    the server requires nothing and the client asks once paired, as before; `pair`, whether it asks for a code now;
    `agreed`, what it sends with the request, None for nothing; `why` it never will: `older` (the server requires a
    choice that this version does not know: say that the app is older than what this server asks) or `refused` (its
    user refused a required choice: no code is asked for, and nothing is sent, L-5.10-70)."""

    screen: AsksScreen | None
    pair: bool
    agreed: tuple[str, ...] | None = None
    why: str | None = None


def pairing_plan(
    asks: Asks | Mapping[str, JSONValue] | None,
    reads: Collection[str],
    answer: Collection[str] | None = None,
) -> PairingPlan:
    """The plan, from the handshake's `asks` (None: absent), the sections its app reads, and its user's answer on the
    screen: the choices they accepted, an empty collection when they refused, None while they have not answered.

    Nothing is agreed to before the act that closes the screen (L-5.10-7), and `agreed` is sent only after it, to a
    server that requires something (L-5.10-72)."""
    said = read_asks(asks)
    if said.older:
        return PairingPlan(None, False, None, "older")
    if not said.required:
        return PairingPlan(None, True)
    doc: Mapping[str, JSONValue] = asks.to_json() if isinstance(asks, Asks) else (asks or {})
    telemetry = doc.get("telemetry")
    telemetry = telemetry if isinstance(telemetry, dict) else {}
    sections, uses = _strings(telemetry.get("sections")), _strings(telemetry.get("uses"))
    mine = tuple(c for c in SECTIONS + USES if (c in sections and c in reads) or c in uses)
    needed = tuple(c for c in said.required if c in mine)
    days, accounts = telemetry.get("history_days"), telemetry.get("rankings_accounts")
    screen = AsksScreen(
        required=needed,
        unread=tuple(c for c in said.required if c not in mine),
        proposed=tuple(c for c in said.proposed if c in mine),
        optional=tuple(c for c in mine if c not in said.required and c not in said.proposed),
        # None: without a limit, which the screen says
        history_days=_days(days) if "history" in mine else 0,
        rankings_accounts=_accounts(accounts) if "rankings" in mine else None,
    )
    if answer is None:
        return PairingPlan(screen, False)
    if not set(needed) <= set(answer):
        return PairingPlan(screen, False, None, "refused")
    return PairingPlan(screen, True, needed)


def pairing_plan_of(hello: Handshake, reads: Collection[str], answer: Collection[str] | None = None) -> PairingPlan:
    """`pairing_plan()` for the handshake a client read, with or without a token."""
    return pairing_plan(hello.asks, reads, answer)


def _days(value: JSONValue) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _accounts(value: JSONValue) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 1 else 1


@dataclass(frozen=True, slots=True)
class PairingProgress:
    """What a client shows while a device pairs (L-5.2-21): `state`, one of PAIRING_STATES, to say in words; `left`,
    the seconds left to the code, None once it is over."""

    state: str
    left: int | None = None

    @property
    def over(self) -> bool:
        """Whether the client stops polling: it says which end it was, and offers a new code."""
        return self.state not in ("waiting", "seen")


def pairing_state(status: int, doc: JSONValue = None, left: int | None = None) -> PairingProgress:
    """What a client shows from a poll's `status` and its body (`doc`, None without one), and `left`, the seconds it
    counts itself since the last `expires` it read (L-5.2-19 to L-5.2-21). A `202` without a body, or with a state
    that this version does not know, is `waiting`; an `expires` that cannot be (not 0 to 600) is not read, and the
    client keeps its own count. A `410` says `refused` or `expired` when the server told, `ended` otherwise."""
    said = doc if isinstance(doc, dict) else {}
    if status == 200:
        return PairingProgress("paired")
    if status == 410:
        how = said.get("pairing")
        return PairingProgress(how if isinstance(how, str) and how in ("refused", "expired") else "ended")
    seconds = said.get("expires")
    if isinstance(seconds, int) and not isinstance(seconds, bool) and 0 <= seconds <= CODE_LIFE:
        left = seconds
    if left is not None and left <= 0:
        return PairingProgress("expired")
    return PairingProgress("seen" if said.get("state") == "seen" else "waiting", left)


__all__ = [
    "CODE_LIFE",
    "PAIRING_STATES",
    "AsksRead",
    "AsksScreen",
    "PairingPlan",
    "PairingProgress",
    "pairing_plan",
    "pairing_plan_of",
    "pairing_state",
    "read_asks",
]
