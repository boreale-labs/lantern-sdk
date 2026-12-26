"""A server's companions (SPEC.md § 26): the other servers of its owner that it names to its devices, with an
invitation for each device that asks. What a client decides of them; no I/O. Test vectors: `vectors/companions.json`.

A console that knows both goes on from one when the other is down. Its user says yes once, and types nothing:

    found = client.companions()                                 # once a day at most, while all goes well
    for there in to_offer(found, known=my_uids, refused=said_no_to):
        if not screen.ask(there.name, there.urls[0], by=hello.name):    # before anything is asked (L-26.3-3)
            said_no_to.add(there.uid)                           # and not asked again by itself (L-26.3-4)
            continue
        invitation = client.companion_invitation(there.uid)     # used at once
        ...                                                     # connect to one of there.urls, read its handshake
        if may_redeem(there, uid=its.uid, presented=its_key, vouched=a_ca_does):
            ...                                                 # pair there with invitation.code, and a new key

Where may_redeem() says no, stop and say so, without a way to go on anyway (L-26.3-6). Nothing agreed to on one server
is agreed to on the other (L-26.3-7), and a companion that leaves the list stays on the device (L-26.3-8). The server's
side is in `lantern.server.companions`."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable
from typing import Final, Literal

from lantern._base import JSONValue
from lantern._generated.models import Companion
from lantern.uid import is_valid_uid
from lantern.vocabulary import SHA256

__all__ = [
    "COMPANIONS_LIMIT",
    "URLS_LIMIT",
    "Companion",
    "at_new_address",
    "may_redeem",
    "origin_ok",
    "read_companions",
    "to_offer",
]

#: The companions of a list, and the addresses of each (SPEC.md § 26.1).
COMPANIONS_LIMIT: Final = 16
URLS_LIMIT: Final = 4
_ORIGIN = re.compile(r"https://(?:[a-z0-9][a-z0-9.-]{0,252}|\[[0-9a-f:]{2,45}\])(?::([1-9][0-9]{0,4}))?")


def origin_ok(url: JSONValue) -> bool:
    """Whether `url` is an address of a companion: `https`, a host, a port if need be, and nothing after."""
    found = _ORIGIN.fullmatch(url) if isinstance(url, str) else None
    return found is not None and int(found[1] or 443) <= 65535


def read_companions(document: JSONValue) -> list[Companion]:
    """The companions of a list that a client can use, in its order (L-26.3-1). One without a uid, a name or an address
    is left out, and one whose `spki` is wrong, never read as one without; an address of another form is left out
    alone. A uid given twice counts once, the first time."""
    items = document.get("items") if isinstance(document, dict) else None
    out: list[Companion] = []
    seen: set[str] = set()
    for item in items[:COMPANIONS_LIMIT] if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        uid, name, urls, spki = item.get("uid"), item.get("name"), item.get("urls"), item.get("spki")
        if not isinstance(uid, str) or not is_valid_uid(uid) or uid in seen:
            continue
        usable = [u for u in urls[:URLS_LIMIT] if isinstance(u, str) and origin_ok(u)] if isinstance(urls, list) else []
        if not isinstance(name, str) or not name.strip() or not usable:
            continue
        if "spki" in item and not (isinstance(spki, str) and SHA256.fullmatch(spki)):
            continue
        seen.add(uid)
        out.append(Companion(uid=uid, name=name, urls=usable, spki=spki if isinstance(spki, str) else None))
    return out


def to_offer(
    companions: Iterable[Companion],
    known: Collection[str],
    refused: Collection[str] = (),
    *,
    by_companion: bool = False,
) -> list[Companion]:
    """Those a client may offer its user (L-26.3-2, L-26.3-4). `known`: the uids of the servers the device has, the one
    that names them included; `refused`: those its user said no to; `by_companion`: the server that names them is itself
    known only as a companion, and friends of friends are not the user's choice."""
    return [] if by_companion else [c for c in companions if c.uid not in known and c.uid not in refused]


def _trusted(spki: str | None, presented: str | None, vouched: bool) -> bool:
    return presented == spki if spki is not None else vouched


def may_redeem(companion: Companion, uid: str, presented: str | None, vouched: bool) -> bool:
    """Whether an invitation's code may be sent to the server that answered (L-26.3-5): `uid`, its handshake's;
    `presented`, the SHA-256 of its certificate's key (`lantern.spki`); `vouched`, whether the CA store takes the
    certificate, which counts only for a companion without an `spki`."""
    return uid == companion.uid and _trusted(companion.spki, presented, vouched)


def at_new_address(
    pinned: str | None, uid: str, said: str, presented: str | None, vouched: bool
) -> Literal["use", "ask", "stop"]:
    """What a client does of another address for the server `uid` it has, where the handshake says `said`: `use` it,
    `ask` its user first, showing the new host, or `stop` (L-26.3-9, L-26.3-10). `pinned`: the key kept for that uid,
    None without one. Nothing of that server's, a token above all, is sent there before."""
    if uid != said or not _trusted(pinned, presented, vouched):
        return "stop"
    return "use" if pinned is not None else "ask"
