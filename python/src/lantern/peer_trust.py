"""Trusting a peer's connection (SPEC.md § 19.6): a peer's certificate is its own, so a client pins it
per peer `uid`, as it pins its server's (§ 5.3), and asks its user when it cannot.

`peer_state()` puts a peer in one of six states from what the client holds (`pin`), whether the peer
answers HTTPS, the `spki` its reply announces and the fingerprint of the certificate of the connection
(test vectors: `vectors/peer-pinning.json`). Four states ask (trust once, pin, refuse; refuse by default);
`known` and `first sight` never do. `PeerPins` is where a client keeps its pins (`MemoryPeerPins`,
`FilePeerPins`: JSON, by the `schema` rule); `vet_peers()` is what the clients run before a grant goes to
a peer. A client with no one to ask (no `chooser`) refuses (L-19.6-5).

    state = peer_state(pins.pinned(peer.uid), tls=peer.tls, announced=peer.spki, presented=seen)
    if state in ASKING: choice = chooser(PeerQuestion(...))
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from lantern._base import SCHEMA, JSONObject
from lantern.discovery import FoundPeer
from lantern.errors import LanternError, TransportError
from lantern.grants import peer_over_link
from lantern.spki import SHA256_HEX, short
from lantern.store import read_strict, save_document

PeerState = Literal["known", "first sight", "unpinnable", "changed", "downgraded", "unprotected"]
PeerChoice = Literal["trust-once", "pin", "refuse"]

#: The states that ask the user (§ 19.6).
ASKING: frozenset[str] = frozenset({"unpinnable", "changed", "downgraded", "unprotected"})
#: The choices, the default last (L-19.6-4).
CHOICES: tuple[PeerChoice, ...] = ("trust-once", "pin", "refuse")
#: The choices for a peer with no `uid`, which has no pin to keep (L-19.6-10).
CHOICES_UNIDENTIFIED: tuple[PeerChoice, ...] = ("trust-once", "refuse")
DEFAULT_CHOICE: PeerChoice = "refuse"


@dataclass(frozen=True)
class PeerPin:
    """What a client keeps for a peer: `tls` with the fingerprint (`spki`, lower-case hex) of its
    certificate, or `plain`."""

    mode: Literal["tls", "plain"]
    spki: str | None = None

    def __post_init__(self) -> None:
        if self.mode == "tls" and (self.spki is None or not SHA256_HEX.match(self.spki)):
            raise ValueError("a tls pin carries a SHA-256 fingerprint in lower-case hex")
        if self.mode == "plain" and self.spki is not None:
            raise ValueError("a plain pin carries no fingerprint")


def peer_state(
    pin: PeerPin | None, *, tls: bool, announced: str | None, presented: str | None, identified: bool = True
) -> PeerState:
    """The state of a peer (SPEC.md § 19.6's table). `announced` is the `spki` its reply gives (None for
    none), `presented` the fingerprint of the certificate of the connection it will be used over (None
    when it is plain HTTP, or shows no certificate). `identified` is False for a peer with no `uid` (§ 19.5): it
    has no pin, whatever `pin` says, and is always in a state that asks (L-19.6-10)."""
    if not identified:
        return "unpinnable" if tls else "unprotected"
    if not tls:
        if pin is not None and pin.mode == "tls":
            return "downgraded"
        return "known" if pin is not None else "unprotected"
    if pin is not None and pin.mode == "tls":
        same = presented is not None and presented == pin.spki and (announced is None or announced == pin.spki)
        return "known" if same else "changed"
    # No pin, or a plain one, and the peer now speaks HTTPS.
    return "first sight" if announced is not None and presented == announced else "unpinnable"


#: What a user reads in a state that asks (L-19.6-3): what is wrong, in words.
REASONS: dict[str, str] = {
    "unpinnable": (
        "This peer shows no fingerprint for its certificate, or its certificate is not the one it announces: "
        "nothing says that this is the peer it claims to be."
    ),
    "changed": (
        "This peer's certificate is not the one pinned for it: it may have renewed its key, or another device "
        "may be answering in its place."
    ),
    "downgraded": (
        "This peer encrypted its connection before and now does not: the grant and the file would cross the "
        "network in the clear, to anyone who listens."
    ),
    "unprotected": (
        "This peer does not encrypt its connection: the grant and the file would cross the network in the "
        "clear, to anyone who listens."
    ),
}


@dataclass(frozen=True)
class PeerQuestion:
    """What a client shows its user in a state that asks: the `peer`, the `state`, `reason` (words, L-19.6-3),
    the fingerprint the peer shows now (`presented`, with its short form `short_presented`) and the one
    pinned (`pinned`), and the `choices`, `default` being "refuse"."""

    peer: FoundPeer
    state: PeerState
    reason: str
    presented: str | None
    pinned: PeerPin | None
    choices: tuple[PeerChoice, ...] = CHOICES
    default: PeerChoice = DEFAULT_CHOICE

    @property
    def short_presented(self) -> str | None:
        return short(self.presented) if self.presented else None

    @property
    def short_pinned(self) -> str | None:
        return short(self.pinned.spki) if self.pinned is not None and self.pinned.spki else None


#: Asks the user (a screen, a prompt); a client that cannot (a transfer in the background) gives none.
PeerChooser = Callable[[PeerQuestion], PeerChoice]


class PeerPins(Protocol):
    """Where a client keeps the pins of its peers, per console profile and per peer `uid` (L-19.6-6)."""

    def pinned(self, uid: str) -> PeerPin | None: ...

    def pin(self, uid: str, pin: PeerPin) -> None: ...

    def forget(self, uid: str) -> None:
        """Forgets a peer, which is then in First sight or Unprotected again (L-19.6-7)."""
        ...

    def all(self) -> dict[str, PeerPin]:
        """The peers pinned, for the user to see (L-19.6-7)."""
        ...


class MemoryPeerPins:
    """Peer pins kept in memory."""

    def __init__(self) -> None:
        self._pins: dict[str, PeerPin] = {}
        self._lock = threading.Lock()

    def pinned(self, uid: str) -> PeerPin | None:
        with self._lock:
            return self._pins.get(uid)

    def pin(self, uid: str, pin: PeerPin) -> None:
        with self._lock:
            self._pins[uid] = pin

    def forget(self, uid: str) -> None:
        with self._lock:
            self._pins.pop(uid, None)

    def all(self) -> dict[str, PeerPin]:
        with self._lock:
            return dict(self._pins)


def _read_pin(value: object) -> PeerPin | None:
    if not isinstance(value, dict):
        return None
    mode, spki = value.get("mode"), value.get("spki")
    try:
        if mode == "tls" and isinstance(spki, str):
            return PeerPin("tls", spki)
        if mode == "plain":
            return PeerPin("plain")
    except ValueError:
        return None
    return None


class FilePeerPins:
    """Peer pins kept in a JSON file: {"schema": 1, "peers": {"<uid>": {"mode": "tls", "spki": "<hex>"}}}.
    By the `schema` rule: a newer file is read as absent and never written over (pin() raises
    store.NewerOnDisk), keys this library does not know are kept, an unreadable file raises
    store.UnreadableOnDisk. An entry that is not of this form is no pin."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def _read(self) -> JSONObject:
        doc = read_strict(self.path, known=SCHEMA)
        return doc if doc is not None else {"schema": SCHEMA, "peers": {}}

    def _peers(self) -> dict[str, object]:
        peers = self._read().get("peers")
        return dict(peers) if isinstance(peers, dict) else {}

    def pinned(self, uid: str) -> PeerPin | None:
        with self._lock:
            return _read_pin(self._peers().get(uid))

    def all(self) -> dict[str, PeerPin]:
        with self._lock:
            return {u: p for u, v in self._peers().items() if (p := _read_pin(v)) is not None}

    def _update(self, uid: str, pin: PeerPin | None) -> None:
        with self._lock:
            doc = self._read()
            peers = self._peers()
            if pin is None:
                peers.pop(uid, None)
            else:
                peers[uid] = {"mode": pin.mode} | ({"spki": pin.spki} if pin.spki else {})
            doc["peers"] = peers  # type: ignore[assignment]
            save_document(self.path, doc, known=SCHEMA)

    def pin(self, uid: str, pin: PeerPin) -> None:
        self._update(uid, pin)

    def forget(self, uid: str) -> None:
        self._update(uid, None)


@dataclass(frozen=True)
class VettedPeer:
    """A peer a grant may go to, and the fingerprint the connection must carry (None: plain HTTP)."""

    peer: FoundPeer
    spki: str | None
    state: PeerState


class PeerRefused(LanternError):
    """A peer the user, or the lack of one, refused (L-19.6-5): its file comes from another source."""


def _pin_of(peer: FoundPeer, pins: PeerPins) -> PeerPin | None:
    """What is pinned for `peer`: nothing is looked up for a peer with no `uid` (L-19.5-6)."""
    return None if peer.uid is None else pins.pinned(peer.uid)


def _question(peer: FoundPeer, state: PeerState, presented: str | None, pin: PeerPin | None) -> PeerQuestion:
    choices = CHOICES if peer.uid is not None else CHOICES_UNIDENTIFIED
    return PeerQuestion(peer, state, REASONS[state], presented, pin, choices)


def question_for(peer: FoundPeer, presented: str | None, pins: PeerPins) -> PeerQuestion | None:
    """What the user is asked about `peer`, None in a state that does not ask (known, first sight), and of a
    peer that answers plain HTTP on a link between two devices, refused without a question (L-19.8-2)."""
    if peer_over_link(peer.address, peer.tls) == "refuse":
        return None
    pin = _pin_of(peer, pins)
    state = peer_state(pin, tls=peer.tls, announced=peer.spki, presented=presented, identified=peer.uid is not None)
    return _question(peer, state, presented, pin) if state in ASKING else None


def vet_peer(
    peer: FoundPeer,
    presented: str | None,
    pins: PeerPins,
    chooser: PeerChooser | None,
) -> VettedPeer | None:
    """Decides one peer before anything but the TLS handshake is sent to it (L-19.6-1): None when it is
    refused. `known` and `first sight` go on (the latter pins what it shows); the others ask `chooser`, and
    no chooser is a refusal (L-19.6-5). "trust once" keeps nothing; "pin" keeps what the peer shows now, in
    place of any former pin. A peer that answers plain HTTP on a link between two devices is refused before
    all this: nobody is asked, and a `plain` pin is neither used nor kept for it (L-19.8-2)."""
    if peer_over_link(peer.address, peer.tls) == "refuse":
        return None
    pin = _pin_of(peer, pins)
    state = peer_state(pin, tls=peer.tls, announced=peer.spki, presented=presented, identified=peer.uid is not None)
    if state == "known":
        return VettedPeer(peer, pin.spki if pin is not None else None, state)
    if state == "first sight":
        assert presented is not None
        assert peer.uid is not None  # a peer with no uid is never in this state
        pins.pin(peer.uid, PeerPin("tls", presented))
        return VettedPeer(peer, presented, state)
    if chooser is None:
        return None
    question = _question(peer, state, presented, pin)
    choice = chooser(question)
    if choice == "trust-once":
        return VettedPeer(peer, presented if peer.tls else None, state)
    if choice == "pin" and peer.uid is not None:  # a peer with no uid offers no such choice: "pin" is a refusal
        if peer.tls:
            if presented is None:
                return None  # a certificate to pin is needed
            pins.pin(peer.uid, PeerPin("tls", presented))
            return VettedPeer(peer, presented, state)
        pins.pin(peer.uid, PeerPin("plain"))
        return VettedPeer(peer, None, state)
    return None  # "refuse", or anything else the chooser answered


def vet_peers(
    peers: Sequence[FoundPeer],
    pins: PeerPins,
    chooser: PeerChooser | None,
    read_certificate: Callable[[FoundPeer], str | None],
) -> list[VettedPeer]:
    """The peers a grant may go to. `read_certificate(peer)` is the fingerprint of the certificate the
    peer's HTTPS connection presents (None when it shows none: the peer is then unpinnable or changed; a
    TransportError leaves the peer out); it is not called for a peer that speaks plain HTTP."""
    out: list[VettedPeer] = []
    for peer in peers:
        try:
            presented = read_certificate(peer) if peer.tls else None
        except TransportError:
            continue  # unreachable: nothing to decide, nothing sent
        vetted = vet_peer(peer, presented, pins, chooser)
        if vetted is not None:
            out.append(vetted)
    return out
