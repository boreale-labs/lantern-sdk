"""How a file is read while its server is away, without its I/O (SPEC.md § 27.6): the server first, then the mirrors of
a permit, then the consoles nearby that the server vouches for, and the server again as soon as it answers.

`Nearby` is the Route of such a file: FileReader reads by it as by the sources of a grant, and checks what comes against
the server's own document, whoever gave it (L-27.6-4). It signs each request on the permit, for the certificate that the
holder shows on the very connection it goes by. LanternClient and AsyncLanternClient drive it.
"""

from __future__ import annotations

import logging
import ssl
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import TypeVar
from urllib.parse import urlsplit

from lantern._base import LanternError
from lantern._generated.models import App, Package
from lantern.client import reader
from lantern.client.reader import PATIENCE, MirrorMemory, Route, SlowSource, origin_of
from lantern.client.shared import MAX_PEERS, Source, range_request, side_request
from lantern.client.tls import fetch_certificate, verified_context
from lantern.client.transport import Request
from lantern.discovery import FoundPeer
from lantern.errors import IntegrityError, PinMismatch, ProblemError, TransportError, UnexpectedResponse
from lantern.grants import near_peer
from lantern.offline import KeptPermit, after_holder, is_loopback, vouched_for, without_server
from lantern.signatures import DeviceKey
from lantern.spki import CertificateError, spki_sha256

#: A client on its permit tries its server again after these seconds at the earliest, or after this many times what the
#: last try took: a server that lets it wait does not slow the file by more than a tenth.
SERVER_EVERY = 60.0
SERVER_SHARE = 10
#: Below these bytes per second, a holder gives nothing worth waiting for, even alone.
STALLED = 1 << 10
#: The consoles nearby that are asked for their card, of which 2 at most then give the file (L-19.5-2).
CANDIDATES = 8

_LOG = logging.getLogger("lantern")
_T = TypeVar("_T")


@dataclass
class NearHolder:
    """A holder that a permit may go to: its `base`, the `spki` that the server gave for a mirror, or the `peer` whose
    card is to be read. `met`: whether its connection was checked, and `presented` the fingerprint it shows."""

    base: str
    spki: str | None = None
    peer: FoundPeer | None = None
    met: bool = False
    presented: str | None = None
    #: What to add to this client's time to have the holder's, once it said that they differ (L-27.6-5).
    offset: float = field(default=0.0)

    @property
    def secure(self) -> bool:
        return self.base.startswith("https://")


def holders_of(kept: KeptPermit, peers: Sequence[FoundPeer], *, link: bool = False) -> list[NearHolder]:
    """Whom a permit may go to, in order (§ 27.6): its mirrors, then consoles of the network, over HTTPS alone
    (L-27.5-7), when the server lets consoles give; plain HTTP to a mirror on loopback, for tests. `link`: the
    user opened or joined a link between two devices (§ 19.8), whose consoles are then asked too."""
    found = [
        NearHolder(m.url, m.spki)
        for m in kept.mirrors
        if m.url.startswith("https://") or is_loopback(urlsplit(m.url).hostname)
    ]
    near = [
        p for p in peers if p.tls and p.uid is not None and kept.uid in p.servers and near_peer(p.address, True, link)
    ]
    return found + ([NearHolder(p.url, None, p) for p in near[:CANDIDATES]] if kept.peers else [])


class Nearby(Route):
    """Where a file is read on `kept`, its server away; None, a permit that ended or one that does not list the file
    leave the server alone."""

    def __init__(
        self,
        file: App | Package,
        kept: KeptPermit | None,
        device: DeviceKey,
        *,
        memory: MirrorMemory,
        now: object,
        peers: Sequence[FoundPeer] = (),
        patience: float = PATIENCE,
        link: bool = False,
    ) -> None:
        super().__init__(file, memory=memory, now=now, patience=patience)  # type: ignore[arg-type]
        self.kept, self.device, self.patience = kept, device, patience
        usable = kept is not None and kept.good(self.now()) and kept.lists(file.sha256)
        self._near = {
            self._url(h): h for h in (holders_of(kept, peers, link=link) if kept is not None and usable else [])
        }
        self._last: list[str] = []  # those that are slow, after the others
        self._cuts = 0  # how often the only one left was cut to try the server
        self._server_at = self._asked = float("-inf")
        #: Why the server is away: its last error. None while it answers.
        self.away: LanternError | None = None
        self._signed_again = False
        self._created = 0.0

    def _url(self, holder: NearHolder, kind: str = "blobs") -> str:
        return f"{holder.base}/v1/{kind}/sha256/{self.file.sha256}"

    # The sources.

    def holder(self, source: Source) -> NearHolder:
        return self._near[source.url]

    def sources(self) -> list[Source]:
        """The holders that may still be asked, in their order, the slow ones last. While 2 consoles that
        were vouched for give, no other is asked for its card (L-19.5-2)."""
        full = sum(h.met and h.peer is not None and u not in self._left for u, h in self._near.items()) >= MAX_PEERS
        left = [
            u
            for u, h in self._near.items()
            if u not in self._left and not self.memory.banned(u) and (h.met or h.peer is None or not full)
        ]
        ordered = [u for u in left if u not in self._last] + [u for u in self._last if u in left]
        return [Source(u, self._near[u].peer is not None, {}, named=True) for u in ordered]

    def _server_due(self) -> bool:
        return self.memory.clock() >= self._server_at

    def current(self) -> Source:
        """The server first (L-27.6-1), and again a minute after it failed; meanwhile a holder, the same for as long as
        it serves."""
        server = Source(self.file.file, None, {})
        if self._server_due():
            self._asked = self.memory.clock()
            return server
        found = self.sources()
        if not found:
            return server
        free = [s for s in found if not self.later.left(s.url)] or [min(found, key=lambda s: self.later.left(s.url))]
        source = next((s for s in free if s.url == self._current), free[0])
        self._current = source.url
        return source

    def delay(self) -> float:
        """As a Route's, but never past the time to try the server again."""
        source = self.current()
        wait = self.later.left(source.url)
        return wait if source.peer is None else min(wait, max(0.0, self._server_at - self.memory.clock()))

    def leaves(self, source: Source, rate: float) -> bool:
        """A slow holder is left for another, or to try the server again, less and less often: what is cut is asked
        again. Else it is better than none, unless it hardly gives anything."""
        if source.peer is None:
            return False
        again = self._server_at + SERVER_EVERY * (2 ** min(self._cuts, 10) - 1)
        return rate < STALLED or len(self.sources()) > 1 or self.memory.clock() >= again

    def longest(self, source: Source) -> int:
        """What a holder gives in a minute, so that the server is tried again in time (L-27.6-1)."""
        return min(reader.RANGE, max(reader.MEASURE, int(SERVER_EVERY * (self.memory.rate(source.url) or 0))))

    def failed(self, source: Source, error: LanternError) -> None:
        """What comes after a failure. Raises the server's own error when no holder is left, or when that error is an
        answer: its caller then erases the permit if lantern.offline.erases() says so (L-27.6-2)."""
        if source.peer is None:
            self._server_failed(source, error)
            return
        if self.later.holds(source.url, error, server=False) is not None:
            if self.later.waited(source.url) <= self.patience:
                return
        elif isinstance(error, SlowSource) and error.rate >= STALLED:
            self._cuts += len(self.sources()) == 1
            self._changed, self._current = self.memory.clock(), None
            self._last = [*(u for u in self._last if u != source.url), source.url]
            return
        if isinstance(error, IntegrityError):
            _LOG.warning("%s gave other bytes than its server's: %s", origin_of(source.url), error)
            self.memory.lied(source.url)
        else:
            _LOG.info("%s is left for this file: %s", origin_of(source.url), error)
        self._left.add(source.url)
        if not self.sources() and not self._server_due() and self.away is not None:
            raise self.away from error

    def _server_failed(self, source: Source, error: LanternError) -> None:
        gone = isinstance(error, TransportError) and not isinstance(error, PinMismatch)
        if isinstance(error, ProblemError):
            gone = without_server(error.status, error.code) == "permit"
        if not gone:
            super().failed(source, error)  # its answer: a wait that it asks for, or its error
            return
        now = self.memory.clock()
        self.away = error
        self._server_at = now + max(SERVER_EVERY, SERVER_SHARE * (now - self._asked))
        if not self.sources():
            raise error
        _LOG.info("the server is away, its permit is used: %s", error)

    # The requests.

    def meets(self, source: Source, presented: str | None, card: object = None) -> None:
        """The holder's connection shows `presented`; `card` is what a console gave over it. Raises for one that a
        permit does not go to (L-27.5-7, L-27.5-8)."""
        holder = self.holder(source)
        assert self.kept is not None
        if holder.peer is not None and not vouched_for(
            card, uid=self.kept.uid, key=self.kept.key, peer=holder.peer.uid, presented=presented, now=self.now()
        ):
            raise UnexpectedResponse(f"{holder.base}: its server does not vouch for this console")
        holder.presented, holder.met = presented, True

    def request(self, source: Source, user_agent: str, start: int, end: int) -> Request:
        """The request for the bytes `start` to `end`, signed for the certificate that the holder shows."""
        return range_request(user_agent, source.url, self._headers(source, source.url), start, end)

    def index_request(self, source: Source, user_agent: str) -> Request:
        url = self._url(self.holder(source), "chunks")
        return side_request(user_agent, url, self._headers(source, url), base={"Accept-Encoding": "identity"})

    def _headers(self, source: Source, url: str) -> dict[str, str]:
        holder = self.holder(source)
        assert self.kept is not None
        assert holder.met
        self._created = float(int(self.now() + holder.offset))
        return self.kept.headers(
            self.device, self.file.sha256, "GET", url, holder.presented, created=int(self._created)
        )

    def signs_again(self, source: Source, status: int, date: float | None, again: bool) -> bool:
        """Whether to sign the same request once more, by the holder's time (L-27.6-5), its `date`."""
        if after_holder(status, self._created, date, again) != "sign" or date is None:
            return False
        self.holder(source).offset = date - self.now()
        return True

    def takes_the_time(self) -> bool:
        """Whether the server's time may be taken from its 401 `signature_expired`, once for a file: a clock that
        drifted while the server was away is no reason to erase a permit."""
        first, self._signed_again = not self._signed_again, True
        return first


def index_time(size: int) -> float:
    """The seconds that a holder has to give a chunk index of this size, the slowest that is worth asking."""
    return reader.SILENCE + size / reader.SLOWEST


def within(seconds: float, call: Callable[[], _T], late: Callable[[], LanternError]) -> _T:
    """What `call` gives, or `late()` raised when it takes longer: a holder that sends a byte now and then never trips
    the timeout of a connection. A call that is late ends by itself, in its thread."""
    done: list[_T] = []
    failed: list[BaseException] = []

    def run() -> None:
        try:
            done.append(call())
        except BaseException as e:  # noqa: BLE001 - raised again by who waits
            failed.append(e)

    thread = threading.Thread(target=run, name="lantern-nearby", daemon=True)
    thread.start()
    thread.join(seconds)
    if failed:
        raise failed[0]
    if not done:
        raise late()
    return done[0]


def holder_certificate(holder: NearHolder, timeout: float, context: ssl.SSLContext | None) -> str | None:
    """The fingerprint of the certificate that a holder shows, before anything is sent to it (L-27.6-3): that of the
    server's word for a mirror, one that the CA store (`context`, the system's by default) vouches for when it gave
    none, whatever a console shows, whose card decides. None over plain HTTP, on loopback. Blocking."""
    if not holder.secure:
        return None
    parts = urlsplit(holder.base)
    host, port = parts.hostname or "", parts.port or 443
    free = holder.spki is not None or holder.peer is not None
    if holder.peer is not None:
        host, port = holder.peer.address, holder.peer.port
    der = fetch_certificate(host, port, timeout, None if free else context or verified_context())
    try:
        seen = spki_sha256(der)
    except CertificateError as e:
        raise UnexpectedResponse(f"{holder.base}: {e}") from None
    if holder.spki is not None and seen != holder.spki:
        raise PinMismatch(seen, holder.spki, holder.base)
    return seen


def card_request(holder: NearHolder, user_agent: str, uid: str) -> Request:
    """Asks a console for the card that its server gave it (§ 27.5)."""
    return side_request(user_agent, f"{holder.base}/v1/offline/cards/{uid}", {}, base={"Accept": "application/json"})


__all__ = [
    "SERVER_EVERY",
    "NearHolder",
    "Nearby",
    "card_request",
    "holder_certificate",
    "holders_of",
    "index_time",
    "within",
]
