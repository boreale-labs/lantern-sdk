"""How a file is read from several sources, without its I/O (SPEC.md § 19.7, § 22.5, Annex B.19): the mirrors a
grant names, the public ones, the peers, and the server last.

`Route` says which source comes next: the server's order, or the fastest of the first ones when they are
measured; it leaves the one that lied, for this file and for an hour (MirrorMemory), the one that refused,
stalled or slowed down, and says when a new grant is due. `FileReader` says which bytes to ask for, checks
them, chunk by chunk with the server's index or whole at the end without one, and goes on from the last
bytes it may keep. LanternClient and AsyncLanternClient drive both.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

from lantern._base import LanternError
from lantern._generated.models import App, Grant, Package
from lantern.chunks import Collector, Index, Piece, Refused, plan
from lantern.client.shared import Source, peer_sources
from lantern.digest import Sha256, sha256_file
from lantern.discovery import FoundPeer
from lantern.errors import InMaintenance, IntegrityError, ProblemError, TransportError, UnexpectedResponse
from lantern.events import Backoff
from lantern.grants import parse_grant
from lantern.http import Headers
from lantern.sources import CHANGE_SECONDS, LIAR_SECONDS, MEASURED_LIMIT, after_source, choose_source, grant_header
from lantern.transfers import PACE_HEADER, Pace, read_pace

#: What a request asks of a mirror, unless less is left; and to measure one, the bytes needed next (Annex B.19).
RANGE = 64 << 20
MEASURE = 4 << 20
#: The first sources of a file of this size or more are measured.
MEASURE_FROM = 100_000_000
#: A source silent for this long is left, as one slower than SLOWEST, or than half the rate it had, for as long.
SILENCE = 10.0
SLOWEST = 32 << 10
#: The first wait after a 429 that says no time, in milliseconds, doubled each time (Annex B.2).
LATER = 1000
#: How long a client waits for its server in one go, in seconds, before it leaves its caller to decide.
PATIENCE = 600.0
#: A grant is asked for again this long before it expires.
RENEW = 60.0

_LOG = logging.getLogger("lantern")


class SlowSource(TransportError):
    """A mirror or a peer that sends too slowly to go on with (Annex B.19): `rate`, in bytes per second."""

    def __init__(self, message: str, rate: float = 0.0) -> None:
        super().__init__(message)
        self.rate = rate


def origin_of(url: str) -> str:
    """The mirror an address is on: its scheme, host and port."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}"


class MirrorMemory:
    """What a client learnt of its server's mirrors, kept an hour and told to nobody: which one lied (L-19.7-10),
    and how fast each was from here. Clients of the same server may share one."""

    LIMIT = 256

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._liars: dict[str, float] = {}
        self._rates: dict[str, tuple[float, float]] = {}

    def lied(self, url: str) -> None:
        self._liars[origin_of(url)] = self.clock()
        while len(self._liars) > self.LIMIT:
            self._liars.pop(next(iter(self._liars)))

    def banned(self, url: str) -> bool:
        when = self._liars.get(origin_of(url))
        return when is not None and self.clock() - when < LIAR_SECONDS

    def measured(self, url: str, rate: float) -> None:
        self._rates.pop(origin_of(url), None)
        self._rates[origin_of(url)] = (rate, self.clock())
        while len(self._rates) > self.LIMIT:
            self._rates.pop(next(iter(self._rates)))

    def rate(self, url: str) -> float | None:
        """The bytes per second it gave within the hour, None when it is not known."""
        rate, when = self._rates.get(origin_of(url), (0.0, float("-inf")))
        return rate if self.clock() - when < LIAR_SECONDS else None


def pace_of(headers: Mapping[str, str], *, server: bool) -> Pace | None:
    """What a file's answer says of its pace: a mirror and a peer know no account (L-6.7-6)."""
    pace = read_pace(headers.get(PACE_HEADER))
    return pace if pace is None or server else pace.told_to_anyone()


class Later:
    """Who asked to come back later, and when (Annex B.2): a 429, or a 503 with Retry-After, is a wait and not a
    failure. The wait is what Retry-After says, or longer: it doubles each time, with some jitter."""

    def __init__(self, patience: float = PATIENCE, clock: Callable[[], float] = time.monotonic) -> None:
        self.patience, self.clock = patience, clock
        self._until: dict[str, float] = {}
        self._backoff: dict[str, Backoff] = {}
        self._pace: dict[str, Pace | None] = {}
        self._waited: dict[str, float] = {}

    def holds(self, url: str, error: LanternError, *, server: bool) -> float | None:
        """How long to leave `url` alone, None when `error` asks for no wait. Nor for the server's own once more than
        `patience` was asked of its client without a byte: when to come back is then the caller's to say."""
        if server and isinstance(error, InMaintenance):
            return None  # its client waits for the end of it as its app says, however long (SPEC.md § 4.4)
        if not isinstance(error, ProblemError) or not (
            error.status == 429 or (error.status == 503 and error.retry_after is not None)
        ):
            return None
        wait = max(self._backoff.setdefault(url, Backoff()).next(LATER), float(error.retry_after or 0))
        waited = self._waited.get(url, 0.0) + wait
        if server and waited > self.patience:
            return None
        self._waited[url], self._until[url] = waited, self.clock() + wait
        self._pace[url] = pace_of(Headers(error.headers), server=server)
        return wait

    def left(self, url: str) -> float:
        """The seconds before `url` may be asked again."""
        return max(0.0, self._until.get(url, 0.0) - self.clock()) if url in self._until else 0.0

    def waited(self, url: str) -> float:
        """The seconds it asked for since its last bytes."""
        return self._waited.get(url, 0.0)

    def pace(self, url: str) -> Pace | None:
        return self._pace.get(url)

    def came(self, url: str) -> None:
        """Bytes came from it."""
        for kept in (self._until, self._backoff, self._pace, self._waited):
            kept.pop(url, None)


class Route:
    """Where one file is read, one source after another; `current()` is the one to ask now."""

    def __init__(
        self,
        file: App | Package,
        *,
        memory: MirrorMemory,
        now: Callable[[], float],
        grant: Grant | None = None,
        mirrors: Sequence[Source] = (),
        peers: Sequence[FoundPeer] = (),
        pins: Mapping[str, str | None] | None = None,
        named: bool = True,
        patience: float = PATIENCE,
    ) -> None:
        """`now` is the server's clock, by which a grant expires; `named` False leaves the grant's sources out."""
        self.file, self.memory, self.now = file, memory, now
        self._mirrors, self._peers, self._pins, self._named = list(mirrors), list(peers), pins, named
        self._left: set[str] = set()
        self.later = Later(patience, memory.clock)
        self._refused: set[str] = set()
        self._current: str | None = None
        self._changed = float("-inf")
        self._trial: list[str] = []
        self._loads: list[str | None] = []
        self._first: list[str] = []
        self._due = False
        self.grant: Grant | None = None
        self._renew_at = self._expires = 0.0
        #: A maintenance kept the server from giving a grant: it is asked again once it is over.
        self.unanswered = False
        #: The server began to send the file: it goes on for as long as it answers, maintenance or not.
        self.begun = False
        self.granted(grant)

    # The grant.

    def granted(self, grant: Grant | None) -> None:
        """The answer to a grant asked for again, whose sources now count (L-19.7-12); None when the server gave
        none: what asks for one is then passed by."""
        self._due, self.grant, self.unanswered = False, grant, False
        parsed = parse_grant(grant.grant) if grant is not None else None
        if parsed is not None:
            exp = parsed[0].exp
            self._renew_at, self._expires = exp - min(RENEW, (exp - self.now()) / 4), float(exp)

    def withheld(self) -> None:
        """The server is in maintenance and gives no other grant: a mirror goes on for as long as this one lasts."""
        if self.grant is not None and self.now() >= self._expires:
            self.grant = None
        self._due, self._renew_at, self.unanswered = False, self._expires, True

    def needs_grant(self) -> bool:
        """Whether to ask the server for another grant before the next request (L-19.7-12): it is about to
        expire, or a source refused it."""
        if self.grant is None or not any("Lantern-Grant" in s.headers for s in self.sources()):
            return False
        return self._due or self.now() >= self._renew_at

    # The sources.

    def named(self) -> list[Source]:
        """The sources the grant names that may still be tried for this file, in their order."""
        if self.grant is None or not self._named:
            return []
        headers = dict(grant_header(self.grant.grant))
        return [
            Source(s.url, False, headers, s.spki, s.load, True)
            for s in self.grant.sources or []
            if s.url not in self._left and not self.memory.banned(s.url)
        ]

    def sources(self) -> list[Source]:
        """What may still be asked before the server: the grant's sources, the public mirrors, the peers."""
        others = [*self._mirrors, *peer_sources(self.file, self._peers, self.grant, self._pins)]
        return [*self.named(), *(s for s in others if s.url not in self._left)]

    def current(self) -> Source:
        """The source to ask: the same while it serves, else the next one, and the server when none is left. One that
        asked to come back later is passed by until then; when all did, the first that may be asked again."""
        server, found = Source(self.file.file, None, {}), self.sources()
        free = [s for s in found if not self.later.left(s.url)]
        source = next((s for s in free if s.url == self._current), free[0] if free else None)
        if source is None:
            source = min([server, *found], key=lambda s: self.later.left(s.url))
        if source.peer is None:
            return source
        self._current = source.url
        return source

    def delay(self) -> float:
        """The seconds to wait before the next request, 0 when a source may be asked now."""
        return 0.0 if self.trial() is not None else self.later.left(self.current().url)

    def waiting(self) -> bool:
        """Whether a source is only passed by for now: the server is then asked for a range, not for all the rest."""
        return any(self.later.left(s.url) for s in self.sources())

    def measure(self) -> None:
        """Measure the first of the grant's sources, three at most, before one is kept (L-19.7-20): those whose
        rate is not known from another file of the hour."""
        first = self.named()[:MEASURED_LIMIT]
        if len(first) > 1:
            self._first, self._loads = [s.url for s in first], [s.load for s in first]
            self._trial = [url for url in self._first if self.memory.rate(url) is None]
            if not self._trial:
                self._choose()

    def trial(self) -> Source | None:
        """The next source to measure, None once each was."""
        while self._trial:
            found = next((s for s in self.named() if s.url == self._trial[0]), None)
            if found is not None and not self.later.left(found.url):
                return found
            self._tried()
        return None

    def _tried(self) -> None:
        self._trial.pop(0)
        if not self._trial:
            self._choose()

    def _choose(self) -> None:
        left = {s.url for s in self.named()}
        rates = [self.memory.rate(url) if url in left else None for url in self._first]
        place = choose_source(self._loads, rates)
        if place is not None:
            self._current = self._first[place]

    def served(self, source: Source, rate: float) -> None:
        """A range came whole and right, at `rate` bytes per second."""
        self.memory.measured(source.url, rate)
        if self._trial and self._trial[0] == source.url:
            self._tried()

    def leaves(self, source: Source, rate: float) -> bool:
        """Whether this source, slow, may be left for another; `rate`: what it gives now, in bytes per second."""
        return source.peer is not None

    def longest(self, source: Source) -> int:
        """The most to ask of a mirror or a peer in one request."""
        return RANGE

    def may_change(self) -> bool:
        """Whether a source may be left for being slow: once a minute at most (L-19.7-22)."""
        return self.memory.clock() - self._changed >= CHANGE_SECONDS

    def failed(self, source: Source, error: LanternError) -> None:
        """What comes after a source that failed (L-19.7-9 to L-19.7-11): one that asks to come back later is passed
        by until then, the server too, which is waited for; any other gives nothing more of this file, and nothing
        of another for an hour when it gave other bytes; a `403` first asks for another grant, once. Raises
        `error` when the server was the source: nothing comes after it."""
        if self.later.holds(source.url, error, server=source.peer is None) is not None:
            return
        if source.peer is None:
            raise error
        if isinstance(error, IntegrityError):
            _LOG.warning("%s gave other bytes than its server's: %s", origin_of(source.url), error)
            if source.named:
                self.memory.lied(source.url)
        else:
            _LOG.info("%s is left for this file: %s", origin_of(source.url), error)
            status = error.status if isinstance(error, ProblemError) else None
            asks = "Lantern-Grant" in source.headers and source.url not in self._refused
            if after_source(status) == "grant" and asks:
                self._refused.add(source.url)
                self._due = True
                return
            if isinstance(error, SlowSource):
                self._changed = self.memory.clock()
        self._left.add(source.url)


class Ask(NamedTuple):
    """The bytes `start` to `end`, inclusive, to ask of `source`."""

    source: Source
    start: int
    end: int


class FileReader:
    """A file read by `route`, from its first byte: next() says what to ask, feed() takes what comes and gives
    what may be kept, ended() closes a range, failed() passes to what comes next, and finish() checks the whole.

    With the server's `index`, feed() gives whole chunks, each checked by its SHA-256 (L-22.5-2), and a source
    that fails costs the chunk it was sending. Without one, it gives the bytes as they come, worth nothing
    until finish(), which starts again without the sources that served them when the file is not its SHA-256."""

    def __init__(self, file: App | Package, index: Index | None, route: Route) -> None:
        self.file, self.route, self.clock = file, route, route.memory.clock
        self.pieces: list[Piece] | None = plan(index, ()) if index is not None else None
        self.hasher = Sha256()
        self._at = 0
        self._resumed = False
        self._served: dict[str, Source] = {}
        self._ask: Ask | None = None
        self._collector: Collector | None = None
        self._got = 0
        self._mark = self._waited = 0.0
        self._window = (0, 0.0)
        self._best = 0.0
        self._slow, self._rate = False, 0.0
        if self.pieces is not None and file.size >= MEASURE_FROM:
            route.measure()  # without an index, nothing would tell which of two sources lied

    @property
    def offset(self) -> int:
        """The bytes kept so far."""
        return self.hasher.size

    @property
    def finished(self) -> bool:
        return self.offset == self.file.size

    def resume(self, part: Path) -> int:
        """Takes the chunks an interrupted call left at `part`, each checked again: how many bytes of it to keep.
        Without an index they are all taken, worth nothing until finish(), which starts again when they were not the
        file's."""
        if not part.is_file() or part.is_symlink():
            return 0
        if self.pieces is None:
            if 0 < part.stat().st_size <= self.file.size:
                self.hasher, self._resumed = sha256_file(part), True
            return self.offset
        with part.open("rb") as f:
            while self._at < len(self.pieces):
                piece = self.pieces[self._at]
                collector, body = Collector([piece]), f.read(piece.length)
                try:
                    if not collector.feed(body):
                        break
                except Refused:
                    break
                self.hasher.update(body)
                self._at += 1
        return self.offset

    def next(self) -> Ask:
        """What to ask, and of which source: a chunk or 4 MiB of one that is measured, 64 MiB of a mirror, all
        that is left of the server, unless a mirror may be asked again soon."""
        trial = self.route.trial()
        source = trial or self.route.current()
        rest = source.peer is None and not self.route.waiting()
        limit = MEASURE if trial is not None else self.file.size if rest else self.route.longest(source)
        end = min(self.offset + limit, self.file.size)
        self._collector = None
        if self.pieces is not None:
            last, end = self._at, self.offset
            while last < len(self.pieces) and end - self.offset < limit:
                end += self.pieces[last].length
                last += 1
            self._collector = Collector(self.pieces[self._at : last])
        self._ask = Ask(source, self.offset, end - 1)
        self._got, self._waited, self._window, self._slow = 0, 0.0, (0, 0.0), False
        self._best = self.route.memory.rate(source.url) or 0.0
        self.mark()
        return self._ask

    def mark(self) -> None:
        """The caller waits for the source again: what it did with the last bytes is not the source's time."""
        self._mark = self.clock()

    def feed(self, data: bytes) -> list[bytes]:
        """What may be kept once `data` came. Refused for a chunk that is not the server's, of which nothing is
        given (L-22.5-4), and for more bytes than asked (L-19.1-3); SlowSource for a source to leave."""
        assert self._ask is not None
        if self._slow:
            raise SlowSource(f"{self._ask.source.url}: too slow", self._rate)
        self._pace(len(data))
        self._got += len(data)
        if self._got > self._ask.end - self._ask.start + 1:
            raise Refused(
                f"{self._ask.source.url}: more than the {self._ask.end - self._ask.start + 1} bytes asked for"
            )
        out = [data]
        if self._collector is not None:
            out = [body for _, body in self._collector.feed(data)]
            self._at += len(out)
        for body in out:
            self.hasher.update(body)
        if out:
            self.route.later.came(self._ask.source.url)
            self._served[self._ask.source.url] = self._ask.source
        return out

    def _pace(self, length: int) -> None:
        """Counts what came in the time spent waiting for it, and marks the source as slow (Annex B.19)."""
        assert self._ask is not None
        waited = self.clock() - self._mark
        self._waited += waited
        got, since = self._window[0] + length, self._window[1] + waited
        if since < SILENCE:
            self._window = got, since
            return
        rate, self._window = got / since, (0, 0.0)
        if self.route.leaves(self._ask.source, rate):
            self._rate = rate
            self._slow = rate < SLOWEST or (rate < self._best / 2 and self.route.may_change())
        self._best = max(self._best, rate)

    def ended(self) -> None:
        """The range is over: UnexpectedResponse unless all of it came."""
        assert self._ask is not None
        asked = self._ask.end - self._ask.start + 1
        if self._got != asked:
            raise UnexpectedResponse(f"{self._ask.source.url}: {self._got} of the {asked} bytes asked for")
        if self._ask.source.peer is not None and self._got >= min(MEASURE, self.file.size):
            self.route.served(self._ask.source, self._got / max(self._waited, 1e-6))

    def failed(self, error: LanternError) -> None:
        """The source asked last failed: next() goes on elsewhere from offset(); `error` again when it was the
        server."""
        assert self._ask is not None
        self.route.failed(self._ask.source, error)

    def finish(self) -> bool:
        """Whether the whole file is its document's. IntegrityError when it is not and the server alone answers
        for it: its index does not agree with its document (L-22.5-3), or its own bytes do not. False when
        mirrors gave it unchecked: all is thrown away, next() starts again without them (L-19.7-9)."""
        if self.finished and self.hasher.hexdigest() == self.file.sha256:
            return True
        error = Refused(f"{self.file.file}: SHA-256 {self.hasher.hexdigest()}, the document says {self.file.sha256}")
        if self._resumed:  # no telling whether they were what an earlier call left, or a source now
            self.hasher, self._served, self._resumed = Sha256(), {}, False
            return False
        mirrors = [s for s in self._served.values() if s.peer is not None]
        if self.pieces is not None or not mirrors:
            raise error
        for source in mirrors:  # of several, no telling which one lied: none serves this file again
            self.route.failed(source, error if len(self._served) == 1 else UnexpectedResponse(str(error)))
        self.hasher, self._served = Sha256(), {}
        return False


__all__ = ["PATIENCE", "Ask", "FileReader", "Later", "MirrorMemory", "Route", "SlowSource", "origin_of", "pace_of"]
