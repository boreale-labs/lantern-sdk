"""Events, on the server's side (SPEC.md § 18): a journal of what happened,
kept in memory (or in a SQLite file shared by the processes of a server: `lantern.server.sqlite_events`),
which streams and long polls read; and a stream's body, as
an adapter sends it.

`EventHub.emit()` (`emit_all()` for many at once) records an event with who may see it: the scope it needs,
and the account, platform and title it is about (LanternApp applies the
caller's scopes, platform and rating cap, § 18.2). Each event's id is a token
of /v1/changes (`token_of`), so that `Last-Event-ID` and `changes?since=`
share their tokens (L-18.1-1). The last `keep` events are kept; an id older
than them is gone (410).

`EventStreamBody` is a stream's body: `retry`, the event `ready`, the events
after where it started, then the new ones as they come; a comment at least
every `heartbeat` seconds (L-18.1-6), sent a fifth sooner; a blank line every `probe` seconds
otherwise, so that the adapter learns at once that a client left and frees
its slot (§ 18.4); the end of the stream when its token no longer holds
(L-18.1-8), when a maintenance closes them, when the server stops (after `shutdown`, L-18.2-2) or after
`lifetime` seconds.

A server of threads iterates it, and gives it a thread for as long as it is
open; a server on an event loop reads `astream()`, which waits in the loop and
takes a thread only for the moment it looks at the events.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import threading
import time
from collections import deque
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace

from lantern._base import JSONObject
from lantern._generated.models import Rating

#: The scope each event needs (SPEC.md § 18.2); ready, maintenance and shutdown go to every stream.
EVENT_SCOPES = {
    "library": "library",
    "request": "requests",
    "save": "saves",
    "pairing": "admin",
    "sync": "sync.read",
    "message": "messages",
    "pickup": "pickups",
    "turn": "library",
}


@dataclass(frozen=True)
class LibraryChange:
    """What changed in a library, for the event `library`: its family (`apps`, `titles`, `homebrew`,
    `cheats`) and platform, and what a rating cap reads it by: its title, or its own ratings."""

    family: str
    platform: str
    title_id: str | None = None
    ratings: tuple[Rating, ...] | None = None


@dataclass
class Recorded:
    """An event as kept: its sequence number and id, its type and data, and who may see it. The `unread` of a
    `message` holds each account's own count, by its name: whoever reads it is given theirs alone (SPEC.md § 18.2)."""

    seq: int
    id: str
    event: str
    data: JSONObject
    scope: str | None = None
    user: str | None = None
    platform: str | None = None
    title_id: str | None = None
    changes: Sequence[LibraryChange] = field(default_factory=tuple)


@dataclass(frozen=True)
class NewEvent:
    """An event to record: what `EventHub.emit()` takes, for `emit_all()`."""

    event: str
    data: JSONObject
    scope: str | None = None
    user: str | None = None
    platform: str | None = None
    title_id: str | None = None
    changes: Sequence[LibraryChange] = ()

    def at(self, seq: int, token: str) -> Recorded:
        return Recorded(
            seq,
            token,
            self.event,
            self.data,
            self.scope,
            self.user,
            self.platform,
            self.title_id,
            tuple(self.changes),
        )


def once(release: Callable[[], None]) -> Callable[[], None]:
    """`release`, called the first time only, whoever calls it."""
    lock, left = threading.Lock(), [release]

    def call() -> None:
        with lock:
            found = left.pop() if left else None
        if found is not None:
            found()

    return call


def without_account(data: JSONObject, user: str) -> JSONObject:
    """The data of a `message` without the count of `user`: the same object when it holds none."""
    out = dict(data)
    for key in ("unread", "unread_quiet"):
        counts = data.get(key)
        if isinstance(counts, dict) and user in counts:
            out[key] = {name: count for name, count in counts.items() if name != user}
    return data if out == data else out


class EventHub:
    """The events of a server, in memory: a sequence, the last `keep` events, and the streams open."""

    def __init__(self, keep: int = 10000) -> None:
        self.epoch = secrets.token_hex(4)  # an id does not outlive the process
        self.keep = keep
        self._seq = 0
        self._floor = 0  # the ids at or below it are gone
        self._events: deque[Recorded] = deque()
        self._open_streams()

    def _open_streams(self) -> None:
        self.changed = threading.Condition()
        self.stopping = threading.Event()
        self._streams: dict[str, int] = {}
        self._turn = 0
        self._loops: dict[asyncio.AbstractEventLoop, asyncio.Event] = {}  # who waits in each loop, until the next wake

    @property
    def seq(self) -> int:
        """The sequence number of the last event."""
        return self._seq

    @property
    def floor(self) -> int:
        """The ids at or below it are gone."""
        return self._floor

    def emit(
        self,
        event: str,
        data: JSONObject,
        token_of: Callable[[int], str],
        *,
        scope: str | None = None,
        user: str | None = None,
        platform: str | None = None,
        title_id: str | None = None,
        changes: Sequence[LibraryChange] = (),
    ) -> Recorded:
        """Records an event, and wakes the streams and long polls. `token_of(seq)` gives its id."""
        return self.emit_all([NewEvent(event, data, scope, user, platform, title_id, changes)], token_of)[0]

    def emit_all(self, events: Sequence[NewEvent], token_of: Callable[[int], str]) -> list[Recorded]:
        """Records many events, in order, and wakes the streams and long polls once."""
        if not events:
            return []
        with self.changed:
            found = [e.at(seq, token_of(seq)) for seq, e in enumerate(events, self._seq + 1)]
            self._seq = found[-1].seq
            self._events.extend(found)
            while len(self._events) > self.keep:
                self._floor = self._events.popleft().seq
            self._wake()
        return found

    def after(self, seq: int) -> list[Recorded]:
        found: list[Recorded] = []
        with self.changed:
            for e in reversed(self._events):  # the newest are few, the kept many
                if e.seq <= seq:
                    break
                found.append(e)
        found.reverse()
        return found

    def forget(self, user: str) -> None:
        """An account deleted (SPEC.md § 5.7): the events about it are erased, and its counts in the messages' events
        of the others. The ids stay good: whoever resumes after one gets what is left (L-5.7-7)."""
        with self.changed:
            self._events = deque(
                replace(e, data=without_account(e.data, user)) if e.event == "message" else e
                for e in self._events
                if e.user != user
            )

    def wake(self) -> None:
        with self.changed:
            self._wake()

    def _wake(self) -> None:
        """wake(), with `changed` held."""
        self._turn += 1
        self.changed.notify_all()
        loops, self._loops = self._loops, {}
        for loop, woken in loops.items():
            with contextlib.suppress(RuntimeError):  # the loop is closed: nobody waits there any more
                loop.call_soon_threadsafe(woken.set)

    @property
    def turn(self) -> int:
        """How many times the hub woke who waits: taken before the events are read, it is what `changed_since()`
        waits from, so that nothing which comes in between is missed."""
        with self.changed:
            return self._turn

    async def changed_since(self, turn: int, timeout: float) -> None:
        """`wait()` for an event loop (asyncio): at most `timeout` seconds for a wake after `turn`, no thread held."""
        loop = asyncio.get_running_loop()
        with self.changed:
            if self._turn != turn or self.stopping.is_set():
                return
            woken = self._loops.setdefault(loop, asyncio.Event())
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(timeout):
                await woken.wait()

    def wait(self, seq: int, timeout: float) -> None:
        """Waits at most `timeout` seconds for an event after `seq`, or a wake."""
        with self.changed:
            if self.seq <= seq and not self.stopping.is_set():
                self.changed.wait(timeout)

    def take_stream(self, key: str, limit: int) -> bool:
        """A slot for a stream of `key` (a token's hash, an address): False beyond `limit` (SPEC.md § 18.4)."""
        with self.changed:
            if self._streams.get(key, 0) >= limit:
                return False
            self._streams[key] = self._streams.get(key, 0) + 1
            return True

    def release_stream(self, key: str) -> None:
        with self.changed:
            left = self._streams.get(key, 0) - 1
            if left > 0:
                self._streams[key] = left
            else:
                self._streams.pop(key, None)

    @property
    def streams(self) -> int:
        with self.changed:
            return sum(self._streams.values())

    def stop(self) -> None:
        """The server stops: every stream sends `shutdown` and ends."""
        self.stopping.set()
        self.wake()


def sse(event_id: str | None, event: str, data: JSONObject) -> bytes:
    """An event as the stream writes it: its id, type, and data on one line of JSON."""
    line = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    head = f"id: {event_id}\n" if event_id is not None else ""
    return f"{head}event: {event}\ndata: {line}\n\n".encode()


class EventStreamBody:
    """A stream's body (SPEC.md § 18.1). `visible(recorded)` gives an event's data for this caller, or None;
    `alive()` says whether its token still holds; `release()` frees its slot, once; `over()`, whether the server ends
    its streams for now (a maintenance, SPEC.md § 4.4), once the events that say so are written."""

    def __init__(
        self,
        hub: EventHub,
        *,
        start: int,
        ready_id: str,
        visible: Callable[[Recorded], JSONObject | None],
        alive: Callable[[], bool],
        release: Callable[[], None],
        shutdown_id: Callable[[], str],
        heartbeat: float,
        probe: float = 1.0,
        retry_ms: int = 5000,
        lifetime: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
        over: Callable[[], bool] | None = None,
    ) -> None:
        self.hub, self.start, self.ready_id = hub, start, ready_id
        self.visible, self.alive, self.shutdown_id = visible, alive, shutdown_id
        self.release = once(release)
        self.heartbeat, self.probe, self.retry_ms, self.lifetime = heartbeat, probe, retry_ms, lifetime
        self.clock, self.over = clock, over
        # `heartbeat` is the longest silence promised (L-18.1-6): the line leaves a fifth sooner, which leaves a
        # slow machine and the network the time to carry it
        self._beating = heartbeat * 0.8
        self._last, self._beat, self._probed, self._ends = start, 0.0, 0.0, 0.0
        self._ended = False
        self._closed = threading.Event()

    def close(self) -> None:
        """The client left, or the adapter is done: the stream ends at its next wake, its slot freed now."""
        self._closed.set()
        self.release()
        self.hub.wake()

    def __iter__(self) -> Iterator[bytes]:
        return self._run()

    def _run(self) -> Iterator[bytes]:
        try:
            yield self._open()
            while not self._closed.is_set():
                self.hub.wait(self._last, self._pause())
                out = self._look()
                if out:
                    yield out
                if self._ended:
                    return
        finally:
            self.release()

    async def astream(self, run: Callable[[Callable[[], bytes]], Awaitable[bytes]]) -> AsyncGenerator[bytes]:
        """The same body for an event loop (asyncio): it waits there, and looks at the token and the events,
        which may read a database, through `run` (a call in a thread). It does at each wake and at each heartbeat
        (L-18.1-8): in between, nothing happened, and an idle stream costs its blank lines alone."""
        looked, at = -1, 0.0
        try:
            yield self._open()
            while not self._closed.is_set():
                turn = self.hub.turn
                due = turn != looked or self.clock() - at >= self._beating or self.clock() >= self._ends
                if due:
                    looked, at = turn, self.clock()
                out = await run(self._look) if due else self._line()
                if out:
                    yield out
                if self._ended:
                    return
                await self.hub.changed_since(turn, self._pause())
        finally:
            self._closed.set()
            self.release()

    def _open(self) -> bytes:
        now = self.clock()
        self._last, self._beat, self._probed, self._ends = self.start, now, now, now + self.lifetime
        return f"retry: {self.retry_ms}\n\n".encode() + sse(self.ready_id, "ready", {"schema": 1})

    def _pause(self) -> float:
        """The seconds until a line is due, whatever comes."""
        now = self.clock()
        return max(0.01, min(self._beating - (now - self._beat), self.probe - (now - self._probed), self._ends - now))

    def _look(self) -> bytes:
        """What the stream writes now, possibly nothing; `_ended` once it is over."""
        if self._closed.is_set():
            self._ended = True
            return b""
        if self.hub.stopping.is_set():
            self._ended = True
            return sse(self.shutdown_id(), "shutdown", {"schema": 1, "retry": max(1, self.retry_ms // 1000)})
        if not self.alive():
            self._ended = True
            return b""
        over = self.over is not None and self.over()  # asked first: what announced it is among the events read next
        out = bytearray()
        for e in self.hub.after(self._last):
            self._last = e.seq
            data = self.visible(e)
            if data is not None and e.event not in ("ready", "shutdown"):
                out += sse(e.id, e.event, data)
        now = self.clock()
        if out:
            self._beat = self._probed = now
        self._ended = over or now >= self._ends
        return bytes(out) or self._line()

    def _line(self) -> bytes:
        """The line due when no event is: a heartbeat, a blank one, or none yet."""
        now = self.clock()
        if now - self._beat >= self._beating:
            self._beat = self._probed = now
            return b": heartbeat\n\n"
        if now - self._probed >= self.probe:
            self._probed = now
            return b"\n"  # nothing for a reader, and a write that fails once the client left
        return b""


__all__ = ["EVENT_SCOPES", "EventHub", "EventStreamBody", "LibraryChange", "NewEvent", "Recorded", "once", "sse"]
