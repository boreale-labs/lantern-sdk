"""Event streams and long polls through the FastAPI adapter wait in the event loop: many of them hold no thread, wake
at an event, and free their slot when their client leaves; and `SqliteEventHub` wakes them at another process's."""

from __future__ import annotations

import asyncio
import http.client
import json
import threading
import time
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from demo import build_library, demo_accounts, make_lantern, serve
from lantern.server import LanternApp, ServerRequest, events, sqlite_events
from lantern.server.events import EventHub, EventStreamBody
from lantern.server.http import WaitingResponse
from lantern.server.sqlite_events import SqliteEventHub

#: More than the 40 threads of Starlette's pool.
MANY = 60


class Served:
    def __init__(self, url: str, app: LanternApp) -> None:
        self.address = urlsplit(url).netloc
        self.app = app
        assert app.accounts is not None and app.hub is not None
        self.hub = app.hub
        self.token, self.device = app.accounts.issue("mira", "many", ("library", "requests"))

    def get(self, path: str) -> http.client.HTTPConnection:
        """A request sent, its answer not read."""
        c = http.client.HTTPConnection(self.address, timeout=10)
        c.request("GET", f"/api/lantern/v1{path}", headers={"Authorization": f"Bearer {self.token}"})
        return c

    def since(self) -> str:
        with closing(self.get("/changes")) as c:
            return str(json.loads(c.getresponse().read())["since"])

    def until(self, streams: int) -> None:
        deadline = time.monotonic() + 10
        while self.hub.streams != streams and time.monotonic() < deadline:
            time.sleep(0.01)
        assert self.hub.streams == streams


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> Iterator[Served]:
    pytest.importorskip("fastapi")
    pytest.importorskip("uvicorn")
    held: list[float] = []
    monkeypatch.setattr(EventHub, "wait", lambda self, seq, timeout: held.append(timeout))
    app = make_lantern(build_library(), accounts=demo_accounts(), stream_probe=0.2, event_streams=MANY)
    with serve("fastapi", app) as url:
        yield Served(url, app)
    assert held == []  # nothing waited in a thread


def read_until(response: http.client.HTTPResponse, wanted: bytes) -> None:
    while wanted not in (line := response.readline()):
        assert line, f"the stream ended before {wanted!r}"


def test_many_streams_leave_the_threads_to_the_requests(served: Served) -> None:
    open_ = [served.get("/events") for _ in range(MANY)]
    streams = [c.getresponse() for c in open_]
    for s in streams:
        read_until(s, b"event: ready")
    assert served.hub.streams == MANY
    started = time.monotonic()
    served.since()
    assert time.monotonic() - started < 2
    served.app.emit("request", {"schema": 1, "id": "r_1"}, user="mira")
    for s in streams:
        read_until(s, b"event: request")
    for c, s in zip(open_, streams, strict=True):
        s.close()
        c.close()
    served.until(0)


def test_many_long_polls_leave_the_threads_to_the_requests(served: Served) -> None:
    since = served.since()
    polls = [served.get(f"/changes?since={since}&wait=30") for _ in range(MANY)]
    served.until(MANY)
    started = time.monotonic()
    served.since()
    assert time.monotonic() - started < 2
    served.app.emit("request", {"schema": 1, "id": "r_1"}, user="mira")
    for c in polls:
        with closing(c):
            r = c.getresponse()
            assert r.status == 200 and r.getheader("Cache-Control") == "no-store"
            assert [e["event"] for e in json.loads(r.read())["events"]] == ["request"]
    assert time.monotonic() - started < 10
    served.until(0)


def test_a_revoked_device_ends_its_stream_and_its_long_poll(served: Served) -> None:
    """L-18.1-8, in the loop as in a thread."""
    with closing(served.get("/events")) as stream, closing(served.get(f"/changes?since={served.since()}&wait=30")) as p:
        s = stream.getresponse()
        read_until(s, b"event: ready")
        served.until(2)
        assert served.app.revoke_device(served.device.id)
        s.read()  # to its end
        assert p.getresponse().status == 401
    served.until(0)


def test_shutdown_reaches_the_streams(served: Served) -> None:
    with closing(served.get("/events")) as c:
        s = c.getresponse()
        read_until(s, b"event: ready")
        served.app.shutdown()
        assert b"event: shutdown" in s.read()


def test_a_poll_whose_adapter_waits_frees_its_slot(served: Served) -> None:
    """An adapter gets a WaitingResponse only when it says it waits; one that gives up closes it."""
    request = ServerRequest(
        "GET",
        "/api/lantern/v1/changes",
        {"since": served.since(), "wait": "30"},
        waits=True,
    )
    request.headers["Authorization"] = f"Bearer {served.token}"
    response = served.app.handle(request)
    assert isinstance(response, WaitingResponse) and served.hub.streams == 1
    assert isinstance(response.again(), WaitingResponse) and served.hub.streams == 1
    response.close()
    response.close()
    assert served.hub.streams == 0


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_changed_since_misses_nothing(kind: str, tmp_path: Path) -> None:
    hub = EventHub() if kind == "memory" else SqliteEventHub(tmp_path / "events.db")

    async def run() -> None:
        async def waited(turn: int, timeout: float) -> float:
            started = time.monotonic()
            await hub.changed_since(turn, timeout)
            return time.monotonic() - started

        turn = hub.turn
        await waited(turn, 0.5)  # a SqliteEventHub wakes once when it begins to look at its file
        turn = hub.turn
        assert await waited(turn, 0.1) >= 0.05
        hub.emit("sync", {}, str)
        assert await waited(turn, 5) < 1  # it came before the wait
        turn = hub.turn
        threading.Timer(0.1, hub.wake).start()
        assert await waited(turn, 5) < 2
        hub.stop()
        assert await waited(hub.turn, 5) < 1

    asyncio.run(run())
    hub.wake()  # the loop is closed: nobody to tell, and no error
    if isinstance(hub, SqliteEventHub):
        hub.close()


def test_a_stream_wakes_at_the_event_of_another_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sqlite_events, "WATCH", 0.2)
    path = tmp_path / "events.db"
    with SqliteEventHub(path, poll=0.02) as one, SqliteEventHub(path, poll=0.02) as other:
        body = EventStreamBody(
            one,
            start=0,
            ready_id="t0",
            visible=lambda e: e.data,
            alive=lambda: True,
            release=lambda: None,
            shutdown_id=lambda: "t",
            heartbeat=60,
            probe=60,
        )

        async def run() -> bytes:
            stream = body.astream(asyncio.to_thread)
            assert b"event: ready" in await anext(stream)
            # well after WATCH: a stream that waits in one go is still told
            threading.Timer(0.6, lambda: other.emit("save", {"b": 2}, str)).start()
            found = await asyncio.wait_for(anext(stream), 5)
            await stream.aclose()
            return found

        assert asyncio.run(run()) == events.sse("1", "save", {"b": 2})
        deadline = time.monotonic() + 5
        while one._watcher is not None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert one._watcher is None  # nobody waits any more: the file is left alone


def test_an_idle_stream_reads_nothing_between_its_heartbeats() -> None:
    """Its token is looked at when it opens, at each wake and at each heartbeat (L-18.1-8), not at each blank line."""
    hub = EventHub()
    looks: list[float] = []
    good = [True]

    def alive() -> bool:
        looks.append(time.monotonic())
        return good[0]

    body = EventStreamBody(
        hub,
        start=0,
        ready_id="t0",
        visible=lambda e: e.data,
        alive=alive,
        release=lambda: None,
        shutdown_id=lambda: "t",
        heartbeat=1,
        probe=0.05,
    )

    async def run() -> None:
        stream = body.astream(asyncio.to_thread)
        await anext(stream)
        assert [await anext(stream) for _ in range(5)] == [b"\n"] * 5
        assert len(looks) == 1
        while await anext(stream) != b": heartbeat\n\n":
            pass
        assert len(looks) == 2
        hub.emit("save", {"n": 1}, str)
        assert await anext(stream) == events.sse("1", "save", {"n": 1})
        good[0] = False  # and nothing more once the token no longer holds
        hub.emit("save", {"n": 2}, str)
        assert [piece async for piece in stream] == []

    asyncio.run(run())
