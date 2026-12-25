"""The line for a server's files (SPEC.md § 25): the specification's vectors, what LanternApp asks of the application's
line and says of it, and what both clients do: they wait however long, one asks for all, the file begins by itself."""

from __future__ import annotations

import hashlib
import itertools
import json
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import lantern
from conftest import SPEC
from demo import DEMO_KEY, DEMO_TOKEN, DemoLine, build_library, demo_accounts, make_lantern
from lantern import errors
from lantern.client.transport import Request
from lantern.events import ServerEvent
from lantern.line import can_wait, may_take, read_place
from lantern.models import QueuePlace
from lantern.server import LanternApp, LineCaller, LineFile, Pace, ProblemError
from lantern.server.line import place_document
from test_client_v07 import NEW, OLD
from test_maintenance import FILE, OWNER, READER, Bench, Clock, ask, bench, clock, file_id, handshake, read, server

__all__ = ["bench", "clock"]
VECTORS = json.loads((SPEC / "vectors" / "queue.json").read_text(encoding="utf-8"))
WAITS = {"Lantern_Queue": "?1"}


# The vectors.


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_l_25_5_5_what_a_client_reads(case: dict[str, Any]) -> None:
    """[L-25.5-5] Through a 503's own answer when the case has a Retry-After, as the clients do."""
    if "retry_after" not in case:
        read = read_place(case["queue"])
    else:
        after = {} if case["retry_after"] is None else {"Retry-After": str(case["retry_after"])}
        said = {"schema": 1, "type": "about:blank", "title": "Waiting", "status": 503, "code": "queued"}
        if case["queue"] is not None:
            said["queue"] = case["queue"]
        error = errors.problem_error(503, json.dumps(said).encode(), lantern.http.Headers(after))
        assert isinstance(error, errors.Queued)
        read = error.place
    assert (read.to_json() if read is not None else None) == case["reads"]


@pytest.mark.parametrize("case", VECTORS["ask"], ids=lambda c: c["name"])
def test_l_25_5_2_when_a_client_asks(case: dict[str, Any]) -> None:
    assert may_take(read_place(case["queue"]), case["waited"], told=case.get("told", False)) == case["may"]


@pytest.mark.parametrize(
    ("header", "waits"),
    [("?1", True), (" ?1 ", True), ("?1;late", True), ("?0", False), ("1", False), ("", False), (None, False)],
)
def test_who_says_that_it_can_wait(header: str | None, waits: bool) -> None:
    assert can_wait(header) is waits


# A server, its line and its clock in the test's hands.


class Busy(DemoLine):
    """One device at a time; `hold()` has somebody else take the turn."""

    def __init__(self, clock: Clock, **options: Any) -> None:
        super().__init__(1, clock=clock, **options)

    def hold(self) -> None:
        assert self.line.ask("somebody", "sol") is None

    def free(self) -> None:
        self.line.leave("somebody")


@pytest.fixture
def busy(clock: Clock) -> Busy:
    line = Busy(clock, passes=2)
    line.hold()
    return line


def test_l_25_1_2_who_waits_is_told_its_place(clock: Clock, busy: Busy) -> None:
    app = server(clock, queue=busy)
    assert handshake(app)["features"]["queue"] == 1
    path = f"/files/{file_id(app)}"
    response = ask(app, path, **WAITS)
    problem = read(response)
    assert response.status == 503 and problem["code"] == "queued"
    assert problem["queue"] == {"state": "waiting", "position": 1, "retry": 10, "keep": 900, "passes": 2}
    assert response.headers["Retry-After"] == "10" and response.headers["Lantern-Pace"] == "busy"
    assert response.headers["Cache-Control"] == "no-store"
    second = read(ask(app, path, OWNER, **WAITS))
    assert second["queue"]["position"] == 2
    assert read(ask(app, path, **WAITS))["queue"]["position"] == 1  # one place, whatever it asks (L-25.3-1)
    busy.free()
    assert ask(app, path, **WAITS).status == 200
    assert ask(app, path, OWNER, **WAITS).status == 503


def test_l_25_1_1_only_the_bytes_of_a_file_wait(clock: Clock, busy: Busy) -> None:
    """[L-25.1-1, L-25.1-4] Not a document, nor a HEAD; and what is refused anyway takes no place."""
    app = server(clock, queue=busy)
    path = f"/files/{file_id(app)}"
    assert ask(app, "/apps", **WAITS).status == 200
    assert ask(app, path, method="HEAD", **WAITS).status == 200
    assert ask(app, "/files/f_none", **WAITS).status == 404
    assert ask(app, path, None, **WAITS).status == 401
    assert ask(app, path, Range="bytes=900000-", **WAITS).status == 416
    app.maintenance.plan(admin=False)
    assert read(ask(app, path, **WAITS))["code"] == "maintenance"
    assert busy.asked == [] and not busy.line.places


def test_l_25_1_3_a_client_that_cannot_wait_is_never_told(clock: Clock, busy: Busy) -> None:
    """[L-25.1-3, L-25.1-5] It gets its bytes, slowly, and takes its place."""
    app = server(clock, queue=busy)
    path = f"/files/{file_id(app)}"
    for sent in ({}, {"Lantern_Queue": "?0"}):
        response = ask(app, path, Range="bytes=0-99", **sent)
        assert response.status == 206 and response.headers["Lantern-Pace"] == "busy"
    key, file = busy.asked[-1]
    assert file == LineFile(hashlib.sha256(FILE).hexdigest(), len(FILE), 100, can_wait=False)
    assert list(busy.line.places) == [key]
    busy.free()
    assert "Lantern-Pace" not in ask(app, path).headers
    app.pace = lambda query: Pace("limited", "account", 60)  # what the application says of it goes first
    busy.line.leave(key)
    busy.hold()
    assert ask(app, path).headers["Lantern-Pace"].startswith("limited")


def test_who_the_line_knows_a_caller_by(clock: Clock) -> None:
    """Its device, whatever its token; without one, its address, which is not in the key."""
    callers: list[LineCaller] = []

    class Notes(DemoLine):
        def look(self, caller: LineCaller) -> QueuePlace:
            callers.append(caller)
            return super().look(caller)

    app = server(clock, queue=Notes(), public=True)
    for token in (READER, OWNER, None, None):
        assert ask(app, "/queue", token).status == 200
    noor, mira, nobody, again = callers
    assert (noor.user, mira.user, nobody.user) == ("noor", "mira", None)
    assert noor.key == f"d:{noor.account.device}" != mira.key
    assert nobody.key == again.key and nobody.address == "192.0.2.7" and "192.0.2" not in nobody.key


def test_l_25_2_where_a_device_stands(clock: Clock, busy: Busy) -> None:
    app = server(clock, queue=busy)
    said = ask(app, "/queue")
    assert said.headers["Cache-Control"] == "no-store"
    assert read(said) == {"schema": 1, "state": "full", "position": 1, "passes": 2}
    assert not busy.line.places  # it takes none (L-25.2-2)
    ask(app, f"/files/{file_id(app)}", **WAITS)
    assert read(ask(app, "/queue"))["state"] == "waiting"
    assert ask(app, "/queue", method="HEAD").status == 200
    busy.free()
    assert read(ask(app, "/queue"))["state"] == "turn"
    for _ in range(2):  # with or without one (L-25.2-3)
        gone = ask(app, "/queue", method="DELETE")
        assert gone.status == 204 and not b"".join(gone.iter_body())
    assert read(ask(app, "/queue"))["state"] == "free"
    assert ask(app, "/queue", method="POST").status == 405


def test_l_25_4_a_pass(clock: Clock, busy: Busy) -> None:
    """[L-25.4-1, L-25.4-2]"""
    app = server(clock, queue=busy)
    path = f"/files/{file_id(app)}"
    assert read(ask(app, "/queue/pass", method="PUT"))["code"] == "conflict"
    ask(app, path, OWNER, **WAITS)
    assert read(ask(app, path, **WAITS))["queue"]["position"] == 2
    for _ in range(2):  # asked twice, it costs one
        said = read(ask(app, "/queue/pass", method="PUT"))
        assert (said["position"], said["priority"], said["passes"]) == (1, True, 1)
    other = read(ask(app, "/queue", OWNER))
    assert other["position"] == 2 and "priority" not in other
    assert ask(app, "/queue/pass").status == 405


def test_a_server_without_a_line(clock: Clock) -> None:
    app = server(clock, queue=DemoLine())
    app.queue = None
    assert handshake(app)["features"]["queue"] == 0
    for path, method in (("/queue", "GET"), ("/queue", "DELETE"), ("/queue/pass", "PUT")):
        assert ask(app, path, method=method).status == 404
    assert ask(app, f"/files/{file_id(app)}", **WAITS).status == 200


class Fails(DemoLine):
    def __init__(self, what: Exception | QueuePlace) -> None:
        super().__init__()
        self.what = what

    def place(self, caller: LineCaller, file: LineFile) -> QueuePlace | None:
        if isinstance(self.what, Exception):
            raise self.what
        return self.what


def test_a_line_that_fails_costs_nobody_its_file(clock: Clock) -> None:
    app = server(clock, queue=Fails(RuntimeError("the line is lost")))
    path = f"/files/{file_id(app)}"
    seen: list[BaseException] = []
    app.on_error = seen.append
    assert ask(app, path, **WAITS).status == 200 and str(seen[0]) == "the line is lost"
    app.queue = Fails(ProblemError(429, "slow_down", headers={"Retry-After": "5"}))
    assert ask(app, path, **WAITS).status == 429
    app.queue = Fails(QueuePlace(state="turn"))
    assert ask(app, path, **WAITS).status == 200


def test_what_is_said_of_a_place() -> None:
    """[L-25.1-2, L-25.2-1] `retry` and `keep` are always there and within their bounds, `keep` twice `retry`."""
    assert place_document(QueuePlace(state="waiting")) == {"state": "waiting", "retry": 60, "keep": 120}
    said = place_document(QueuePlace(state="waiting", retry=5, keep=20, position=0, wait=-1, priority=False))
    assert said == {"state": "waiting", "retry": 5, "keep": 60}
    assert place_document(QueuePlace(state="waiting", retry=300, keep=100))["keep"] == 600
    assert place_document(QueuePlace(state="free", position=3, retry=5)) == {"state": "free"}
    with pytest.raises(ValueError, match="paused"):
        place_document(QueuePlace(state="paused"))


def test_l_25_2_5_a_turn_is_told_to_its_device_alone(clock: Clock, busy: Busy) -> None:
    app = server(clock, queue=busy, public=True)
    ask(app, f"/files/{file_id(app)}", **WAITS)
    since = app.changes_token()
    busy.free()
    heard = {t: read(ask(app, "/changes", t, query={"since": since, "wait": "0"}))["events"] for t in (READER, OWNER)}
    assert [(e["event"], e["data"]) for e in heard[READER]] == [("turn", {"schema": 1, "hold": 60})]
    assert heard[OWNER] == []
    lines = ask(app, "/events", query={"since": since}).iter_body()
    assert b"event: turn" in next(lines) + next(lines)
    for wrong in (9, 601):
        with pytest.raises(ValueError, match="hold"):
            app.turn_came("d:any", wrong)


# The clients.


def files_asked(b: Bench) -> list[str]:
    return [p for p in b.shelf.asked if p.startswith("/files/")]


@pytest.fixture
def waiting(bench: Callable[..., Bench], clock: Clock, busy: Busy) -> Callable[..., Bench]:
    def make(**options: Any) -> Bench:
        return bench(server(clock, queue=busy), **options)

    return make


@pytest.mark.parametrize("name", ["download_app", "download_from"])
def test_l_25_5_1_a_file_waits_and_begins_by_itself(
    waiting: Callable[..., Bench], tmp_path: Path, clock: Clock, busy: Busy, name: str
) -> None:
    """[L-25.5-1, L-25.5-2, L-25.5-4] Whatever `patience` says; from the last byte; never asked before `retry`."""
    told: list[QueuePlace] = []

    def place(at: QueuePlace) -> bool:
        told.append(at)
        return True

    b = waiting(on_queue=place, patience=10.0)
    the_app = b.the_app()
    (tmp_path / "game.nsp.part").write_bytes(FILE[:100_000])
    times: list[tuple[float, str]] = []
    b.shelf.before = lambda r: times.append((clock.now, r.headers.get("Range") or ""))
    dest = tmp_path / "game.nsp"
    b(name, the_app, dest)
    assert dest.read_bytes() == FILE
    assert sum(b.slept) >= 1200 and max(b.slept) <= 1  # the turn that lasts ends, and the event may come meanwhile
    assert told and all((p.state, p.position, p.priority) == ("waiting", 1, False) for p in told)
    assert len(files_asked(b)) == 2 and times[-1][1] == "bytes=100000-"
    looked = [at for at, _ in times[1:-1]]
    assert all(later - sooner >= 10 for sooner, later in itertools.pairwise(looked))
    assert b.client.place is None


def test_without_on_queue_nothing_is_said(waiting: Callable[..., Bench], tmp_path: Path, busy: Busy) -> None:
    b = waiting()
    sent: list[str | None] = []
    b.shelf.before = lambda r: sent.append(r.headers.get("Lantern-Queue"))
    b("download_app", b.the_app(), tmp_path / "game.nsp")
    assert (tmp_path / "game.nsp").read_bytes() == FILE
    assert set(sent) == {None} and not b.slept and not busy.asked[0][1].can_wait


def test_only_a_file_says_that_it_can_wait(waiting: Callable[..., Bench], tmp_path: Path, busy: Busy) -> None:
    busy.free()
    b = waiting(on_queue=lambda place: True)
    sent: list[tuple[bool, str | None]] = []
    b.shelf.before = lambda r: sent.append(("/files/" in r.url, r.headers.get("Lantern-Queue")))
    b("download_app", b.the_app(), tmp_path / "game.nsp")
    assert set(sent) == {(False, None), (True, "?1")}


@pytest.mark.parametrize("name", ["download_app", "download_from"])
def test_l_25_5_6_a_file_that_is_given_up_gives_its_place_back(
    waiting: Callable[..., Bench], tmp_path: Path, busy: Busy, name: str
) -> None:
    b = waiting(on_queue=lambda place: False)
    the_app = b.the_app()
    (tmp_path / "game.nsp.part").write_bytes(FILE[:100_000])
    with pytest.raises(lantern.Queued) as e:
        b(name, the_app, tmp_path / "game.nsp")
    assert e.value.left and e.value.place.position == 1 and not isinstance(e.value, errors.ServerError)
    assert b.shelf.asked[-1] == "/queue" and not busy.line.places
    assert (tmp_path / "game.nsp.part").stat().st_size == 100_000


@pytest.mark.parametrize("name", ["download_delta", "read_checked"])
def test_a_file_read_by_chunks_waits_too(
    bench: Callable[..., Bench], tmp_path: Path, clock: Clock, busy: Busy, name: str
) -> None:
    app = make_lantern(build_library(delta=True), accounts=demo_accounts(), queue=busy)
    b = bench(app, token=DEMO_TOKEN, key=DEMO_KEY, on_queue=lambda place: True)
    new = next(a for a in b("apps").items if a.sha256 == hashlib.sha256(NEW).hexdigest())
    if name == "download_delta":
        b(name, new, tmp_path / "game.nsp", seeds=[OLD])
        got = (tmp_path / "game.nsp").read_bytes()
    elif b.loop is None:
        got = b"".join(b.client.read_checked(new))
    else:

        async def run() -> bytes:
            return b"".join([chunk async for chunk in b.client.read_checked(new)])

        got = b.loop.run_until_complete(run())
    assert got == NEW and sum(b.slept) >= 1200


def test_the_event_ends_the_wait(waiting: Callable[..., Bench], tmp_path: Path, clock: Clock, busy: Busy) -> None:
    """[L-25.5-2] The event `turn`: the file is asked for at once, and nothing else before it."""
    b = waiting(on_queue=lambda place: True)
    the_app = b.the_app()
    since = b.app.changes_token()

    def sleep(seconds: float) -> None:
        clock.now += seconds
        b.slept.append(seconds)
        if len(b.slept) == 3:
            busy.free()
            data = read(ask(b.app, "/changes", query={"since": since, "wait": "0"}))["events"][0]
            b.client.core.announced(ServerEvent(data["id"], data["event"], data["data"]))

    b.sleep = sleep  # type: ignore[method-assign]
    if b.loop is None:
        b.client.sleep = sleep
    b("download_app", the_app, tmp_path / "game.nsp")
    assert len(b.slept) == 3 and "/queue" not in b.shelf.asked and len(files_asked(b)) == 2


def test_l_25_5_3_one_asks_for_all(clock: Clock, busy: Busy, tmp_path: Path) -> None:
    lock = threading.Lock()
    b = Bench("sync", clock, server(clock, queue=busy), on_queue=lambda place: True)

    def sleep(seconds: float) -> None:
        with lock:
            b.sleep(max(seconds / 6, 0.1))

    b.client.sleep = sleep
    the_app = b.the_app()
    began = clock.now
    threads = [
        threading.Thread(target=b.client.download_app, args=(the_app, tmp_path / f"game-{n}.nsp")) for n in range(6)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert all((tmp_path / f"game-{n}.nsp").read_bytes() == FILE for n in range(6))
    assert b.shelf.asked.count("/queue") <= (clock.now - began) / 10 + 1
    assert len(files_asked(b)) <= 12  # each may have been on its way when the first was told; none twice since


def test_a_pass_is_used_when_the_app_asks(
    waiting: Callable[..., Bench], tmp_path: Path, clock: Clock, busy: Busy
) -> None:
    """[L-25.5-8]"""
    b = waiting()
    path = f"/files/{file_id(b.app)}"
    ask(b.app, path, OWNER, **WAITS)
    with pytest.raises(lantern.Conflict):
        b("use_queue_pass")
    assert b("queue_place").state == "full"
    ask(b.app, path, **WAITS)
    place = b("use_queue_pass")
    assert place.priority and place.position == 1 and place.passes == 1 and b.client.place == place
    b("leave_queue")
    assert b.client.place is None and b("queue_place").position == 2


def test_a_server_that_is_off_or_in_maintenance_meanwhile(
    waiting: Callable[..., Bench], tmp_path: Path, clock: Clock, busy: Busy
) -> None:
    b = waiting(on_queue=lambda place: True, on_maintenance=lambda maintenance: True, patience=10.0)
    the_app = b.the_app()

    def before(request: Request) -> None:
        if 100 < sum(b.slept) < 400:
            raise lantern.TransportError("nobody answers")
        if 500 < sum(b.slept) < 600 and b.app.maintenance.planned is None:
            b.app.maintenance.plan(end=clock.now + 600)

    b.shelf.before = before
    b("download_app", the_app, tmp_path / "game.nsp")
    assert (tmp_path / "game.nsp").read_bytes() == FILE and sum(b.slept) >= 1100


@pytest.mark.parametrize("wait", [False, True], ids=["cannot", "can"])
def test_a_503_without_a_place_to_read(bench: Callable[..., Bench], clock: Clock, tmp_path: Path, wait: bool) -> None:
    """[L-25.5-5] A wait of Retry-After seconds, which ends one day only for a client that said it can wait."""
    refused = ProblemError(503, "queued", headers={"Retry-After": "40"}, members={"queue": "4th"})
    app: LanternApp = server(clock, queue=Fails(refused))
    b = bench(app, patience=30.0, **({"on_queue": lambda place: True} if wait else {}))
    the_app = b.the_app()
    if not wait:
        with pytest.raises(lantern.Queued):
            b("download_app", the_app, tmp_path / "game.nsp")
        return

    def before(request: Request) -> None:
        if sum(b.slept) >= 200:
            app.queue = DemoLine()

    b.shelf.before = before
    b("download_app", the_app, tmp_path / "game.nsp")
    assert (tmp_path / "game.nsp").read_bytes() == FILE and sum(b.slept) >= 40
