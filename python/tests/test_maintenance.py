"""A server's maintenance (SPEC.md § 4.4): the specification's vectors, what the server says, closes and lets end, and
what both clients do of it: nothing forgotten, one handshake for all that waits, files that go on where they stopped."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import io
import json
import queue
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

import lantern
from conftest import SPEC
from demo import DEMO_KEY, DEMO_TOKEN, EVERY_SCOPE, blob, build_library, demo_accounts, make_lantern, serve
from fakes import AsyncFakeTransport, FakeTransport, doc, hello
from lantern import errors
from lantern.client import AsyncLanternClient, LanternClient
from lantern.client.transport import AsyncResponse, Request, Response
from lantern.http import Headers
from lantern.maintenance import event_wait, family_of, may_ask, read_maintenance
from lantern.models import App
from lantern.server import LanternApp, Maintenance, MemoryAccounts, MemoryLibrary, ServerRequest, ServerResponse, User
from lantern.server.events import EventStreamBody
from test_client_v07 import NEW, OLD
from test_conformance import suite

VECTORS = json.loads((SPEC / "vectors" / "maintenance.json").read_text(encoding="utf-8"))
NOW = datetime.fromisoformat(VECTORS["now"])
AGENT = "MaintenanceTest/1.0"
BASE = "/api/lantern"
FILE = blob("a game that a maintenance stops", 300_000)
READER, OWNER = "et_reader-0123456789", "et_owner-0123456789"


# The vectors.


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_l_4_4_14_what_a_client_reads(case: dict[str, Any]) -> None:
    """[L-4.4-14] What cannot be read is absent, a field that is not of its form is left out."""
    read = read_maintenance(case["maintenance"], NOW)
    assert (read.to_json() if read is not None else None) == case["reads"]
    typed = lantern.models.Handshake.from_json(hello(maintenance=case["maintenance"])).maintenance  # in its document
    assert read_maintenance(typed, NOW) == read


@pytest.mark.parametrize("case", VECTORS["ask"], ids=lambda c: c["name"])
def test_l_4_4_16_what_a_client_asks(case: dict[str, Any]) -> None:
    read = read_maintenance(case["maintenance"], NOW)
    assert may_ask(read, case["family"], case["waited"]) == case["may"]


def test_the_family_of_a_route() -> None:
    routes = {
        "apps": "library",
        "/apps/missing": "library",
        "files/f_1": "library",
        "chunks/sha256/00": "deltas",
        "grants/sha256/00": "peers",
        "media/m_1": "titles",
        "uploads/u_1": "saves",
        "app-backups/org.example.app": "app_backups",
        "account/devices/current": "account",
        "server/icon/a.png": None,
        "holograms": None,
        "": None,
    }
    assert {r: family_of(r) for r in routes} == routes
    assert family_of("changes") == "changes" and family_of("changes", waits=True) == "events"


def test_l_18_2_4_the_wait_after_an_event_is_drawn() -> None:
    drawn = [event_wait(300) for _ in range(200)]
    assert min(drawn) >= 0 and max(drawn) <= 300 and max(drawn) - min(drawn) > 150
    assert event_wait(0) == 0
    for wrong in (None, True, -1, 3601, "60"):
        assert 0 <= event_wait(wrong) <= 60


# A server, its clock in the test's hands.


class Clock:
    """Both the server's clock and the client's, moved together."""

    def __init__(self) -> None:
        self.now = float(int(time.time()))

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


def library() -> MemoryLibrary:
    lib = MemoryLibrary(base=BASE)
    lib.add_app_file(
        data=FILE,
        platform="switch",
        title_id="0100AB1200010000",
        app_id="0100AB1200010000",
        type="base",
        version_code=0,
        version_name="1.0.0",
        name="Harbour of Paper Boats",
        format="nsp",
        added="2026-10-10T12:00:00Z",
    )
    return lib


def server(clock: Clock, **options: Any) -> LanternApp:
    accounts = MemoryAccounts([User("mira", EVERY_SCOPE), User("noor", ("library", "saves", "requests"))])
    accounts.add_token(OWNER, "mira", "Mira's console", EVERY_SCOPE)
    accounts.add_token(READER, "noor", "Noor's console", ("library", "saves", "requests"))
    options.setdefault("public", False)
    options.setdefault("maintenance", Maintenance(clock=clock))
    return make_lantern(library(), accounts=accounts, **options)


def ask(
    app: LanternApp, path: str, token: str | None = READER, method: str = "GET", query: Any = None, **headers: str
) -> ServerResponse:
    sent = Headers({k.replace("_", "-"): v for k, v in headers.items()})
    if token is not None:
        sent["Authorization"] = f"Bearer {token}"
    full = path if path.startswith("/.") else f"{BASE}/v1{path}"
    return app.handle(ServerRequest(method, full, query or {}, sent, remote="192.0.2.7"))


def read(response: ServerResponse) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(b"".join(response.iter_body()))
    return found


def handshake(app: LanternApp, token: str | None = READER, **headers: str) -> dict[str, Any]:
    response = ask(app, "/.well-known/lantern", token, **headers)
    assert response.status == 200
    return read(response)


def test_l_4_4_2_the_handshake_says_it_and_keeps_its_features(clock: Clock) -> None:
    app = server(clock)
    before = handshake(app)
    assert "maintenance" not in before
    app.maintenance.plan(clock.now + 3600, clock.now + 7200, {"en": "A larger disk.", "fr": "Un disque plus grand."})
    said = handshake(app, Accept_Language="fr")["maintenance"]
    assert set(said) == {"active", "start", "end", "text"} and said["active"] is False
    assert said["text"] == "Un disque plus grand."
    assert ask(app, "/apps").status == 200
    clock.now += 3600
    during = handshake(app)
    said = during.pop("maintenance")
    assert during == before
    assert said["active"] is True and said["open"] == ["events"] and said["text"] == "A larger disk."
    clock.now += 3600  # it ends by itself (L-4.4-11)
    assert handshake(app) == before and ask(app, "/apps").status == 200
    assert app.maintenance.planned is None


def test_l_4_4_3_a_closed_family_answers_503(clock: Clock) -> None:
    app = server(clock)
    app.maintenance.plan(end=clock.now + 1200, text={"en": "A larger disk.", "fr": "Un disque."}, open=("requests",))
    response = ask(app, "/apps", Accept_Language="fr-CA")
    problem = read(response)
    assert response.status == 503 and problem["code"] == "maintenance"
    assert problem["detail"] == "Un disque." and problem["language"] == "fr"
    assert response.headers["Content-Language"] == "fr"
    assert response.headers["Retry-After"] == str(problem["maintenance"]["retry"])
    assert problem["maintenance"]["open"] == ["requests"]
    lantern.models.Problem.from_json(problem)
    assert ask(app, "/requests").status == 200
    assert ask(app, "/saves").status == 503
    assert ask(app, "/changes", query={"since": app.changes_token(), "wait": "0"}).status == 503
    icon = app.about.icon_name() if app.about is not None else ""
    assert ask(app, f"/server/icon/{icon}", None).status == 200
    app.maintenance.stop()
    assert ask(app, "/apps").status == 200


def test_l_4_4_4_the_refusals_come_first(clock: Clock) -> None:
    app = server(clock)
    app.maintenance.plan()
    assert ask(app, "/apps", None).status == 401
    assert ask(app, "/apps", "et_unknown-0123456789").status == 401
    assert ask(app, "/admin/users").status == 403
    assert ask(app, "/holograms").status == 404
    assert ask(app, "/files/f_none").status == 404


def test_l_4_4_5_accounts_that_cannot_be_read_refuse_nobody(clock: Clock) -> None:
    """[L-4.4-5] A token is worth something, or not: nobody can say. 503, on the handshake too."""
    app = server(clock)
    app.maintenance.plan(accounts=False, text="The accounts are being restored.")
    for path in ("/.well-known/lantern", "/apps", "/admin/users"):
        for token in (OWNER, READER, "et_unknown-0123456789"):
            response = ask(app, path, token)
            assert response.status == 503
            assert set(read(response)["maintenance"]) == {"active", "retry"}
    assert handshake(app, None)["maintenance"].keys() == {"active", "retry"}
    app.maintenance.stop()
    assert ask(app, "/apps", "et_unknown-0123456789").status == 401


def test_l_4_4_6_its_words_are_for_the_servers_people(clock: Clock) -> None:
    app = server(clock)
    app.maintenance.plan(clock.now + 60, text="Tonight.")
    assert "maintenance" not in handshake(app, None)
    clock.now += 60
    assert handshake(app, None)["maintenance"].keys() == {"active", "retry"}
    assert handshake(app)["maintenance"]["text"] == "Tonight."


def test_l_4_4_7_an_end_is_still_to_come(clock: Clock) -> None:
    app = server(clock)
    with pytest.raises(ValueError, match="after its start"):
        app.maintenance.plan(clock.now, clock.now)
    app.maintenance.plan(longest=100)
    assert "end" not in handshake(app)["maintenance"]
    clock.now += 100
    assert "maintenance" not in handshake(app)
    app.maintenance.plan(clock.now - 100, clock.now - 1)  # kept, and over before the server was back
    assert app.maintenance.planned is None


@pytest.mark.parametrize(
    "wrong",
    [
        {"spread": 59},
        {"spread": 3601},
        {"grace": -1},
        {"longest": 0},
        {"open": ["holograms"]},
        {"text": "x" * 513},
        {"text": {}},
        {"text": "a\x1b[2J"},
    ],
)
def test_what_an_owner_may_not_plan(wrong: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Maintenance().plan(**wrong)


@pytest.mark.parametrize(("left", "spread"), [(None, 60), (7200, 60), (7200, 3600), (30, 60), (30, 900), (899, 3600)])
def test_l_4_4_8_9_retry_is_drawn_for_each_answer(clock: Clock, left: int | None, spread: int) -> None:
    """[L-4.4-8, L-4.4-9] 1 to 3600, over a minute or more, and after an `end` that is near."""
    m = Maintenance(clock=clock)
    m.plan(end=clock.now + left if left else None, spread=spread)
    drawn = [int((m.document() or {})["retry"]) for _ in range(400)]  # type: ignore[arg-type]
    assert min(drawn) >= 1 and max(drawn) <= 3600
    assert max(drawn) - min(drawn) >= min(spread, 3600 - (left or 0)) * 0.7
    if left is not None and left <= 900:
        assert min(drawn) > left


def file_id(app: LanternApp) -> str:
    return next(iter(app.library.apps())).file.rsplit("/", 1)[1]


def test_l_4_4_10_a_file_begun_goes_on_for_a_while(clock: Clock) -> None:
    """[L-4.4-10] The next ranges of a file that this caller had begun, until the owner's grace is over."""
    app = server(clock)
    path = f"/files/{file_id(app)}"
    assert ask(app, path, Range="bytes=0-99").status == 206
    app.maintenance.plan(start=clock.now + 300, grace=600)
    clock.now += 300
    assert ask(app, path, Range="bytes=100-199").status == 206
    assert ask(app, path, method="HEAD").status == 200
    clock.now += 599
    assert ask(app, path, Range="bytes=200-299").status == 206
    clock.now += 1
    assert ask(app, path, Range="bytes=300-399").status == 503


def test_l_4_4_10_who_had_not_begun_it_waits(clock: Clock) -> None:
    app = server(clock)
    path = f"/files/{file_id(app)}"
    assert ask(app, path, method="HEAD").status == 200  # no byte of it
    app.maintenance.plan(admin=False)
    assert ask(app, path).status == 503
    app.maintenance.stop()
    assert ask(app, path, OWNER).status == 200
    clock.now += 700  # and long since over
    app.maintenance.plan(admin=False)
    assert ask(app, path, OWNER).status == 503


def test_l_4_4_12_its_owner_looks_before_the_others(clock: Clock) -> None:
    app = server(clock)
    app.maintenance.plan(open=())
    assert ask(app, "/apps", OWNER).status == 200 and ask(app, "/admin/users", OWNER).status == 200
    said = handshake(app, OWNER)
    assert set(said["maintenance"]["open"]) == {f for f, v in said["features"].items() if v}
    app.maintenance.plan(open=(), admin=False)
    assert ask(app, "/apps", OWNER).status == 503


def test_l_4_4_11_a_restart_changes_nothing(clock: Clock) -> None:
    first = Maintenance(clock=clock)
    kept = json.dumps(dataclasses.asdict(first.plan(text={"en": "A disk."}, longest=1000, spread=900)))
    clock.now += 400
    again = Maintenance(clock=clock)
    again.plan(**json.loads(kept))
    assert again.planned == first.planned
    assert [again.active, first.active] == [True, True]
    clock.now += 600
    assert [m.active for m in (again, first)] == [False, False]


def test_l_4_4_13_every_stream_hears_of_it(clock: Clock) -> None:
    """[L-4.4-13] Planned, changed, begun, ended, called off: told once each, before any answer says it."""
    app = server(clock)
    assert app.hub is not None
    m = app.maintenance

    def heard() -> list[tuple[bool, int]]:
        assert app.hub is not None
        return [(e.data["active"], e.data["spread"]) for e in app.hub.after(0)]  # type: ignore[misc]

    m.plan(clock.now + 100, clock.now + 200, spread=300)
    m.plan(clock.now + 100, clock.now + 250, spread=300)
    m.plan(clock.now + 100, clock.now + 250, spread=300)  # the same
    assert heard() == [(False, 300)] * 2
    clock.now += 100
    assert handshake(app)["maintenance"]["active"] is True
    assert heard()[2:] == [(True, 300)]
    clock.now += 150
    ask(app, "/apps")
    assert heard()[3:] == [(False, 300)]
    m.plan(clock.now + 100)
    m.stop()
    m.stop()
    assert heard()[4:] == [(False, 60)] * 2


def test_it_begins_and_ends_with_nobody_asking() -> None:
    told: list[tuple[bool, float]] = []
    m = Maintenance()
    m.listen(lambda active, spread: told.append((active, time.time())))
    m.listen(lambda active, spread: 1 / 0)  # one that fails keeps nothing from the others
    start = time.time() + 0.3
    m.plan(start, start + 2)  # long enough that a slow machine does not sleep through it
    for _ in range(200):
        if len(told) == 3:
            break
        time.sleep(0.05)
    assert [active for active, _ in told] == [False, True, False]
    assert told[1][1] >= start and told[2][1] >= start + 2
    m.plan(time.time() + 60)  # the thread that ended is started again
    m.stop()
    assert len(told) == 5


def test_a_start_between_two_readings_of_the_clock_is_told() -> None:
    looks: list[float] = []

    def clock() -> float:
        if threading.current_thread().name != "lantern-maintenance":
            return 1000.0
        looks.append(1060.0 if looks else 1000.0)  # it begins once the thread told what there was
        return looks[-1]

    told: queue.Queue[bool] = queue.Queue()
    m = Maintenance(clock=clock)
    m.listen(lambda active, spread: told.put(active))
    m.plan(1060.0, 5000.0)
    assert [told.get(timeout=10) for _ in range(2)] == [False, True]
    m.stop()


def stream(app: LanternApp) -> EventStreamBody:
    body = ask(app, "/events").body
    assert isinstance(body, EventStreamBody)
    return body


def test_a_stream_goes_on_when_events_are_open(clock: Clock) -> None:
    app = server(clock, stream_lifetime=0.3)
    body = stream(app)
    lines = iter(body)
    assert b"event: ready" in next(lines)
    app.maintenance.plan()
    assert b'event: maintenance\ndata: {"schema":1,"active":true,"spread":60}' in next(lines)
    app.maintenance.stop()
    assert b'"active":false' in next(lines)


def test_a_stream_that_is_closed_says_why_first(clock: Clock) -> None:
    app = server(clock)
    lines = iter(stream(app))
    next(lines)
    app.maintenance.plan(open=())
    assert [b"event: maintenance" in line for line in lines] == [True]
    assert app.hub is not None and app.hub.streams == 0
    assert ask(app, "/events").status == 503


def test_a_stream_outlives_accounts_that_cannot_be_read(clock: Clock) -> None:
    app = server(clock, stream_probe=0.05)
    lines = iter(stream(app))
    next(lines)
    app.maintenance.plan(accounts=False)
    assert b"event: maintenance" in next(lines)
    assert next(lines) == b"\n"


def test_a_long_poll_hears_of_it(clock: Clock) -> None:
    app = server(clock)
    since = app.changes_token()
    threading.Timer(0.2, app.maintenance.plan).start()
    found = read(ask(app, "/changes", query={"since": since, "wait": "30"}))
    assert [e["event"] for e in found["events"]] == ["maintenance"]


def test_a_host_closes_its_own_routes(clock: Clock) -> None:
    app = server(clock)
    request = ServerRequest("GET", "/ours", headers=Headers({"Authorization": f"Bearer {READER}"}))
    account = app.account(request)
    app.check_open(request, account, "library", file="f_ours", length=10)
    app.maintenance.plan()
    app.check_open(request, account, "library", file="f_ours", length=10)
    with pytest.raises(lantern.server.ProblemError) as e:
        app.check_open(request, account, "library", file="f_other", length=10)
    assert e.value.status == 503


@pytest.mark.conformance
@pytest.mark.parametrize("token", [False, True], ids=["anonymous", "token"])
def test_the_conformance_suite_reads_it(token: bool, tmp_path: Path) -> None:
    pytest.importorskip("flask")
    run, out, key = suite(), io.StringIO(), tmp_path / "demo.key"
    key.write_text(DEMO_KEY.seed_b64(), encoding="ascii")
    app = make_lantern(accounts=demo_accounts())
    app.maintenance.plan(end=time.time() + 3600, text="The shelf moves to a larger disk.", admin=False)
    with serve("flask", app) as url:
        code = run.main([url, *(["--token", DEMO_TOKEN, "--key", str(key)] if token else [])], out=out)
    report = out.getvalue()
    lines = [line.split() for line in report.splitlines()]
    status = {parts[3]: parts[0] for parts in lines if len(parts) > 3 and parts[1] == "§"}
    assert code == 0 and "FAIL" not in status.values(), report
    assert status["maintenance.said"] == status["maintenance.closed"] == "PASS", report


# The clients.


class Shelf:
    """`app` behind both clients' transports, what it was asked, and ways to make it fail."""

    def __init__(self, app: LanternApp, clock: Clock) -> None:
        self.app, self.clock = app, clock
        self.asked: list[str] = []
        self.before: Callable[[Request], None] = lambda request: None
        self.closed = False

    def answer(self, request: Request) -> ServerResponse:
        path, _, query = request.url.removeprefix("https://shelf.example.org").partition("?")
        self.asked.append(path.removeprefix(BASE + "/v1"))
        self.before(request)
        pairs = dict(p.partition("=")[::2] for p in query.split("&") if p)
        target = path + (f"?{query}" if query else "")
        request.headers["Host"] = "shelf.example.org"
        return self.app.handle(
            ServerRequest(
                request.method, path, pairs, request.headers, request.body or b"", target=target, remote="192.0.2.7"
            )
        )

    def send(self, request: Request, *, timeout: float) -> Response:
        found = self.answer(request)
        return Response(found.status, found.headers, found.iter_body())

    def close(self) -> None:
        self.closed = True

    def handshakes(self) -> int:
        return self.asked.count("/.well-known/lantern")


class AsyncShelf(Shelf):
    async def send(self, request: Request, *, timeout: float) -> AsyncResponse:  # type: ignore[override]
        found = self.answer(request)

        async def chunks() -> AsyncIterator[bytes]:
            for chunk in found.iter_body():
                yield chunk

        return AsyncResponse(found.status, found.headers, chunks())

    async def close(self) -> None:  # type: ignore[override]
        self.closed = True


class Bench:
    """One client, sync or async, driven the same way."""

    def __init__(self, kind: str, clock: Clock, app: LanternApp, **options: Any) -> None:
        self.clock, self.app, self.kind = clock, app, kind
        self.slept: list[float] = []
        self.loop = asyncio.new_event_loop() if kind == "async" else None
        options = {"user_agent": AGENT, "platform": "switch", "token": READER, **options}
        self.shelf: Shelf
        self.client: Any
        if self.loop is not None:
            self.shelf = AsyncShelf(app, clock)

            async def asleep(seconds: float) -> None:
                self.sleep(seconds)

            transport: Any = self.shelf
            self.client = AsyncLanternClient("https://shelf.example.org", transport=transport, sleep=asleep, **options)
        else:
            self.shelf = Shelf(app, clock)
            self.client = LanternClient("https://shelf.example.org", transport=self.shelf, sleep=self.sleep, **options)
        self.client.core.clock = clock

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.clock.now += seconds

    def __call__(self, name: str, *args: Any, **options: Any) -> Any:
        found = getattr(self.client, name)(*args, **options)
        return self.loop.run_until_complete(found) if self.loop is not None else found

    def the_app(self) -> App:
        found: App = self("apps").items[0]
        return found


@pytest.fixture(params=["sync", "async"])
def bench(request: pytest.FixtureRequest, clock: Clock) -> Iterator[Callable[..., Bench]]:
    made: list[Bench] = []

    def make(app: LanternApp | None = None, **options: Any) -> Bench:
        made.append(Bench(request.param, clock, app or server(clock), **options))
        return made[-1]

    yield make
    for b in made:
        if b.loop is not None:
            b.loop.close()


def test_a_client_waits_then_asks_the_handshake_once(bench: Callable[..., Bench], clock: Clock) -> None:
    """[L-4.4-15, L-4.4-16, L-4.4-17]"""
    b = bench()
    the_app = b.the_app()
    b.app.maintenance.plan(text="A larger disk.")
    with pytest.raises(lantern.InMaintenance) as e:
        b("apps")
    error = e.value
    assert not isinstance(error, (errors.ServerError, errors.Unavailable))
    assert error.detail == "A larger disk." and error.maintenance == b.client.maintenance
    assert b.client.handshake_due == error.retry_after
    asked = len(b.shelf.asked)
    for name in ("apps", "saves", "requests", "changes"):  # none is asked
        with pytest.raises(lantern.InMaintenance) as e:
            b(name)
        assert e.value.maintenance.text == "A larger disk." and e.value.retry_after <= error.retry_after
    assert len(b.shelf.asked) == asked
    clock.now += error.retry_after
    with pytest.raises(lantern.InMaintenance):
        b("apps")
    assert b.shelf.asked[asked:] == ["/.well-known/lantern"]
    b.app.maintenance.stop()
    clock.now += 3600
    assert b.the_app() == the_app  # its token was not forgotten
    assert b.shelf.asked[asked + 1 :] == ["/.well-known/lantern", "/apps"]
    assert b.client.maintenance is None and b.client.handshake_due is None


def test_a_user_who_tries_again_is_not_kept_waiting(bench: Callable[..., Bench]) -> None:
    b = bench()
    b.app.maintenance.plan()
    b("handshake")
    assert b.client.maintenance.active
    b.app.maintenance.stop()
    b("handshake")
    assert b.the_app()


def test_what_is_open_goes_on(bench: Callable[..., Bench]) -> None:
    b = bench()
    b.app.maintenance.plan(open=("requests",))
    b("handshake")
    assert b("requests").requests == []
    with pytest.raises(lantern.InMaintenance):
        b("apps")


def test_a_planned_one_stops_nothing(bench: Callable[..., Bench], clock: Clock) -> None:
    b = bench()
    b.app.maintenance.plan(clock.now + 100, text="Tonight.")
    b("handshake")
    assert (b.client.maintenance.active, b.client.maintenance.text) == (False, "Tonight.")
    assert b.the_app() and b.client.handshake_due is None


def test_another_token_is_told_what_is_its_own(bench: Callable[..., Bench]) -> None:
    b = bench()
    b.app.maintenance.plan()
    b("handshake")
    b.client.set_token(OWNER)
    assert b.the_app()


def test_accounts_that_cannot_be_read_keep_the_token(bench: Callable[..., Bench], clock: Clock) -> None:
    b = bench()
    b.app.maintenance.plan(accounts=False)
    with pytest.raises(lantern.InMaintenance):
        b("handshake")
    b.app.maintenance.stop()
    clock.now += 3600
    assert b.the_app()


def test_threads_that_wait_share_one_handshake(clock: Clock) -> None:
    b = Bench("sync", clock, server(clock))
    b.the_app()
    b.app.maintenance.plan()
    b("handshake")
    b.app.maintenance.stop()
    clock.now += 3600
    asked = b.shelf.handshakes()
    threads = [threading.Thread(target=b.the_app) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert b.shelf.handshakes() == asked + 1


def test_the_event_has_the_handshake_read_again(bench: Callable[..., Bench], clock: Clock) -> None:
    """[L-18.2-4] Once, after a wait of its own, however many events came; and an end told by it ends the wait."""
    b = bench()
    b.the_app()
    since = b.app.changes_token()
    b.app.maintenance.plan(spread=600)
    b("handshake")
    b.app.maintenance.stop()
    events, _ = b("poll_events", since, 0)
    assert [e.event for e in events] == ["maintenance"] * 2
    due = b.client.handshake_due
    assert due is not None and 0 <= due <= 600
    clock.now += due
    asked = b.shelf.handshakes()
    assert b.the_app() and b.the_app()
    assert b.shelf.handshakes() == asked + 1


def test_a_stream_waits_for_the_end(bench: Callable[..., Bench], clock: Clock) -> None:
    b = bench()
    b.app.maintenance.plan(open=(), end=clock.now + 400)

    if b.loop is None:
        events = b.client.events(sleep=b.sleep)
        first = next(events)
        events.close()
    else:

        async def asleep(seconds: float) -> None:
            b.sleep(seconds)

        async def run() -> Any:
            events = b.client.events(sleep=asleep)
            found = await anext(events)
            await events.aclose()
            return found

        first = b.loop.run_until_complete(run())
    assert first.event == "ready" and sum(b.slept) >= 400
    assert b.shelf.asked[-1] == "/events" and b.shelf.asked.count("/events") == 1
    b.app.maintenance.plan(open=())
    b("handshake")
    events = b.client.events(reconnect=False)  # an app may wait by itself
    with pytest.raises(lantern.InMaintenance):
        next(events) if b.loop is None else b.loop.run_until_complete(anext(events))


def stops_at(b: Bench, tmp_path: Path, cut: int) -> App:
    """The app, and what an earlier call left of its file: its first `cut` bytes."""
    the_app = b.the_app()
    (tmp_path / "game.nsp.part").write_bytes(FILE[:cut])
    return the_app


@pytest.mark.parametrize("name", ["download_app", "download_from"])
def test_l_4_4_18_a_file_goes_on_where_it_stopped(
    bench: Callable[..., Bench], tmp_path: Path, clock: Clock, name: str
) -> None:
    """Hours later, whatever `patience` says; a server that is off meanwhile is only asked again later."""
    said: list[Any] = []

    def wait(maintenance: Any) -> bool:
        said.append(maintenance)
        return True

    b = bench(on_maintenance=wait, patience=10.0)
    the_app = stops_at(b, tmp_path, 100_000)
    b.app.maintenance.plan(end=clock.now + 5 * 3600, text="A larger disk.")
    ranges: list[str | None] = []

    def off(request: Request) -> None:
        if "/files/" in request.url:
            ranges.append(request.headers.get("Range"))
        if 3600 < sum(b.slept) < 3 * 3600:
            raise lantern.TransportError("nobody answers")

    b.shelf.before = off
    dest = tmp_path / "game.nsp"
    b(name, the_app, dest)
    assert dest.read_bytes() == FILE
    assert sum(b.slept) >= 5 * 3600 and all(m.text == "A larger disk." for m in said)
    refused = ["bytes=100000-"] if name == "download_app" else []  # download_from() learns it from the grant
    assert ranges == [*refused, "bytes=100000-"]
    assert b.shelf.asked.count("/apps") == 1 and len(b.shelf.asked) < 80


@pytest.mark.parametrize("name", ["download_app", "download_from"])
def test_without_waiting_what_there_is_is_kept(
    bench: Callable[..., Bench], tmp_path: Path, clock: Clock, name: str
) -> None:
    b = bench()
    the_app = stops_at(b, tmp_path, 100_000)
    b.app.maintenance.plan()
    dest = tmp_path / "game.nsp"
    for _ in range(3):
        with pytest.raises(lantern.InMaintenance):
            b(name, the_app, dest)
    refused = [path for path in b.shelf.asked if path.startswith(("/files/", "/grants/"))]
    assert len(refused) == 1
    assert (tmp_path / "game.nsp.part").stat().st_size == 100_000 and not dest.exists()
    b.app.maintenance.stop()
    clock.now += 3600
    seen: list[int] = []
    b(name, the_app, dest, progress=lambda done, size: seen.append(done))
    assert dest.read_bytes() == FILE and seen[0] > 100_000


@pytest.mark.parametrize("name", ["download_delta", "read_checked"])
def test_a_file_read_by_chunks_waits_too(bench: Callable[..., Bench], tmp_path: Path, clock: Clock, name: str) -> None:
    """The index and the ranges after it: the bytes an installer took are not given twice (§ 22.5)."""
    kept = Maintenance(clock=clock)
    app = make_lantern(build_library(delta=True), accounts=demo_accounts(), maintenance=kept)
    b = bench(app, token=DEMO_TOKEN, key=DEMO_KEY, on_maintenance=lambda maintenance: True)
    new = next(a for a in b("apps").items if a.sha256 == hashlib.sha256(NEW).hexdigest())
    planned: list[str] = []

    def plans(request: Request) -> None:
        if "/files/" in request.url and not planned:
            planned.append(request.url)
            kept.plan(end=clock.now + 7200, grace=0, admin=False)

    b.shelf.before = plans
    if name == "download_delta":
        b(name, new, tmp_path / "game.nsp", seeds=[OLD])
        got = (tmp_path / "game.nsp").read_bytes()
    elif b.loop is None:
        got = b"".join(b.client.read_checked(new))
    else:

        async def run() -> bytes:
            return b"".join([chunk async for chunk in b.client.read_checked(new)])

        got = b.loop.run_until_complete(run())
    assert got == NEW and planned and sum(b.slept) >= 7200


def test_bytes_left_that_were_not_the_files_cost_one_more_reading(bench: Callable[..., Bench], tmp_path: Path) -> None:
    b = bench()
    the_app = b.the_app()
    (tmp_path / "game.nsp.part").write_bytes(b"?" * 1000)
    b("download_from", the_app, tmp_path / "game.nsp")
    assert (tmp_path / "game.nsp").read_bytes() == FILE


def test_a_download_under_way_goes_on_for_as_long_as_the_server_answers(
    bench: Callable[..., Bench], tmp_path: Path
) -> None:
    """The client knows of the maintenance, and the server still sends the file it had begun: it is not asked first."""
    b = bench()
    the_app = b.the_app()

    def begins(done: int, size: int) -> None:
        if b.app.maintenance.planned is None:
            b.app.maintenance.plan()

    b("download_app", the_app, tmp_path / "game.nsp", progress=begins)
    assert (tmp_path / "game.nsp").read_bytes() == FILE


def test_fetch_and_images_ask_nothing_of_a_closed_family(bench: Callable[..., Bench]) -> None:
    b = bench()
    the_app = b.the_app()
    b.app.maintenance.plan()
    b("handshake")
    asked = len(b.shelf.asked)
    with pytest.raises(lantern.InMaintenance):
        b("fetch", the_app.file, sha256=the_app.sha256, size=the_app.size)
    assert len(b.shelf.asked) == asked
    assert b("server_icon")  # which no maintenance closes


def test_signing_out_looks_again_first(bench: Callable[..., Bench]) -> None:
    b = bench()
    b.app.maintenance.plan()
    b("handshake")
    b.app.maintenance.stop()
    assert b("sign_out") is True
    b = bench()
    b.app.maintenance.plan()
    b("handshake")
    assert b("sign_out") is False  # the token may live on there: tell the user


def test_a_pairing_waits_too(bench: Callable[..., Bench]) -> None:
    b = bench(token=None)
    pairing = b("pair", "Noor's other console", ["library"])
    b.app.maintenance.plan(end=b.clock.now + 60, open=())
    assert b.app.desk is not None

    def after(seconds: float) -> None:
        b.sleep(seconds)
        assert b.app.desk is not None
        waiting = b.app.desk.by_code(pairing.code)
        if b.app.maintenance.planned is None and waiting is not None:
            b.app.desk.approve(waiting, "noor")

    if b.loop is None:
        record = b.client.wait_for_pairing(pairing, sleep=after)
    else:

        async def asleep(seconds: float) -> None:
            after(seconds)

        record = b.loop.run_until_complete(b.client.wait_for_pairing(pairing, sleep=asleep))
    assert record.token and b.the_app()


@pytest.mark.parametrize(
    ("body", "retry"),
    [({}, 90), ({"maintenance": 5}, 90), ({"maintenance": {"active": False, "start": "2026-12-28T21:00:00Z"}}, 90)],
)
def test_the_code_alone_is_a_maintenance(body: dict[str, Any], retry: int) -> None:
    problem = {"schema": 1, "status": 503, "code": "maintenance", **body}
    found = errors.problem_error(503, json.dumps(problem).encode(), {"Retry-After": "90"})
    assert isinstance(found, lantern.InMaintenance)
    assert found.maintenance.to_json() == {"active": True, "open": [], "retry": retry}
    assert found.retry_after == retry
    found = errors.problem_error(503, json.dumps(problem).encode())
    assert isinstance(found, lantern.InMaintenance) and found.retry_after == 600
    assert isinstance(errors.problem_error(503, b"<html>"), errors.Unavailable)


@pytest.mark.parametrize("fake", [FakeTransport, AsyncFakeTransport])
def test_a_mirrors_503_is_not_the_servers(fake: Any, tmp_path: Path) -> None:
    """A mirror that says `maintenance` is passed by; the server is not in one."""
    the_app = library().apps()[0]
    given: Any = {**the_app.to_json(), "mirrors": [{"url": "https://mirror.example.org/game.nsp"}]}

    def answer(request: Request) -> Any:
        if "mirror" in request.url:
            return doc(503, {"schema": 1, "status": 503, "code": "maintenance"}, **{"Retry-After": "600"})
        if request.url.endswith("/.well-known/lantern"):
            return doc(200, hello())
        return 200, {"Content-Length": str(len(FILE))}, FILE

    side, kind = fake(answer, 1 << 16), AsyncLanternClient if fake is AsyncFakeTransport else LanternClient
    client: Any = kind("https://shelf.example.org", transport=side, mirror_transport=side, user_agent=AGENT)
    dest = tmp_path / "game.nsp"
    if fake is AsyncFakeTransport:
        asyncio.run(client.download_from(App.from_json(given), dest))
    else:
        client.download_from(App.from_json(given), dest)
    assert dest.read_bytes() == FILE and client.maintenance is None
