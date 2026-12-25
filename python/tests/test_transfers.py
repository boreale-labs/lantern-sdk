"""What slows a download (SPEC.md § 5.10, § 6.7): the vectors, the header Lantern-Pace of a server, what a client
reads of it, and the waits a 429 or a 503 asks for."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import DEMO_TOKEN, build_library, make_lantern
from fakes import AsyncFakeTransport, FakeTransport
from lantern import DocumentError, SlowDown, Unavailable, transfers
from lantern.client import AsyncLanternClient, LanternClient
from lantern.client.transport import Request
from lantern.http import Headers
from lantern.models import TelemetryTransfers
from lantern.server import Pace, PaceQuery, ServerRequest
from lantern.telemetry import read
from lantern.transfers import Download, Heard, read_pace

VECTORS: Any = json.loads((SPEC / "vectors" / "transfers.json").read_text(encoding="utf-8"))
DATA = bytes(range(256)) * 16
SHA = hashlib.sha256(DATA).hexdigest()


def ids(v: Any) -> str:
    return str(v["name"])


# The header.


@pytest.mark.parametrize("v", VECTORS["pace"], ids=ids)
def test_what_a_client_reads_of_the_header(v: Any) -> None:
    """[L-6.7-7]"""
    found = read_pace(v["value"])
    want = v["reads"]
    assert found == (None if want is None else Pace(want["word"], want.get("on"), want.get("for")))


@pytest.mark.parametrize("pace", [Pace("busy"), Pace("cold"), Pace("limited"), Pace("limited", "account", 60)], ids=str)
def test_a_header_is_read_as_it_was_written(pace: Pace) -> None:
    assert read_pace(pace.header()) == pace


@pytest.mark.parametrize(
    "pace", [Pace("slow"), Pace("busy", "account"), Pace("limited", "town"), Pace("limited", None, 0)], ids=str
)
def test_a_pace_the_text_does_not_have_is_not_written(pace: Pace) -> None:
    with pytest.raises(ValueError, match="pace"):
        pace.header()


# The section.


def downloaded(d: Any) -> Download:
    given: dict[str, Any] = {**d, "week": "2026-W52"}
    return Download(**given)


@pytest.mark.parametrize("v", VECTORS["causes"], ids=ids)
def test_what_slowed_a_download(v: Any) -> None:
    """[L-5.10-62]"""
    assert downloaded(v["download"]).slowed_by() == v["cause"]


@pytest.mark.parametrize("v", VECTORS["sections"], ids=ids)
def test_the_groups_of_downloads(v: Any) -> None:
    """[L-5.10-60] [L-5.10-61]"""
    made = transfers.section([downloaded(d) for d in v["downloads"]], date(2026, 12, 24))
    assert [g.to_json() for g in made.groups] == v["groups"]


def test_a_section_covers_four_weeks() -> None:
    """This week and the three before; older downloads count no more."""
    d: dict[str, Any] = {"bytes": 10**9, "seconds": 100, "spent": {"network": 90}}
    kept = [Download(**d, week=w) for w in ("2026-W48", "2026-W49", "2026-W52")]
    made = transfers.section(kept, date(2026, 12, 24))
    assert (made.first_week, made.last_week, made.groups[0].downloads) == ("2026-W49", "2026-W52", 2)


@pytest.mark.parametrize("v", VECTORS["received"], ids=ids)
def test_what_a_server_keeps_of_a_section(v: Any) -> None:
    """[L-5.10-63]"""
    doc = {
        "consent": "A" * 16,
        "uses": ["view"],
        "app": {"name": "Shelf", "version": "1.0"},
        "transfers": v["transfers"],
    }
    if "kept" in v:
        kept = read(doc)["transfers"]
        assert kept == v["kept"]
        TelemetryTransfers.from_json(kept)
    else:
        with pytest.raises(DocumentError):
            read(doc)


# A server.


def ask(pace: Any, *, token: str | None = DEMO_TOKEN, method: str = "GET", **headers: str) -> Any:
    lib = build_library()
    app = make_lantern(lib, pace=pace, cors_origins=["https://page.example.org"])
    file = next(iter(lib.apps()))
    given = {"Origin": "https://page.example.org", **headers}
    if token:
        given["Authorization"] = f"Bearer {token}"
    return app.handle(ServerRequest(method, file.file, {}, Headers(given), b""))


def test_a_server_says_that_it_slows_a_file() -> None:
    """[L-6.7-1] Exposed to a page too, and in a part of the file."""
    seen: list[PaceQuery] = []

    def pace(query: PaceQuery) -> Pace:
        seen.append(query)
        return Pace("limited", "account", 3600)

    whole, part = ask(pace), ask(pace, Range="bytes=0-9")
    assert (whole.status, part.status) == (200, 206)
    assert whole.headers["Lantern-Pace"] == part.headers["Lantern-Pace"] == "limited;on=account;for=3600"
    assert "Lantern-Pace" in whole.headers["Access-Control-Expose-Headers"]
    assert seen[0].size > 0
    assert len(seen[0].sha256) == 64


def test_a_limit_on_an_account_is_said_to_nobody_else() -> None:
    """[L-6.7-3] Without a token there is no account nor device to name."""
    assert ask(lambda q: Pace("limited", "account", 3600), token=None).headers["Lantern-Pace"] == "limited;for=3600"


def test_no_pace_without_a_file() -> None:
    """[L-6.7-2] Nothing for a HEAD, whose answer slows nobody, nor when nothing slows."""
    assert "Lantern-Pace" not in ask(lambda q: Pace("busy"), method="HEAD").headers
    assert "Lantern-Pace" not in ask(lambda q: None).headers


def test_a_pace_that_fails_costs_no_file(caplog: pytest.LogCaptureFixture) -> None:
    def broken(query: PaceQuery) -> Pace:
        raise RuntimeError("no meter")

    answer = ask(broken)
    assert answer.status == 200
    assert "Lantern-Pace" not in answer.headers
    assert "the pace of a file could not be told" in caplog.text


# A client.

Run = Callable[..., Path]


@pytest.fixture(params=["sync", "async"])
def fetch(request: pytest.FixtureRequest, tmp_path: Path) -> Run:
    """download() of either client over a server that gives `answers` one after the other, its waits noted."""

    def run(answers: list[Any], waits: list[float], heard: list[Heard] | None = None, **options: Any) -> Path:
        left = list(answers)

        def answer(_: Request) -> Any:
            return left.pop(0)

        def on_pace(h: Heard) -> None:
            if heard is not None:
                heard.append(h)

        want: dict[str, Any] = {"sha256": SHA, "size": len(DATA)}
        if request.param == "sync":
            c = LanternClient(
                "http://127.0.0.1:1",
                transport=FakeTransport(answer, chunk=1000),
                on_pace=on_pace,
                sleep=waits.append,
                **options,
            )
            return c.download("/f", tmp_path / "f", **want)

        async def awaited() -> Path:
            async def sleep(seconds: float) -> None:
                waits.append(seconds)

            transport = AsyncFakeTransport(answer, chunk=1000)
            a = AsyncLanternClient("http://127.0.0.1:1", transport=transport, on_pace=on_pace, sleep=sleep, **options)
            return await a.download("/f", tmp_path / "f", **want)

        return asyncio.run(awaited())

    return run


def whole(**headers: str) -> Any:
    return 200, {"Content-Length": str(len(DATA)), **headers}, DATA


def later(status: int, seconds: int | None, **headers: str) -> Any:
    given = {"Retry-After": str(seconds)} if seconds is not None else {}
    return status, {"Content-Type": "application/problem+json", **given, **headers}, b'{"schema":1}'


@pytest.mark.parametrize("status", [429, 503])
def test_a_server_that_says_later_is_waited_for(fetch: Run, status: int) -> None:
    """Annex B.2: not a failure, however many times; never sooner than Retry-After."""
    waits: list[float] = []
    assert fetch([later(status, 7)] * 5 + [whole()], waits).read_bytes() == DATA
    assert sum(waits) >= 35


def test_a_429_without_a_time_backs_off(fetch: Run) -> None:
    waits: list[float] = []
    fetch([later(429, None), later(429, None), whole()], waits)
    assert sum(waits) >= 3


def test_a_503_without_a_time_is_a_failure(fetch: Run) -> None:
    waits: list[float] = []
    with pytest.raises(Unavailable):
        fetch([later(503, None)], waits)
    assert not waits


def test_a_wait_too_long_is_the_apps_to_decide(fetch: Run) -> None:
    waits: list[float] = []
    with pytest.raises(SlowDown) as e:
        fetch([later(429, 7200)], waits)
    assert e.value.retry_after == 7200
    assert not waits
    with pytest.raises(SlowDown):
        fetch([later(429, 50)] * 3, waits, patience=120)
    assert sum(waits) < 120


def test_an_app_hears_what_slows_a_file(fetch: Run) -> None:
    """[L-6.7-8] Each answer says it again, and one without the header says that nothing does."""
    heard: list[Heard] = []
    slow = {"Lantern-Pace": "limited;on=account;for=60"}
    fetch([later(429, 2, **slow), whole()], [], heard)
    assert heard[0].pace == heard[1].pace == Pace("limited", "account", 60)
    assert heard[0].wait > heard[1].wait > 0  # told again as it goes, so that a screen counts down
    assert heard[-1] == Heard(SHA, "server", None, 0.0)


def test_an_app_stops_a_wait(fetch: Run, tmp_path: Path) -> None:
    class Stopped(Exception):
        pass

    class Stop(list[Heard]):
        def append(self, h: Heard) -> None:
            if h.wait:
                raise Stopped

    waits: list[float] = []
    with pytest.raises(Stopped):
        fetch([later(429, 60), whole()], waits, Stop())
    assert not waits
