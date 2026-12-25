"""The mirrors a grant names (SPEC.md § 19.7) and a file read as it is checked (§ 22.5): the specification's
vectors, what a server names, and both clients against mirrors that serve, lie, refuse, stall or slow down."""

from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import DEMO_KEY, DEMO_TOKEN, GRANT_SEED, UID, blob, make_lantern, serve
from lantern import chunks, ed25519
from lantern._generated.models import App, Grant, GrantSource
from lantern.client import AsyncLanternClient, LanternClient, reader
from lantern.client.reader import FileReader, MirrorMemory, Route
from lantern.errors import IntegrityError, NotFound, TransportError
from lantern.grants import make_grant
from lantern.peer import MIRROR_SLOTS, Peer
from lantern.server.files import FileRef
from lantern.server.http import ProblemError
from lantern.server.library import Account, MemoryLibrary
from lantern.server.pace import PaceQuery
from lantern.server.sources import SourceQuery, spread
from lantern.sources import after_source, choose_source, source_trusted, usable_sources
from lantern.transfers import Heard, Pace

VECTORS = json.loads((SPEC / "vectors" / "sources.json").read_text(encoding="utf-8"))
SHA = "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817"
SPKI = "4a" * 32
SIZE = 65536
DATA = blob("a file on the mirrors", 10 * SIZE + 123)

# The vectors.


@pytest.mark.parametrize("case", VECTORS["lists"], ids=lambda c: c["name"])
def test_l_19_7_5_the_sources_a_client_may_try(case: dict[str, Any]) -> None:
    """[L-19.7-5] A source that is not usable is skipped, the others and the grant kept."""
    given: Any = case.get("sources")
    kept = usable_sources(given)
    assert [s["url"] for s in kept] == [given[i]["url"] for i in case["usable"]]
    assert all(s.get("load") in (None, "low", "medium", "high") for s in kept)
    doc: Any = {"schema": 1, "sha256": SHA, "size": 1, "grant": "a." + "b" * 86, "expires": "2026-10-30T09:40:00Z"}
    grant = Grant.from_json({**doc, **({"sources": given} if "sources" in case else {})})
    assert [s.url for s in grant.sources or []] == [s["url"] for s in kept]


@pytest.mark.parametrize("case", VECTORS["choices"], ids=lambda c: c["name"])
def test_l_19_7_21_the_source_a_client_keeps(case: dict[str, Any]) -> None:
    """[L-19.7-21] The first that answers, unless another is twice as fast and not under a high load."""
    loads = [GrantSource.from_json(s).load for s in usable_sources(case["sources"])]
    assert choose_source(loads, case["rates"]) == case["takes"]


@pytest.mark.parametrize("case", VECTORS["connections"], ids=lambda c: c["name"])
def test_l_19_7_6_the_connections_a_grant_goes_over(case: dict[str, Any]) -> None:
    source = GrantSource.from_json(case["source"])
    assert source_trusted(source, case["certificate_spki"], case["ca_store_accepts"]) is case["sends_grant"]


@pytest.mark.parametrize("case", VECTORS["answers"], ids=lambda c: c["name"])
def test_l_19_7_9_what_comes_after_an_answer(case: dict[str, Any]) -> None:
    """[L-19.7-9] [L-19.7-11]"""
    assert after_source(case["status"], case["matches"]) == case["then"]


# What a server names.


def _query(address: str = "203.0.113.7") -> SourceQuery:
    return SourceQuery(SHA, 1, None, address, Account())


def _library(data: bytes = DATA, chunker: str = chunks.FIXED) -> tuple[MemoryLibrary, App]:
    lib = MemoryLibrary(base="/api/lantern", deltas=(1, 1 << 30), chunker=chunker)
    app = lib.add_app_file(
        data=data,
        platform="switch",
        title_id="0100AB1200010000",
        app_id="0100AB1200010000",
        type="base",
        version_code=0,
        name="Lumen Drift",
        format="nsp",
    )
    return lib, app


def _ask(namer: Any, app: App, lib: MemoryLibrary, address: str = "192.168.1.9") -> dict[str, Any]:
    from lantern.http import Headers
    from lantern.server.http import ServerRequest

    lantern = make_lantern(lib, sources=namer)
    path = f"/api/lantern/v1/grants/sha256/{app.sha256}"
    response = lantern.handle(ServerRequest("GET", path, {}, Headers([]), target=path, remote=address, scheme="http"))
    doc: dict[str, Any] = json.loads(b"".join(response.iter_body()))
    assert response.status == 200, doc
    return doc


def test_l_19_7_1_a_server_names_only_usable_sources_eight_at_most() -> None:
    """[L-19.7-1] [L-19.7-4] A wrong address is left out, a private one named on private networks alone."""
    lib, app = _library()
    far, near = "https://north.example.org/f", "http://192.168.1.30:47117/f"
    named = [
        GrantSource(url="http://north.example.org/f"),
        GrantSource(url="https://user:secret@north.example.org/f"),
        GrantSource(url=near, load="low"),
        GrantSource(url=far, spki="4A" * 32),
        GrantSource(url=far, spki=SPKI),
    ]
    assert _ask(lambda q: named, app, lib)["sources"] == [{"url": near, "load": "low"}, {"url": far, "spki": SPKI}]
    assert _ask(lambda q: named, app, lib, "203.0.113.9")["sources"] == [{"url": far, "spki": SPKI}]
    assert len(_ask(lambda q: [GrantSource(url=far)] * 12, app, lib)["sources"]) == 8
    assert "sources" not in _ask(lambda q: [], app, lib)


def test_a_namer_that_fails_costs_no_grant() -> None:
    lib, app = _library()

    def broken(query: SourceQuery) -> list[GrantSource]:
        assert (query.sha256, query.size, query.address) == (app.sha256, app.size, "192.168.1.9")
        raise RuntimeError("no mirror table")

    doc = _ask(broken, app, lib)
    assert "sources" not in doc and doc["grant"]
    with pytest.raises(ValueError):
        make_lantern(lib, sources=broken, grant_seed=None)


def test_l_19_7_19_callers_are_spread_over_the_mirrors() -> None:
    """[L-19.7-19] The same caller finds the same order, others another one, and a busy mirror comes last."""
    mirrors = [GrantSource(url=f"https://m{i}.example.org/f") for i in range(4)]
    firsts = [spread(mirrors, _query(f"203.0.113.{i}"))[0].url for i in range(200)]
    assert all(firsts.count(m.url) > 20 for m in mirrors)
    assert spread(mirrors, _query()) == spread(mirrors[::-1], _query())
    mirrors[0].load, mirrors[1].load = "high", "low"
    order = spread(mirrors, _query())
    assert (order[0], order[-1]) == (mirrors[1], mirrors[0])


def test_l_19_7_13_a_mirror_serves_any_network_with_a_grant() -> None:
    """[L-19.7-13] [L-19.7-14] What a peer answers, beyond its networks."""
    from lantern.http import Headers
    from lantern.server.http import ProblemError, ServerRequest

    sha = hashlib.sha256(DATA).hexdigest()
    keys = {UID: ed25519.public_key(GRANT_SEED)}
    mirror = Peer(
        ("127.0.0.1", 0), {sha: FileRef("", len(DATA), sha, data=DATA)}, keys, mirror=True, slots=MIRROR_SLOTS
    )
    try:

        def ask(name: str, grant: str | None) -> Any:
            path = f"/lantern/v1/blobs/sha256/{name}"
            headers = Headers([("Lantern-Grant", grant)] if grant else [])
            return mirror.answer(ServerRequest("GET", path, {}, headers, target=path, remote="203.0.113.7"))

        good = make_grant(GRANT_SEED, UID, sha, len(DATA), int(time.time()) + 60)
        assert ask(sha, good).status == 200
        for name, grant, status in (
            (sha, None, 403),
            (sha, make_grant(GRANT_SEED, UID, sha, len(DATA), int(time.time()) - 5), 403),
            (SHA, good, 403),
            (SHA, make_grant(GRANT_SEED, UID, SHA, 1, int(time.time()) + 60), 404),
        ):
            with pytest.raises(ProblemError) as refused:
                ask(name, grant)
            assert refused.value.status == status and "WWW-Authenticate" not in refused.value.headers
        assert mirror.reply(b'{"schema":1,"lantern":"discover","peers":true}', "127.0.0.1", mirror.limiter) is None
    finally:
        mirror.server_close()
    with pytest.raises(ValueError):
        Peer(("127.0.0.1", 0), {}, {}, slots=9)


# The clients, against mirrors that misbehave.


class Mirror(ThreadingHTTPServer):
    """A mirror that answers as `behaviour` says: "good", "lies", "lies late", a status, "cut", "stalls",
    "drips", "redirect", "whole", "later once"."""

    daemon_threads = True

    def __init__(self, data: bytes, behaviour: str | int, tls: ssl.SSLContext | None = None) -> None:
        super().__init__(("127.0.0.1", 0), _MirrorHandler)
        self.data, self.behaviour, self.requests = data, behaviour, list[dict[str, str]]()
        if tls is not None:
            self.socket = tls.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.server_address[1]}/blobs"
        self.stop = threading.Event()
        self.pace: str | None = None
        threading.Thread(target=self.serve_forever, args=(0.02,), daemon=True).start()

    @property
    def ranges(self) -> list[str]:
        return [r.get("range", "") for r in self.requests]

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass


class _MirrorHandler(BaseHTTPRequestHandler):
    server: Mirror
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def end_headers(self) -> None:
        # Said, or a client may send its next request on the connection this closes, and leave the mirror.
        self.send_header("Connection", "close")
        super().end_headers()

    def do_GET(self) -> None:
        mirror, data = self.server, self.server.data
        mirror.requests.append({k.lower(): v for k, v in self.headers.items()})
        how = mirror.behaviour
        if how == "forbidden once":
            how = 403 if len(mirror.requests) == 1 else "good"
        if how == "later once":
            how = 429 if len(mirror.requests) == 1 else "good"
        if how == "gone later":
            how = 404 if len(mirror.requests) > 1 else "good"
        self.close_connection = True
        if isinstance(how, int) or how == "redirect":
            self.send_response(302 if how == "redirect" else int(how))
            if how == "redirect":
                self.send_header("Location", mirror.url + "/elsewhere")
            if how == 429:
                self.send_header("Retry-After", "5")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        start, end = (int(x) for x in self.headers["Range"].removeprefix("bytes=").split("-"))
        body = bytearray(data[start : end + 1])
        if how == "lies" or (how == "lies late" and start <= 3 * SIZE <= end):
            body[0 if how == "lies" else 3 * SIZE - start] ^= 1
        if how == "whole":
            self.send_response(200)
            body = bytearray(data)
        else:
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
        self.send_header("Content-Length", str(len(body)))
        if mirror.pace:
            self.send_header("Lantern-Pace", mirror.pace)
        self.end_headers()
        if how == "cut":
            self.wfile.write(body[: 2 * SIZE + 7])
        elif how == "stalls":
            self.wfile.write(body[: 2 * SIZE + 7])
            self.wfile.flush()
            mirror.stop.wait(5)
        elif how == "drips":
            for i in range(len(body)):
                self.wfile.write(body[i : i + 1])
                if mirror.stop.wait(0.02):
                    return
        else:
            self.wfile.write(body)


class Setup:
    """A demo server of one file, the mirrors its grants name, and what each client sees."""

    def __init__(self, library: MemoryLibrary, app: App) -> None:
        self.library, self.app = library, app
        self.named: list[GrantSource] = []
        self.mirrors: list[Mirror] = []
        self.grants = 0
        self.url = ""
        self.seed = GRANT_SEED
        self.pace: Callable[[PaceQuery], Pace | None] = lambda _: None

    def ask_pace(self, query: PaceQuery) -> Pace | None:
        return self.pace(query)

    def name(self, query: SourceQuery) -> list[GrantSource]:
        self.grants += 1
        return self.named

    def mirror(self, behaviour: str | int, data: bytes = DATA, *, load: str | None = None, **options: Any) -> Mirror:
        made = Mirror(data, behaviour, options.get("tls"))
        self.mirrors.append(made)
        self.named.append(GrantSource(url=made.url, spki=options.get("spki"), load=load))
        return made


@pytest.fixture
def setup(monkeypatch: pytest.MonkeyPatch) -> Iterator[Setup]:
    pytest.importorskip("werkzeug")  # serve("flask") runs on it
    monkeypatch.setattr(reader, "RANGE", 4 * SIZE)
    monkeypatch.setattr(reader, "MEASURE", SIZE)
    # Chunks of 64 KiB, so that a small file has several.
    monkeypatch.setattr(chunks, "FIXED_SIZE", SIZE)
    monkeypatch.setattr("lantern.server.library._CUT", {})
    made = Setup(*_library())
    with serve("flask", make_lantern(made.library, sources=made.name, pace=made.ask_pace)) as url:
        made.url = url
        yield made
    for mirror in made.mirrors:
        mirror.stop.set()
        mirror.shutdown()
        mirror.server_close()


Download = Callable[..., Path]


@pytest.fixture(params=["sync", "async"])
def download(request: pytest.FixtureRequest, setup: Setup, tmp_path: Path) -> Download:
    """download_from() of either client, after its handshake."""

    def run(memory: MirrorMemory | None = None, **options: Any) -> Path:
        file, dest = options.pop("file", setup.app), tmp_path / "got.nsp"
        given: dict[str, Any] = {"platform": "switch", "token": DEMO_TOKEN, "key": DEMO_KEY, "mirror_memory": memory}
        waits: list[float] = options.pop("waits", [])
        given["on_pace"] = options.pop("on_pace", None)

        async def sleep(seconds: float) -> None:
            waits.append(seconds)

        given["sleep"] = waits.append if request.param == "sync" else sleep
        if request.param == "sync":
            with LanternClient(setup.url, **given) as c:
                c.handshake()
                return c.download_from(file, dest, **options)

        async def awaited() -> Path:
            async with AsyncLanternClient(setup.url, **given) as c:
                await c.handshake()
                return await c.download_from(file, dest, **options)

        pytest.importorskip("httpx")
        return asyncio.run(awaited())

    return run


def test_a_file_comes_from_the_first_source(setup: Setup, download: Download) -> None:
    """[L-19.7-7] [L-19.1-2] Read as ranges, with the grant and nothing else of the user or of the server."""
    first, second = setup.mirror("good"), setup.mirror("good")
    seen: list[tuple[int, int]] = []
    assert download(progress=lambda *p: seen.append(p)).read_bytes() == DATA
    assert first.ranges == ["bytes=0-262143", "bytes=262144-524287", f"bytes=524288-{len(DATA) - 1}"]
    assert second.requests == [] and setup.grants == 1 and seen[-1] == (len(DATA), len(DATA))
    for sent in first.requests:
        assert sent["lantern-grant"]
        assert set(sent) <= {"host", "user-agent", "accept", "accept-encoding", "connection", "range", "lantern-grant"}


@pytest.mark.parametrize(
    "how", ["lies", "lies late", 404, 429, 503, 500, "cut", "redirect", "whole", "gone later"], ids=str
)
def test_l_19_7_11_a_source_that_fails_is_left_for_the_next(how: str | int, setup: Setup, download: Download) -> None:
    """[L-19.7-8] [L-19.7-9] [L-19.7-11] Without an error, from the last chunk checked."""
    bad, good = setup.mirror(how), setup.mirror("good")
    assert download().read_bytes() == DATA
    assert len(bad.requests) == (2 if how == "gone later" else 1)
    start = {"lies late": 3 * SIZE, "cut": 2 * SIZE, "gone later": 4 * SIZE}.get(str(how), 0)
    assert good.ranges[0].startswith(f"bytes={start}-")


@pytest.mark.parametrize("how", ["lies", 404, "cut", 403], ids=str)
def test_l_19_7_11_the_server_is_the_last_source(how: str | int, setup: Setup, download: Download) -> None:
    """[L-19.7-3] [L-19.7-11]"""
    bad = [setup.mirror(how), setup.mirror(how)]
    assert download().read_bytes() == DATA
    assert all(1 <= len(b.requests) <= 2 for b in bad)


def test_a_mirror_that_says_later_is_asked_again_then(setup: Setup, download: Download) -> None:
    """Annex B.2: passed by for the time it says, the server serving meanwhile, then asked again."""
    mirror = setup.mirror("later once")
    now, heard = [0.0], list[Heard]()

    def on_pace(h: Heard) -> None:
        heard.append(h)
        now[0] += 3  # as long as each request takes

    assert download(MirrorMemory(lambda: now[0]), on_pace=on_pace).read_bytes() == DATA
    assert [h.source for h in heard] == ["server", "server", "mirror"]
    assert len(mirror.requests) == 2
    assert not any(h.wait for h in heard)  # the server served: nobody waited


@pytest.mark.parametrize("mirrored", [True, False])
def test_the_server_is_waited_for_when_it_says_later(setup: Setup, download: Download, mirrored: bool) -> None:
    """Annex B.2: from the last chunk checked, and its pace is told meanwhile."""
    if mirrored:
        setup.mirror(404)
    asked: list[PaceQuery] = []
    heard: list[Heard] = []
    waits: list[float] = []

    def pace(query: PaceQuery) -> Pace | None:
        asked.append(query)
        if len(asked) < 4:
            said = {"Retry-After": "2", "Lantern-Pace": Pace("busy").header()}
            raise ProblemError(429, "slow_down", headers=said)
        return Pace("cold")

    setup.pace = pace
    assert download(on_pace=heard.append, waits=waits).read_bytes() == DATA
    assert len(asked) == 4
    assert sum(waits) >= 6
    assert {h.pace for h in heard if h.wait} == {Pace("busy")}
    assert heard[-1] == Heard(setup.app.sha256, "server", Pace("cold"))


def test_l_6_7_6_a_mirror_knows_no_account(setup: Setup, download: Download) -> None:
    """[L-6.7-6]"""
    setup.mirror("good").pace = "limited;on=account;for=60"
    heard: list[Heard] = []
    download(on_pace=heard.append)
    assert {(h.source, h.pace) for h in heard} == {("mirror", Pace("limited", None, 60))}


def test_l_19_7_10_a_liar_is_left_for_an_hour_and_a_404_is_not(setup: Setup, download: Download) -> None:
    """[L-19.7-10] A mirror that lied is not asked for another file; one that did not hold the first may be."""
    liar, gone, good = setup.mirror("lies"), setup.mirror(404), setup.mirror("good")
    now = [0.0]
    memory = MirrorMemory(lambda: now[0])
    download(memory)
    download(memory)
    assert (len(liar.requests), len(gone.requests)) == (1, 2) and len(good.requests) == 6
    now[0] = 3601
    download(memory)
    assert len(liar.requests) == 2


def test_l_19_7_12_a_403_asks_for_another_grant_once(setup: Setup, download: Download) -> None:
    mirror = setup.mirror("forbidden once")
    assert download().read_bytes() == DATA
    assert setup.grants == 2 and mirror.ranges[:2] == ["bytes=0-262143"] * 2 and len(mirror.requests) == 4


def test_l_19_7_12_a_grant_about_to_expire_is_renewed(setup: Setup, download: Download) -> None:
    """[L-19.7-12] And the sources of the new answer are those followed."""
    first = setup.mirror("good")
    first.behaviour = "good"
    grants: list[Grant] = []

    memory = MirrorMemory()
    original = Route.needs_grant

    def due(route: Route) -> bool:
        if route.grant is not None and len(grants) == 0 and first.requests:
            grants.append(route.grant)
            setup.named.clear()
            setup.mirror("good")
            route.now = lambda: route._renew_at + 1
            found = original(route)
            route.now = time.time
            return found
        return original(route)

    patch = pytest.MonkeyPatch()
    patch.setattr(Route, "needs_grant", due)
    try:
        assert download(memory).read_bytes() == DATA
    finally:
        patch.undo()
    assert setup.grants == 2 and len(first.requests) == 1 and len(setup.mirrors[1].requests) == 2


@pytest.mark.parametrize("how", ["stalls", "drips"])
def test_a_source_that_stalls_or_drips_is_left(
    how: str, setup: Setup, download: Download, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[L-19.7-11] 10 seconds of silence, or of a rate not worth waiting for."""
    from lantern.client import aio, sync

    for module in (sync, aio, reader):
        monkeypatch.setattr(module, "SILENCE", 0.3)
    setup.mirror(how)
    good = setup.mirror("good")
    began = time.monotonic()
    assert download().read_bytes() == DATA
    assert time.monotonic() - began < 4
    assert good.ranges[0].startswith("bytes=131072-" if how == "stalls" else "bytes=0-")


def test_l_19_7_20_the_first_sources_are_measured_with_bytes_needed_anyway(
    setup: Setup, download: Download, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[L-19.7-20] Three at most, no byte read twice; what was learnt serves the next file of the hour."""
    monkeypatch.setattr(reader, "MEASURE_FROM", SIZE)
    mirrors = [setup.mirror("good") for _ in range(4)]
    memory = MirrorMemory()
    assert download(memory).read_bytes() == DATA
    assert [m.ranges[0] for m in mirrors[:3]] == ["bytes=0-65535", "bytes=65536-131071", "bytes=131072-196607"]
    assert mirrors[3].requests == []
    asked = [r.removeprefix("bytes=").split("-") for m in mirrors for r in m.ranges]
    assert sum(int(b) - int(a) + 1 for a, b in asked) == len(DATA)
    before = sum(len(m.requests) for m in mirrors)
    download(memory)
    assert sum(len(m.requests) for m in mirrors) - before == 3  # no measure again


def test_a_file_without_an_index_is_checked_at_its_end(setup: Setup, download: Download) -> None:
    """[L-19.7-9] What a liar gave is thrown away whole, and the file read again without it."""
    setup.app.chunks = None
    liar, good = setup.mirror("lies late"), setup.mirror("good")
    assert download().read_bytes() == DATA
    assert len(liar.requests) == 3 and good.ranges[0].startswith("bytes=0-")
    good.behaviour = "cut"
    assert download().read_bytes() == DATA


def test_what_was_checked_is_not_read_again(setup: Setup, download: Download, tmp_path: Path) -> None:
    good = setup.mirror("good")
    part = tmp_path / "got.nsp.part"
    part.write_bytes(DATA[: 5 * SIZE + 99])
    assert download().read_bytes() == DATA
    assert good.ranges[0].startswith(f"bytes={5 * SIZE}-") and not part.exists()


def test_the_server_says_the_last_word(setup: Setup, download: Download, tmp_path: Path) -> None:
    """Every source and the server failed: the server's answer, and the checked part kept for the next call."""
    cut = setup.mirror("cut")
    setup.library._files.clear()
    with pytest.raises(NotFound):
        download()
    assert (tmp_path / "got.nsp.part").read_bytes() == DATA[: 2 * SIZE] and len(cut.requests) == 1


def test_sources_can_be_left_out(setup: Setup, download: Download) -> None:
    mirror = setup.mirror("good")
    assert download(sources=False).read_bytes() == DATA
    assert mirror.requests == [] and setup.grants == 0


# Over HTTPS.


def _context(tmp_path: Path, name: str) -> tuple[ssl.SSLContext, str]:
    pytest.importorskip("cryptography")
    from hostile_server import make_certificate
    from lantern.spki import spki_sha256

    cert, key = (str(x) for x in make_certificate(name))
    (tmp_path / f"{name}.crt").write_text(cert, encoding="ascii")
    (tmp_path / f"{name}.key").write_text(key, encoding="ascii")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tmp_path / f"{name}.crt", tmp_path / f"{name}.key")
    return context, spki_sha256(cert)


def test_l_19_7_6_the_spki_stands_in_for_the_ca_store(setup: Setup, download: Download, tmp_path: Path) -> None:
    """[L-19.7-6] [L-19.7-18] Another key, or a certificate no CA vouches for: nothing is sent, nobody is asked."""
    context, spki = _context(tmp_path, "north")
    unvouched = setup.mirror("good", tls=context)
    impostor = setup.mirror("good", tls=context, spki=SPKI)
    right = setup.mirror("good", tls=context, spki=spki)
    assert download().read_bytes() == DATA
    assert unvouched.requests == [] and impostor.requests == [] and len(right.requests) == 3


# Installing as it reads.


def test_l_22_5_an_installer_takes_checked_chunks(setup: Setup) -> None:
    """[L-22.5-1] [L-22.5-2] [L-22.5-4] Whole chunks, each checked, a failed one from the next source."""
    setup.mirror("lies late")
    setup.mirror("cut")

    async def awaited() -> list[bytes]:
        async with AsyncLanternClient(setup.url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
            await c.handshake()
            return [body async for body in c.read_checked(setup.app)]

    with LanternClient(setup.url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        c.handshake()
        given = list(c.read_checked(setup.app))
        assert b"".join(given) == DATA and [len(b) for b in given] == [SIZE] * 10 + [123]
        setup.app.chunks = None
        with pytest.raises(chunks.UnusableIndex):
            next(c.read_checked(setup.app))
    setup.app.chunks = setup.library._cut(FileRef("", len(DATA), setup.app.sha256, data=DATA))
    pytest.importorskip("httpx")
    assert b"".join(asyncio.run(awaited())) == DATA


def test_l_22_5_3_an_index_that_is_not_the_files_is_found_at_the_end(setup: Setup, download: Download) -> None:
    """[L-22.5-3] Every chunk matched: the server's fault, said at the end; a download then reads it whole."""
    other = DATA[:-1] + bytes([DATA[-1] ^ 1])
    doc, _ = chunks.build_index(other, SIZE, chunks.FIXED)
    from lantern.canonical import canonical

    raw = canonical({**doc, "sha256": setup.app.sha256})
    assert setup.app.chunks is not None
    setup.library._indexes[setup.app.sha256] = raw
    setup.app.chunks.size, setup.app.chunks.sha256 = len(raw), hashlib.sha256(raw).hexdigest()
    setup.mirror("good", other)
    with LanternClient(setup.url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        c.handshake()
        read, got = c.read_checked(setup.app), b""
        while len(got) < len(other):
            got += next(read)
        with pytest.raises(IntegrityError):
            next(read)
        assert got == other
    assert download().read_bytes() == DATA


def test_a_slow_source_is_changed_once_a_minute() -> None:
    """[L-19.7-22] Half the rate it had for 10 seconds; not again before a minute."""
    now = [0.0]
    memory = MirrorMemory(lambda: now[0])
    app = _library(blob("slow", 2_000_000))[1]
    exp = int(time.time()) + 600
    grant = Grant(
        schema=1,
        sha256=app.sha256,
        size=app.size,
        grant=make_grant(GRANT_SEED, UID, app.sha256, app.size, exp),
        expires="",
        sources=[GrantSource(url=f"https://m{i}.example.org/f") for i in range(3)],
    )
    route = Route(app, memory=memory, now=time.time, grant=grant)
    for i in range(3):
        memory.measured(f"https://m{i}.example.org/f", 200_000)
    read = FileReader(app, None, route)

    def slowly() -> str:
        source = read.next().source
        for _ in range(3):
            now[0] += 6
            read.feed(b"x" * 300_000)  # 50 KB/s: above the floor, under half of what it gave
            read.mark()
        return source.url

    with pytest.raises(TransportError) as slow:
        slowly()
    read.failed(slow.value)
    assert read.next().source.url == "https://m1.example.org/f"
    read.hasher = type(read.hasher)()
    assert slowly() == "https://m1.example.org/f"  # still within the minute
