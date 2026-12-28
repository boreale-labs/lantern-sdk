"""A file while its server is away (SPEC.md § 27.4 to § 27.6): both clients, against the peers of this library over TLS
and against holders that steal, relay, lie, redirect or stop."""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import json
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from email.utils import formatdate
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("flask")
pytest.importorskip("httpx")
pytest.importorskip("cryptography")

from demo import GRANT_SEED, UID, build_library, serve
from hostile_server import make_certificate
from lantern import offline
from lantern.client import AsyncLanternClient, LanternClient, StdlibTransport, aio, nearby, reader, sync
from lantern.client.httpx_transport import AsyncHttpxTransport
from lantern.client.transport import AsyncResponse, Request, Response
from lantern.discovery import FoundPeer
from lantern.errors import AccountFrozen, LanternError, ProblemError, TransportError, Unauthorized
from lantern.http import Headers
from lantern.models import App, QueuePlace
from lantern.offline import CardPayload, Holder, KeptPermit, OfflineSource, erases, make_card
from lantern.peer import OfflineLink, Peer
from lantern.server import LineCaller, LineFile
from lantern.server.files import FileRef
from lantern.signatures import DeviceKey, NonceCache
from lantern.spki import spki_sha256
from test_offline import DAY, PUBLIC, Shelf

#: What a transport says in place of the server: a status and a code; None: nobody answers.
Said = tuple[int, str] | None
ONLINE: Any = object()
KINDS = ("sync", "async")


class Line:
    """The line to the server, which a test cuts; and what went over it."""

    def __init__(self) -> None:
        self.said: Any = ONLINE
        self.asked: list[str] = []

    def answer(self, request: Request) -> tuple[int, Headers, bytes] | None:
        self.asked.append(request.url)
        if self.said is ONLINE:
            return None
        if self.said is None:
            raise TransportError("the server is unplugged")
        status, code = self.said
        doc = {"schema": 1, "type": "about:blank", "title": code, "status": status, "code": code}
        headers = {"Content-Type": "application/problem+json", "Date": formatdate(usegmt=True)}
        return status, Headers(headers), json.dumps(doc).encode()


class Cut(StdlibTransport):
    def __init__(self, line: Line) -> None:
        super().__init__()
        self.line = line

    def send(self, request: Request, *, timeout: float) -> Response:
        said = self.line.answer(request)
        return super().send(request, timeout=timeout) if said is None else Response(*said[:2], iter([said[2]]))


class AsyncCut(AsyncHttpxTransport):
    def __init__(self, line: Line) -> None:
        super().__init__()
        self.line = line

    async def send(self, request: Request, *, timeout: float) -> AsyncResponse:
        said = self.line.answer(request)
        if said is None:
            return await super().send(request, timeout=timeout)

        async def body() -> Any:
            yield said[2]

        return AsyncResponse(said[0], said[1], body())


@dataclass
class Certificate:
    context: ssl.SSLContext
    spki: str
    path: Path


def certificate(folder: Path, name: str) -> Certificate:
    cert, key = make_certificate(name)
    (folder / f"{name}.crt").write_text(cert, encoding="ascii")
    (folder / f"{name}.key").write_text(key, encoding="ascii")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(folder / f"{name}.crt", folder / f"{name}.key")
    return Certificate(context, spki_sha256(cert), folder / f"{name}.crt")


class World:
    """A server whose line is cut at will, `lea`'s console that downloads, and the holders around it."""

    def __init__(self, url: str, shelf: Shelf, folder: Path) -> None:
        self.url, self.shelf, self.folder = url, shelf, folder
        self.line = Line()
        self.stops: list[Callable[[], None]] = []
        with self.client() as c:
            apps = [a for a in c.iter_apps() if a.chunks is not None and a.size > 100_000]
            self.app: App = apps[0]
            self.plain: App = next(a for a in c.iter_apps() if a.chunks is None and a.size > 3000)
            kept = c.permit()
            assert c.permit(kept) is kept and kept is not None  # once a day at most
            self.kept = kept
            assert self.app.chunks is not None
            self.index = c.fetch(self.app.chunks.url, sha256=self.app.chunks.sha256, size=self.app.chunks.size)
        library = shelf.library
        self.files: dict[str, FileRef] = {}
        for a in (self.app, self.plain):
            ref = library.file(a.file.rsplit("/", 1)[1])
            assert ref is not None
            self.files[a.sha256] = ref
        self.bodies = {
            sha: f.data if f.data is not None else Path(f.path).read_bytes() for sha, f in self.files.items()
        }
        assert all(hashlib.sha256(body).hexdigest() == sha for sha, body in self.bodies.items())

    def client(self, who: str = "salon", **options: Any) -> LanternClient:
        token, key = self.shelf.who[who]
        return LanternClient(self.url, token=token, key=key, transport=Cut(self.line), **options)

    def withdrawn(self, who: str = "attic") -> offline.Asked:
        """What the server says to a holder, over a line of the holder's own."""
        token, key = self.shelf.who[who]
        with LanternClient(self.url, token=token, key=key) as c:
            return c.ask_withdrawn()

    def peer(
        self, name: str = "north", ask: Callable[[], offline.Asked] | None = None, card: Any = None, **options: Any
    ) -> tuple[Peer, OfflineSource]:
        """A holder of this library, over TLS, and what a permit says of it."""
        cert = certificate(self.folder, name)
        given = {k: options.pop(k) for k in ("account", "clock", "kept") if k in options}
        holder = Holder(UID, PUBLIC, ask or self.withdrawn, spki=cert.spki, **given)
        options.setdefault("files", self.files)
        options.setdefault("indexes", {self.app.sha256: self.index})
        options.setdefault("rate", (1000, 1.0))
        peer = Peer(
            ("127.0.0.1", 0),
            options.pop("files"),
            {},
            tls=cert.context,
            spki=cert.spki,
            holder=holder,
            card=card,
            **options,
        )
        threading.Thread(target=peer.serve_forever, args=(0.02,), daemon=True).start()
        self.stops += [peer.shutdown, peer.server_close]
        return peer, OfflineSource(f"https://127.0.0.1:{peer.port}/lantern", cert.spki)

    def server(self, handler: type[BaseHTTPRequestHandler], name: str = "liar") -> OfflineSource:
        """A holder that a test writes."""
        cert = certificate(self.folder, name)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        server.socket = cert.context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        self.stops += [server.shutdown, server.server_close]
        return OfflineSource(f"https://127.0.0.1:{server.server_address[1]}/lantern", cert.spki)

    def get(self, kind: str, *mirrors: OfflineSource, app: App | None = None, peers: Any = (), **options: Any) -> bytes:
        """The file, by one client or the other, on the permit kept with these mirrors."""
        app, who = app or self.app, options.pop("who", "salon")
        kept: KeptPermit | None = options.pop("kept", self.kept)
        kept = replace(kept, mirrors=mirrors) if kept is not None else None
        dest = self.folder / f"got-{time.monotonic_ns()}"
        if kind == "sync":
            with self.client(who, **options) as c:
                return c.download_without_server(app, dest, kept, peers=peers).read_bytes()
        token, key = self.shelf.who[who]

        async def run() -> bytes:
            async with AsyncLanternClient(
                self.url, token=token, key=key, transport=AsyncCut(self.line), **options
            ) as c:
                path = await c.download_without_server(app, dest, kept, peers=peers)
            return path.read_bytes()

        return asyncio.run(run())

    def right(self, body: bytes, app: App | None = None) -> bool:
        return hashlib.sha256(body).hexdigest() == (app or self.app).sha256


@pytest.fixture(scope="module")
def served() -> Iterator[tuple[str, Shelf]]:
    shelf = Shelf(library=build_library(delta=True))
    with serve("flask", shelf.app) as url:
        yield url, shelf


@pytest.fixture
def world(served: tuple[str, Shelf], tmp_path: Path) -> Iterator[World]:
    out = World(*served, tmp_path)
    try:
        yield out
    finally:
        for stop in out.stops:
            stop()


# What a client keeps.


def test_what_is_kept_is_read_back_whole(world: World) -> None:
    """L-27.2-2, § 27.6: with the catalogue, checked again."""
    kept, doc = world.kept, world.kept.to_json()
    assert KeptPermit.from_json(json.loads(json.dumps(doc))) == kept
    assert kept.lists(world.app.sha256) and not kept.lists("0" * 64)
    files = [*kept.files]
    for changed in (
        {"files": files[1:]},
        {"uid": "x"},
        {"key": "x"},
        {"permit": "a.b"},
        {"schema": 2},
        {"files": None},
    ):
        assert KeptPermit.from_json({**doc, **changed}) is None


def test_a_permit_is_asked_for_once_a_day_and_its_list_when_it_changed(world: World) -> None:
    with world.client() as c:
        kept = c.permit(world.kept)
        assert kept is world.kept and not any("/v1/offline" in u for u in world.line.asked[-1:])
        yesterday = replace(world.kept, asked=world.kept.asked - DAY - 1)
        world.line.asked.clear()
        again = c.permit(yesterday)
        assert again is not None and again.asked > yesterday.asked and again.files == kept.files
        assert not any("/offline/files/" in u for u in world.line.asked)  # the list has the same root


@pytest.mark.parametrize("kind", KINDS)
def test_a_server_without_permits_and_one_that_says_no(kind: str, world: World) -> None:
    """L-27.6-2: whether to erase what is kept."""

    def permit(who: str = "salon") -> KeptPermit | None:
        token, key = world.shelf.who[who]
        if kind == "sync":
            with world.client(who) as c:
                return c.permit()

        async def run() -> KeptPermit | None:
            async with AsyncLanternClient(world.url, token=token, key=key, transport=AsyncCut(world.line)) as c:
                return await c.permit()

        return asyncio.run(run())

    found = permit()
    assert found is not None and found.root == world.kept.root
    world.shelf.settings.on = False
    try:
        assert permit() is None
    finally:
        world.shelf.settings.on = True
    for said, gone in (((401, "unauthorized"), True), ((403, "account_frozen"), True), ((503, "maintenance"), False)):
        world.line.said = said
        with pytest.raises(ProblemError) as e:
            permit()
        assert erases(e.value) is gone
    assert not erases(TransportError("x"))


# The server first, then the holders.


@pytest.mark.parametrize("kind", KINDS)
def test_the_server_is_asked_first(kind: str, world: World) -> None:
    """L-27.6-1: a mirror is not asked while it answers, nor when what it answers is a refusal."""
    peer, north = world.peer()
    assert world.right(world.get(kind, north)) and peer.served == 0
    for said, error in (((404, "not_found"), ProblemError), ((401, "unauthorized"), Unauthorized)):
        world.line.said = said
        with pytest.raises(error):
            world.get(kind, north)
    world.line.said = (403, "account_frozen")
    with pytest.raises(AccountFrozen) as e:
        world.get(kind, north)
    assert erases(e.value) and peer.served == 0


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("said", [None, (500, "internal"), (503, "unavailable"), (503, "maintenance")])
def test_a_mirror_gives_the_file_while_the_server_is_away(kind: str, said: Said, world: World) -> None:
    """L-27.6-1, L-27.6-3, L-27.6-4, L-27.6-8: whole, and by its chunks."""
    _, north = world.peer()
    world.line.said = said
    for app in (world.app, world.plain):
        assert world.right(world.get(kind, north, app=app), app)


class Full:
    """The server's line (§ 25): `looks` looks at one's place, then the turn, or the end of the server."""

    def __init__(self, line: Line, then: Said | object) -> None:
        self.line, self.then, self.looks, self.left = line, then, 0, False

    def place(self, caller: LineCaller, file: LineFile) -> QueuePlace | None:
        return QueuePlace(state="waiting", position=1, retry=1) if self.looks < 2 else None

    def look(self, caller: LineCaller) -> QueuePlace:
        self.looks += 1
        if self.looks == 2:
            self.line.said = self.then
        return QueuePlace(state="waiting", position=1, retry=1) if self.looks < 2 else QueuePlace(state="turn")

    def leave(self, caller: LineCaller) -> None:
        self.left = True

    def use_pass(self, caller: LineCaller) -> QueuePlace | None:
        return None


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("then", [ONLINE, None, (503, "maintenance")], ids=["its turn", "gone", "maintenance"])
def test_a_server_that_has_the_file_wait_is_not_away(
    kind: str, then: Said | object, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """L-27.6-1, L-25.5-1: its line is waited in, and a permit is used only once it no longer answers."""
    _, north = world.peer()
    full = Full(world.line, then)
    monkeypatch.setattr(world.shelf.app, "queue", full)
    told: list[QueuePlace] = []

    def place(at: QueuePlace) -> bool:
        told.append(at)
        return True

    assert world.right(world.get(kind, north, on_queue=place, on_maintenance=lambda m: True))
    assert told and full.looks == 2 and world.line.said is then
    if then is ONLINE:
        assert "/files/" in world.line.asked[-1]  # the server gave it


@pytest.mark.parametrize("kind", KINDS)
def test_without_a_holder_the_servers_own_error_is_raised(kind: str, world: World) -> None:
    _, north = world.peer()
    world.line.said = None
    for kept in (None, replace(world.kept, exp=int(time.time()) - 1)):
        with pytest.raises(TransportError, match="unplugged"):
            world.get(kind, north, kept=kept)
    with pytest.raises(TransportError, match="unplugged"):
        world.get(kind)
    peer, south = world.peer("south", files={})
    with pytest.raises(TransportError, match="unplugged"):  # it holds nothing: 404
        world.get(kind, south)
    assert peer.served == 0


def test_the_server_goes_on_once_it_is_back(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """§ 27.6: tried again after a minute, no sooner."""
    now, step, got = [0.0], [1.0], [0]
    monkeypatch.setattr(reader, "RANGE", 16384)
    _, north = world.peer()

    def progress(done: int, _size: int) -> None:
        got[0], now[0], world.line.said = done, now[0] + step[0], ONLINE

    for step[0], back in ((61.0, True), (0.001, False)):
        now[0], got[0], world.line.said = 0.0, 0, None
        world.line.asked.clear()
        with world.client(mirror_memory=reader.MirrorMemory(clock=lambda: now[0])) as c:
            kept = replace(world.kept, mirrors=(north,))
            path = c.download_without_server(world.app, world.folder / f"back-{back}", kept, progress=progress)
        assert world.right(path.read_bytes()) and got[0] == world.app.size
        assert any(u.endswith(world.app.file) for u in world.line.asked) is back


@pytest.mark.parametrize("kind", KINDS)
def test_a_drifted_clock(kind: str, world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """L-27.6-5: a client signs once more with the holder's time; and then with it at once."""
    asked: list[int] = []

    def late() -> float:
        return time.time() + 5000

    peer, north = world.peer(clock=late)
    answer = peer.answer

    def counted(request: Any) -> Any:
        asked.append(1)
        return answer(request)

    monkeypatch.setattr(peer, "answer", counted)
    world.line.said = None
    assert world.right(world.get(kind, north, app=world.plain), world.plain)
    assert len(asked) == 2
    asked.clear()
    assert world.right(world.get(kind, north))
    assert len(asked) == 3  # the index twice, then the file


# A console nearby.


def found(peer: Peer, spki: str | None = None) -> FoundPeer:
    return FoundPeer("127.0.0.1", peer.port, "/lantern", True, peer.uid, "Attic", 2, (UID,), spki)


@pytest.mark.parametrize("kind", KINDS)
def test_a_console_that_its_server_vouches_for(kind: str, world: World) -> None:
    """L-27.5-7: no question, and no pin kept or changed (§ 19.6)."""
    cards: list[str] = []
    peer, about = world.peer("attic", card=lambda: cards[0])
    token, key = world.shelf.who["attic"]
    with LanternClient(world.url, token=token, key=key) as c:
        cards.append(c.share_card(peer.uid, str(about.spki)))
        world.line.said = None
        asked: list[Any] = []

        def chooser(question: Any) -> Any:
            asked.append(question)
            return "refuse"

        assert world.right(world.get(kind, peers=[found(peer)], peer_chooser=chooser))
        # What discovery announces is not what decides (L-27.6-8)
        assert world.right(world.get(kind, peers=[found(peer, "0" * 64)], peer_chooser=chooser))
        assert not asked and peer.served + peer.active == 0  # 206 answers: read by ranges
        c.drop_card()


@pytest.mark.parametrize("kind", KINDS)
def test_two_consoles_without_the_file_hide_none_that_has_it(kind: str, world: World) -> None:
    """L-19.5-2: two at once, not two in all."""
    now, cards, peers = int(time.time()), [""] * 3, []
    for i, name in enumerate(("north", "south", "attic")):
        held: dict[str, Any] = {} if name == "attic" else {"files": {}, "indexes": {}}
        peer, about = world.peer(name, card=partial(cards.__getitem__, i), **held)
        cards[i] = make_card(
            GRANT_SEED, CardPayload(exp=now + DAY, iat=now, peer=peer.uid, spki=str(about.spki), uid=UID)
        )
        peers.append(found(peer))
    world.line.said = None
    assert world.right(world.get(kind, app=replace(world.app, chunks=None), peers=peers))


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("wrong", ["none", "another peer", "another certificate", "ended", "another server", "forged"])
def test_a_console_that_nobody_vouches_for_gets_no_permit(kind: str, wrong: str, world: World) -> None:
    """L-27.5-7, L-27.5-8: with a card that is missing, copied from another console, past its end or forged."""
    now, cards = int(time.time()), [""]
    peer, about = world.peer("attic", card=lambda: cards[0] or None)
    good = CardPayload(exp=now + DAY, iat=now, peer=peer.uid, spki=str(about.spki), uid=UID)
    other = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23"
    if wrong != "none":
        cards[0] = {
            "another peer": make_card(GRANT_SEED, replace(good, peer=other)),
            "another certificate": make_card(GRANT_SEED, replace(good, spki="77" * 32)),
            "ended": make_card(GRANT_SEED, replace(good, exp=now - 1)),
            "another server": make_card(GRANT_SEED, replace(good, uid=other)),
            "forged": make_card(b"\x07" * 32, good),
        }[wrong]
    seen: list[str] = []
    answer = peer.answer

    def watched(request: Any) -> Any:
        seen.append(request.path)
        assert request.header("Lantern-Permit") is None
        return answer(request)

    peer.answer = watched  # type: ignore[method-assign]
    world.line.said = None
    with pytest.raises(TransportError, match="unplugged"):
        world.get(kind, peers=[found(peer)])
    assert seen == [f"/lantern/v1/offline/cards/{UID}"]


def test_a_console_over_plain_http_is_not_even_asked(world: World) -> None:
    """L-27.5-7"""
    peer, _ = world.peer("attic")
    world.line.said = None
    with pytest.raises(TransportError, match="unplugged"):
        world.get("sync", peers=[replace(found(peer), tls=False)])


# A holder, and hostile requests.


class Thief:
    """Asks a holder with what it took from others."""

    def __init__(self, world: World, about: OfflineSource) -> None:
        self.world, self.about = world, about
        self.context = ssl.create_default_context(cafile=None)
        self.context.check_hostname, self.context.verify_mode = False, ssl.CERT_NONE

    def headers(self, sha: str | None = None, key: DeviceKey | None = None, **more: Any) -> dict[str, str]:
        sha = sha or self.world.app.sha256
        uri = f"{self.about.url}/v1/blobs/sha256/{sha}"
        return self.world.kept.headers(
            key or self.world.shelf.key("salon"), more.pop("lists", sha), "GET", uri, self.about.spki, **more
        )

    def ask(self, headers: dict[str, str], sha: str | None = None, method: str = "GET") -> tuple[int, Headers, bytes]:
        url = f"{self.about.url}/v1/blobs/sha256/{sha or self.world.app.sha256}"
        with StdlibTransport(verify=False).send(Request(method, url, Headers(headers)), timeout=10) as r:
            return r.status, r.headers, r.read(1 << 24)


def test_what_is_stolen_copied_or_changed_opens_nothing(world: World) -> None:
    """L-27.4-1 to L-27.4-4, L-27.4-8, L-27.4-11: each the same answer, whether the holder has the file or not."""
    peer, about = world.peer()
    thief = Thief(world, about)
    good = thief.headers()
    assert thief.ask(good)[0] == 200
    app, other = world.app.sha256, next(f for f in world.kept.files if f not in world.files)
    payload, signature = world.kept.permit.split(".")
    now = int(time.time())
    tries: dict[str, tuple[dict[str, str], str]] = {
        "replayed": (good, app),
        "copied, signed by another device": (thief.headers(key=world.shelf.key("attic")), app),
        "signed an hour ago": (thief.headers(created=now - 3600), app),
        "signed for later": (thief.headers(created=now + 3600), app),
        "another file's proof": (thief.headers(lists=other), app),
        "a file that is not listed": ({**thief.headers(lists=app)}, "0" * 64),
        "altered": ({**thief.headers(), "Lantern-Permit": payload[:-1] + "A." + signature}, app),
        "unsigned": ({k: v for k, v in thief.headers().items() if not k.startswith("Signature")}, app),
        "a proof changed after": ({**thief.headers(), "Lantern-Proof": "0;path=::"}, app),
        "another holder's": (
            world.kept.headers(world.shelf.key("salon"), app, "GET", f"{about.url}/v1/blobs/sha256/{app}", "0" * 64),
            app,
        ),
        "no holder named": (
            world.kept.headers(world.shelf.key("salon"), app, "GET", f"{about.url}/v1/blobs/sha256/{app}", None),
            app,
        ),
        "another address": (
            world.kept.headers(
                world.shelf.key("salon"), app, "GET", f"https://north.example.org/v1/blobs/sha256/{app}", about.spki
            ),
            app,
        ),
        "nothing": ({}, app),
    }
    bodies = set()
    for what, (headers, sha) in tries.items():
        status, said, body = thief.ask(headers, sha)
        assert status == 403 and json.loads(body)["code"] == "forbidden", what
        assert "WWW-Authenticate" not in said, what
        if headers:
            bodies.add(body)
    assert len(bodies) == 1  # nothing says which check failed
    status, _, body = thief.ask(thief.headers(other), other)
    assert status == 404 and json.loads(body)["code"] == "not_found"  # once they all passed
    assert thief.ask(thief.headers(), method="POST")[0] in (405, 501)
    assert peer.served == 1


def test_a_permit_that_ended_and_one_of_another_account(world: World) -> None:
    """L-27.4-2, L-27.5-6: a holder's late clock is set right by what its server last said."""
    ended = world.kept.exp + 10
    _, late = world.peer("late", ask=lambda: (*world.withdrawn()[:2], float(ended)), clock=lambda: 1000.0)
    thief = Thief(world, late)
    assert thief.ask(thief.headers(created=ended))[0] == 403
    peer, own = world.peer("own", account=world.kept.account)
    thief = Thief(world, own)
    assert thief.ask(thief.headers())[0] == 200
    _, others = world.peer("others", account="a_another-account")
    thief = Thief(world, others)
    assert thief.ask(thief.headers())[0] == 403 and peer.served == 1


def test_a_holder_answers_429_to_a_device_that_floods_it(world: World) -> None:
    peer, about = world.peer()
    assert peer.holder is not None
    peer.holder._nonces = NonceCache(600, limit=1)
    thief = Thief(world, about)
    assert [thief.ask(thief.headers())[0] for _ in range(2)] == [200, 429]


def test_plain_http(world: World) -> None:
    """L-27.4-9: on this device alone; the address it comes from says so, not the Host it names."""
    holder = Holder(UID, PUBLIC, world.withdrawn)
    peer = Peer(("127.0.0.1", 0), world.files, {}, holder=holder)
    world.stops.append(peer.server_close)
    from lantern.server.http import ProblemError as Refused
    from lantern.server.http import ServerRequest

    def ask(remote: str, host: str = "localhost:47116", presented: str | None = None, scheme: str = "http") -> int:
        path = f"/lantern/v1/blobs/sha256/{world.app.sha256}"
        headers = world.kept.headers(
            world.shelf.key("salon"), world.app.sha256, "GET", f"{scheme}://{host}{path}", presented
        )
        request = ServerRequest("GET", path, {}, Headers({"Host": host, **headers}), target=path, remote=remote)
        try:
            response = peer.answer(replace(request, scheme="http"))
        except Refused as e:
            return e.status
        response.iter_body().close()
        response.release()  # type: ignore[attr-defined]
        return response.status

    assert ask("127.0.0.1") == 200
    assert ask("192.168.1.20") == 403
    # A proxy on this device holds the certificate of that name
    assert ask("127.0.0.1", "north.example.org", "4a" * 32, "https") == 403
    holder.hosts = frozenset({"north.example.org"})
    assert ask("127.0.0.1", "north.example.org", "4a" * 32, "https") == 200
    assert ask("192.168.1.20", "north.example.org", "4a" * 32, "https") == 403


def test_a_request_signed_for_no_certificate(world: World) -> None:
    """L-27.4-11: `none` says nothing of the holder it was made for: enough in clear, on this device, alone."""
    holder = Holder(UID, PUBLIC, world.withdrawn, hosts=("north.example.org",))

    def why(origin: str) -> str | None:
        uri = f"{origin}/lantern/v1/blobs/sha256/{world.app.sha256}"
        headers = world.kept.headers(world.shelf.key("salon"), world.app.sha256, "GET", uri, None)
        return holder.why_not("GET", uri, Headers(headers), world.app.sha256)

    assert why("https://evil.example.org") == "holder"
    assert why("https://north.example.org") is None
    assert why("http://127.0.0.1:47116") is None


def test_the_time_of_any_answer_counts(world: World) -> None:
    """L-27.4-2: a holder whose clock is late takes no permit that ended, though its server only says 503."""
    now, answers = [0.0], [world.withdrawn()]
    holder = Holder(UID, PUBLIC, lambda: answers[0], hosts=("north.example.org",), elapsed=lambda: now[0])
    assert holder.follow()
    later = int(time.time()) + 30 * DAY
    answers[0], now[0] = (503, None, float(later)), 61.0
    assert holder.follow()
    assert holder.now() == later


def test_a_chunk_index_takes_a_slot(world: World) -> None:
    """L-19.4-4: a client that reads one slowly holds as much as one that reads a file."""
    peer, about = world.peer("north", slots=1)
    path = f"/lantern/v1/chunks/sha256/{world.app.sha256}"
    host = f"127.0.0.1:{peer.port}"
    from lantern.server.http import ProblemError as Refused
    from lantern.server.http import ServerRequest

    def ask(method: str = "GET") -> Any:
        signed = world.kept.headers(
            world.shelf.key("salon"), world.app.sha256, method, f"https://{host}{path}", about.spki
        )
        headers = Headers({"Host": host, **signed})
        return peer.answer(ServerRequest(method, path, {}, headers, target=path, remote="127.0.0.1", scheme="https"))

    first = ask()
    assert peer.active == 1
    with pytest.raises(Refused) as refused:
        ask()
    assert refused.value.status == 429
    first.release()
    ask("HEAD")
    assert peer.active == 0


def test_what_the_server_withdraws(world: World) -> None:
    """L-27.4-5, L-27.4-6: within a minute at a holder that reaches it; not at one that does not; and an older list, or
    a forged one, takes nothing back."""
    shelf = world.shelf
    shelf.pair("lea", "lent")
    with world.client("lent") as c:
        kept = c.permit()
    assert kept is not None
    now = [0.0]
    answers: list[Any] = [None]

    def ask() -> offline.Asked:
        answer: offline.Asked = answers[0]() if callable(answers[0]) else answers[0]
        return answer

    first = world.withdrawn()
    answers[0] = first
    cert = "4a" * 32
    holder = Holder(UID, PUBLIC, ask, spki=cert, elapsed=lambda: now[0])

    def may() -> bool:
        uri = f"https://north.example.org/lantern/v1/blobs/sha256/{world.app.sha256}"
        headers = kept.headers(shelf.key("lent"), world.app.sha256, "GET", uri, cert)
        return holder.why_not("GET", uri, Headers(headers), world.app.sha256) is None

    assert may()
    shelf.accounts.revoke(shelf.ids["lent"])
    answers[0] = world.withdrawn
    assert may()  # asked less than a minute ago
    now[0] = 61.0
    assert not may()
    answers[0], now[0] = first, 200.0  # an older list, played again
    assert not may()
    for status in (401, 403, 404):
        answers[0], now[0] = (status, None, None), now[0] + 100
        assert not holder.follow()
        answers[0], now[0] = (None, None, None), now[0] + 100
        assert not holder.follow()  # away since: a refusal holds
        answers[0], now[0] = first, now[0] + 100
        assert holder.follow()
    forged = offline.make_withdrawn(b"\x07" * 32, UID, offline.Withdrawn(int(time.time()) + 100))
    answers[0], now[0] = (200, forged, None), now[0] + 100
    assert not holder.follow()


# Holders that lie.


@pytest.mark.parametrize("kind", KINDS)
def test_a_holder_whose_certificate_is_not_the_one_named(kind: str, world: World) -> None:
    """L-27.6-3: nothing is sent to it; the next one serves."""
    peer, wrong = world.peer("impostor")
    seen: list[Any] = []
    peer.answer = seen.append  # type: ignore[method-assign,assignment]
    _, north = world.peer()
    world.line.said = None
    unknown = OfflineSource(wrong.url)  # nor to one that no CA vouches for
    assert world.right(world.get(kind, replace_spki(wrong, "0" * 64), unknown, north))
    assert not seen


def replace_spki(source: OfflineSource, spki: str) -> OfflineSource:
    return OfflineSource(source.url, spki)


@pytest.mark.parametrize("kind", KINDS)
def test_a_mirror_that_a_ca_vouches_for(kind: str, world: World) -> None:
    _, north = world.peer()
    trusted = ssl.create_default_context(cafile=str(world.folder / "north.crt"))
    world.line.said = None
    assert world.right(world.get(kind, OfflineSource(north.url), holder_context=trusted))


def liar(world: World, how: str, seen: list[dict[str, str]], other: str = "") -> type[BaseHTTPRequestHandler]:
    class Liar(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def date_time_string(self, timestamp: float | None = None) -> str:
            return formatdate(time.time() + (9999 * len(seen) if how == "clock" else 0), usegmt=True)

        def do_GET(self) -> None:
            seen.append(dict(self.headers.items()))
            sha = self.path.rsplit("/", 1)[1]
            body = world.bodies.get(sha, b"") if "/blobs/" in self.path else world.index
            start, end = 0, len(body) - 1
            if (asked := self.headers.get("Range")) is not None:
                start, end = (int(x) for x in asked.removeprefix("bytes=").split("-"))
            part = body[start : end + 1]
            status, headers = (206 if asked else 200), {"Content-Range": f"bytes {start}-{end}/{len(body)}"}
            if how == "bytes":
                part = bytes(b ^ 1 for b in part)
            elif how == "size":
                headers["Content-Range"] = f"bytes {start}-{end}/{len(body) + 1}"
            elif how == "redirect":
                status, part, headers = 302, b"", {"Location": other}
            elif how == "unauthorized":
                status, part = 401, b"{}"
            elif how == "stops":
                self.send_response(status)
                self.send_header("Content-Range", headers["Content-Range"])
                self.send_header("Content-Length", str(len(part)))
                self.end_headers()
                self.wfile.write(part[: len(part) // 2])
                self.close_connection = True
                return
            elif how == "clock":
                status, part = 403, b"{}"
                headers = {}
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(part)))
            self.end_headers()
            self.wfile.write(part)

    return Liar


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("how", ["bytes", "size", "redirect", "unauthorized", "stops", "clock"])
@pytest.mark.parametrize("which", ["app", "plain"])
def test_a_holder_that_lies_is_left_for_the_next(kind: str, how: str, which: str, world: World) -> None:
    """L-27.6-3, L-27.6-4, L-27.6-5, L-27.6-7:
    and what it is sent names nothing of the user, the device or the server."""
    seen: list[dict[str, str]] = []
    peer, north = world.peer()
    bad = world.server(liar(world, how, seen, f"{north.url}/v1/blobs/sha256/{world.app.sha256}"))
    world.line.said = None
    app: App = getattr(world, which)
    assert world.right(world.get(kind, bad, north, app=app), app)
    assert seen and peer.holder is not None
    allowed = {"host", "user-agent", "accept", "accept-encoding", "connection", "range", "signature", "signature-input"}
    for headers in seen:
        assert {h.lower() for h in headers} <= allowed | set(offline.NAMED)
    if how == "clock":  # signed once more, never a third time for one question
        assert len(seen) == 2
    if how == "redirect":
        with pytest.raises(TransportError, match="unplugged"):  # which is not followed
            world.get(kind, bad, app=app)


def dripper(world: World, what: str, seen: list[str]) -> type[BaseHTTPRequestHandler]:
    """A holder that sends `what` a byte at a time, never silent for long: "chunks", "blobs" or "cards"."""

    class Dripper(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            kind = self.path.split("/v1/")[1].split("/")[0]
            kind = "cards" if kind == "offline" else kind
            seen.append(kind)
            sha = self.path.rsplit("/", 1)[1]
            body = {"chunks": world.index, "cards": b"{" + b" " * 999}.get(kind) or world.bodies[sha]
            start, end = 0, len(body) - 1
            if (asked := self.headers.get("Range")) is not None:
                start, end = (int(x) for x in asked.removeprefix("bytes=").split("-"))
            self.send_response(206 if asked else 200)
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(body)}")
            self.send_header("Content-Length", str(end - start + 1))
            self.end_headers()
            part = body[start : end + 1]
            if kind != what:
                self.wfile.write(part)
                return
            for byte in part:
                try:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.05)

    return Dripper


@pytest.fixture
def hurried(monkeypatch: pytest.MonkeyPatch) -> None:
    """The delays of a client, shorter: only so that the tests are."""
    for module in (reader, sync, aio):
        monkeypatch.setattr(module, "SILENCE", 0.5)
    monkeypatch.setattr(reader, "SLOWEST", 1 << 20)


@pytest.mark.usefixtures("hurried")
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("what", ["chunks", "blobs"])
def test_a_holder_that_drips_is_left_for_the_next(kind: str, what: str, world: World) -> None:
    """Annex B.19: a byte now and then never trips a timeout, nor does it hold a file."""
    seen: list[str] = []
    bad, (peer, north) = world.server(dripper(world, what, seen)), world.peer()
    # A holder's first request waits for what its server withdrew, which the hurried delays do not allow for on a
    # loaded machine: it has asked already, as a peer that shares has when it starts.
    assert peer.holder is not None and peer.holder.follow()
    world.line.said = None
    assert world.right(world.get(kind, bad, north)) and what in seen


@pytest.mark.usefixtures("hurried")
@pytest.mark.parametrize("kind", KINDS)
def test_a_console_that_drips_its_card(kind: str, world: World) -> None:
    seen: list[str] = []
    bad = world.server(dripper(world, "cards", seen))
    near = FoundPeer("127.0.0.1", int(bad.url.split(":")[2].split("/")[0]), "/lantern", True, UID, "Drip", 2, (UID,))
    world.line.said = None
    with pytest.raises(TransportError, match="unplugged"):
        world.get(kind, peers=[near])
    assert seen == ["cards"]


@pytest.mark.usefixtures("hurried")
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("stalled", [True, False], ids=["hardly anything", "slow"])
def test_the_only_holder_is_slow(kind: str, stalled: bool, world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """L-27.6-1: it does not keep the file from a server that is back; and one that hardly gives anything is left."""
    if not stalled:
        monkeypatch.setattr(nearby, "STALLED", 0)
    bad = world.server(dripper(world, "blobs", []))
    world.line.said = None
    if stalled:
        with pytest.raises(TransportError, match="unplugged"):
            world.get(kind, bad)
        return
    start = time.monotonic()
    memory = reader.MirrorMemory(clock=lambda: (time.monotonic() - start) * 60)
    back = threading.Timer(1.5, lambda: setattr(world.line, "said", ONLINE))
    back.start()
    assert world.right(world.get(kind, bad, mirror_memory=memory))
    back.join()


def test_a_slow_holder_alone_is_cut_less_and_less_often(world: World) -> None:
    """So that a chunk ends between two tries of a server that stays away."""
    now, north = [0.0], OfflineSource("https://north.example.org/lantern", "4a" * 32)
    memory = reader.MirrorMemory(clock=lambda: now[0])
    kept = replace(world.kept, mirrors=(north,))
    route = nearby.Nearby(world.app, kept, world.shelf.key("salon"), memory=memory, now=time.time)
    cuts: list[float] = []
    while len(cuts) < 4:
        source = route.current()
        if source.peer is None:
            route.failed(source, TransportError("away"))
            continue
        while not route.leaves(source, 20_000.0):  # one request, for as long as it is not cut
            now[0] += 1
        cuts.append(now[0])
        route.failed(source, reader.SlowSource("slow", 20_000.0))
    gaps = [b - a for a, b in itertools.pairwise(cuts)]
    assert cuts[0] == 60 and gaps == [120, 240, 480]


@pytest.mark.parametrize("kind", KINDS)
def test_a_holder_that_asks_to_wait_for_ever(kind: str, world: World) -> None:
    seen: list[int] = []

    class Later(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            seen.append(1)
            self.send_response(429)
            self.send_header("Retry-After", "1000000000")
            self.send_header("Content-Length", "0")
            self.end_headers()

    bad = world.server(Later)
    world.line.said = None
    with pytest.raises(TransportError, match="unplugged"):
        world.get(kind, bad, app=world.plain)
    assert len(seen) == 1
    _, north = world.peer()
    assert world.right(world.get(kind, bad, north, app=world.plain), world.plain)


def test_consoles_without_a_card_hide_no_other(world: World) -> None:
    """L-19.5-2: 2 consoles give at most, whatever the number that answer."""
    cards: list[str] = []
    others = [found(world.peer(f"other{i}")[0]) for i in range(3)]
    peer, about = world.peer("attic", card=lambda: cards[0])
    token, key = world.shelf.who["attic"]
    with LanternClient(world.url, token=token, key=key) as c:
        cards.append(c.share_card(peer.uid, str(about.spki)))
        world.line.said = None
        assert world.right(world.get("sync", peers=[*others, found(peer)]))
        c.drop_card()


def test_a_relayed_request_opens_nothing_elsewhere(world: World) -> None:
    """L-27.4-11: a mirror that a client asked passes the request on to another holder, with the Host it likes."""
    seen: list[dict[str, str]] = []
    greedy = world.server(liar(world, "unauthorized", seen))
    world.line.said = None
    with pytest.raises(TransportError):
        world.get("sync", greedy, app=world.plain)
    peer, north = world.peer()
    taken = {k: v for k, v in seen[0].items() if k.lower().startswith(("lantern", "signature")) or k == "Host"}
    status, _, _ = Thief(world, north).ask(taken, world.plain.sha256)
    assert status == 403 and peer.served == 0


# `python -m lantern.peer --offline`.


def test_a_console_shares_through_the_end_of_its_server(tmp_path: Path) -> None:
    """L-27.4-7, L-27.5-6, L-27.5-9: as a process of its own, started again while its server is away."""
    shelf = Shelf(library=build_library(delta=True))
    shelf.pair("lea", "gives")
    (tmp_path / "held").mkdir()
    world_dir = tmp_path / "w"
    world_dir.mkdir()
    cert = certificate(tmp_path, "gives")
    token, key = shelf.who["gives"]
    assert key is not None
    (tmp_path / "device").write_text(key.seed_b64(), encoding="ascii")
    processes: list[subprocess.Popen[str]] = []

    def start(url: str, mode: str = "own", *more: str) -> tuple[int, str]:
        process = subprocess.Popen(
            [
                *(sys.executable, "-m", "lantern.peer", "--folder", str(tmp_path / "held"), "--server", url),
                *("--token", token, "--key-file", str(tmp_path / "device"), "--port", "0", "--quiet"),
                *("--tls-cert", str(cert.path), "--tls-key", str(cert.path.with_suffix(".key"))),
                *("--offline", mode, "--state", str(tmp_path / "state.json"), *more),
            ],
            stderr=subprocess.PIPE,
            text=True,
        )
        processes.append(process)
        said = ""
        assert process.stderr is not None
        for line in process.stderr:
            said += line
            if "on the permits of its server" in line:
                break
        port = int(said.split("https://127.0.0.1:")[1].split("/")[0])
        return port, said

    def stop() -> None:
        for p in processes:
            p.kill()
            p.wait()
            if p.stderr is not None:
                p.stderr.close()
        processes.clear()

    try:
        with serve("flask", shelf.app) as url:
            world = World(url, shelf, world_dir)
            for sha, body in world.bodies.items():
                (tmp_path / "held" / f"{sha[:8]}.nsp").write_bytes(body)
            port, said = start(url)
            assert "serves on the permits" in said
            with world.client("attic") as c:
                strange = c.permit()
            assert strange is not None
        # The server is gone for good
        for restarted in (False, True):
            if restarted:
                stop()
                port, said = start(url)
                assert "its server is away" in said and "serves on the permits" in said
            about = OfflineSource(f"https://127.0.0.1:{port}/lantern", cert.spki)
            state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
            assert state["schema"] == 1 and token not in json.dumps(state)
            near = FoundPeer("127.0.0.1", port, "/lantern", True, state["peer"], "Gives", 2, (UID,), cert.spki)
            for kind in KINDS:
                assert world.right(world.get(kind, peers=[near]))
            with pytest.raises(LanternError):  # another account's: this console gives to its own
                world.get("sync", peers=[near], who="attic", kept=strange)
            assert Thief(world, about).ask(Thief(world, about).headers())[0] == 200
        stop()
    finally:
        stop()


def test_a_console_stops_when_its_server_refuses_its_card(world: World) -> None:
    """L-27.5-9"""
    token, key = world.shelf.who["attic"]
    now = [0.0]
    with LanternClient(world.url, token=token, key=key) as c:
        link = OfflineLink(c, peer="0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a99", spki="4a" * 32, elapsed=lambda: now[0])
        holder = Holder(UID, PUBLIC, link.ask, elapsed=lambda: now[0])
        assert holder.follow() and link.card() is not None
        world.shelf.settings.peers = False
        try:
            now[0] = 300.0
            assert holder.follow()  # the handshake is read every 10 minutes
            now[0] = 700.0
            assert not holder.follow() and link.card() is None
        finally:
            world.shelf.settings.peers = True
        now[0] += 100
        assert holder.follow() and link.card() is not None
        c.drop_card()


@pytest.mark.parametrize(
    "more",
    [["--offline", "own"], ["--offline", "mirror"], ["--state", "x"], ["--offline", "own", "--host", "192.168.1.9"]],
)
def test_options_that_do_not_go_together(more: list[str], tmp_path: Path) -> None:
    from lantern import peer

    with pytest.raises(SystemExit) as stop:
        peer.main(["--folder", str(tmp_path), "--server", "http://127.0.0.1:1/", *more])
    assert stop.value.code == 2
