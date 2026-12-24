"""Trusting a peer's connection (SPEC.md § 19.6, § 19.5): the specification's vectors, what a peer announces,
and a client that pins, asks, refuses and sends no grant before it has decided."""

from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import GRANT_SEED, UID, build_library, demo_accounts, make_lantern, serve
from lantern import ed25519
from lantern.client import LanternClient
from lantern.discovery import FoundPeer, peer_from_txt, peer_identity, read_peer_reply
from lantern.errors import PinMismatch
from lantern.peer import Peer
from lantern.peer_trust import (
    ASKING,
    FilePeerPins,
    MemoryPeerPins,
    PeerPin,
    PeerQuestion,
    peer_state,
    vet_peer,
)
from lantern.spki import spki_sha256
from lantern.store import NewerOnDisk

VECTORS = json.loads((SPEC / "vectors" / "peer-pinning.json").read_text(encoding="utf-8"))
A, B = VECTORS["a"], VECTORS["b"]


def _pin(raw: dict[str, Any] | None) -> PeerPin | None:
    return None if raw is None else PeerPin(raw["mode"], raw.get("spki"))


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_l_19_6_the_state_of_every_vector(case: dict[str, Any]) -> None:
    """[L-19.6-1] [L-19.6-4] The state, whether it asks, the choices and the default."""
    state = peer_state(
        _pin(case["pin"]), tls=case["tls"], announced=case["announced_spki"], presented=case["presented_spki"]
    )
    assert state == case["state"]
    assert (state in ASKING) is case["asks"]
    if case["asks"]:
        peer = FoundPeer("127.0.0.1", 1, "/l", case["tls"], "p", "n", 1, ("s",), case["announced_spki"])
        question = PeerQuestion(peer, state, "why", case["presented_spki"], _pin(case["pin"]))
        assert list(question.choices) == case["choices"] and question.default == case["default"]


def _peer(**options: Any) -> FoundPeer:
    values: dict[str, Any] = {"tls": True, "spki": A, "uid": "p1"}
    values.update(options)
    return FoundPeer("127.0.0.1", 1, "/l", values["tls"], values["uid"], "n", 1, ("s",), values["spki"])


def test_l_19_6_first_sight_pins_and_known_does_not_ask() -> None:
    pins = MemoryPeerPins()

    def never(q: PeerQuestion) -> Any:
        raise AssertionError("asked")

    got = vet_peer(_peer(), A, pins, never)
    assert got is not None and got.state == "first sight" and pins.pinned("p1") == PeerPin("tls", A)
    again = vet_peer(_peer(), A, pins, None)
    assert again is not None and again.state == "known"


def test_l_19_6_5_no_one_to_ask_refuses_and_nothing_is_kept() -> None:
    """[L-19.6-5] A client with no one to ask refuses, and does not pin on its own."""
    pins = MemoryPeerPins()
    assert vet_peer(_peer(spki=None), A, pins, None) is None
    assert vet_peer(_peer(tls=False, spki=None), None, pins, None) is None
    assert pins.all() == {}


def test_l_19_6_4_the_three_choices() -> None:
    pins = MemoryPeerPins()
    asked: list[PeerQuestion] = []

    def trust_once(q: PeerQuestion) -> Any:
        asked.append(q)
        return "trust-once"

    once = vet_peer(_peer(spki=None), A, pins, trust_once)
    assert once is not None and once.spki == A and pins.all() == {}  # nothing kept
    assert asked[0].state == "unpinnable" and "no fingerprint" in asked[0].reason  # L-19.6-3
    assert asked[0].short_presented == "7931 5E02 4CF7 F6E0"
    kept = vet_peer(_peer(spki=None), A, pins, lambda q: "pin")
    assert kept is not None and pins.pinned("p1") == PeerPin("tls", A)
    # The peer renews its key: changed, and pinning replaces the former pin.
    renewed = vet_peer(_peer(spki=B), B, pins, lambda q: "pin")
    assert renewed is not None and pins.pinned("p1") == PeerPin("tls", B)
    # Refused: the former pin stays.
    assert vet_peer(_peer(spki=A), A, pins, lambda q: "refuse") is None
    assert pins.pinned("p1") == PeerPin("tls", B)
    # An answer outside the three choices is a refusal.
    assert vet_peer(_peer(spki=A), A, pins, lambda q: "yes") is None  # type: ignore[arg-type,return-value]


def test_l_19_6_downgraded_and_unprotected_plain_pin() -> None:
    pins = MemoryPeerPins()
    plain = _peer(tls=False, spki=None)
    got = vet_peer(plain, None, pins, lambda q: "pin")
    assert got is not None and got.spki is None and pins.pinned("p1") == PeerPin("plain")
    assert vet_peer(plain, None, pins, None) is not None  # known now
    pins.pin("p1", PeerPin("tls", A))
    states: list[str] = []

    def refuse(q: PeerQuestion) -> Any:
        states.append(q.state)
        return "refuse"

    assert vet_peer(plain, None, pins, refuse) is None
    assert states == ["downgraded"]


def test_l_19_6_6_a_pin_belongs_to_a_uid_not_an_address() -> None:
    pins = MemoryPeerPins()
    pins.pin("p1", PeerPin("tls", A))
    moved = FoundPeer("10.0.0.9", 9, "/l", True, "p1", "n", 1, ("s",), A)
    assert vet_peer(moved, A, pins, None) is not None  # a new address, the same peer
    other = FoundPeer("127.0.0.1", 1, "/l", True, "p2", "n", 1, ("s",), A)
    got = vet_peer(other, A, pins, None)  # another uid at the known address: no pin of its own
    assert got is not None and got.state == "first sight" and pins.pinned("p2") == PeerPin("tls", A)


def test_l_19_6_7_the_pins_are_listed_and_forgotten(tmp_path: Path) -> None:
    for pins in (MemoryPeerPins(), FilePeerPins(tmp_path / "peers.json")):
        pins.pin("p1", PeerPin("tls", A))
        pins.pin("p2", PeerPin("plain"))
        assert pins.all() == {"p1": PeerPin("tls", A), "p2": PeerPin("plain")}
        pins.forget("p1")
        assert pins.pinned("p1") is None and set(pins.all()) == {"p2"}


def test_the_file_of_pins_follows_the_schema_rule(tmp_path: Path) -> None:
    path = tmp_path / "peers.json"
    pins = FilePeerPins(path)
    assert pins.pinned("p1") is None  # absent
    path.write_text(json.dumps({"schema": 1, "peers": {"p1": {"mode": "tls", "spki": A, "x": 1}}, "extra": 7}))
    pins.pin("p2", PeerPin("plain"))
    saved = json.loads(path.read_text())
    assert saved["extra"] == 7 and saved["peers"]["p1"]["spki"] == A  # unknown keys kept
    path.write_text(json.dumps({"schema": 2, "peers": {"p1": {"mode": "tls", "spki": A}}}))
    assert pins.pinned("p1") is None  # a newer schema is read as absent...
    with pytest.raises(NewerOnDisk):
        pins.pin("p1", PeerPin("plain"))  # ...and never written over
    path.write_text(json.dumps({"schema": 1, "peers": {"p1": {"mode": "tls", "spki": "nope"}}}))
    assert pins.pinned("p1") is None  # an entry not of this form is no pin


def test_a_pin_is_a_sha256_in_hex() -> None:
    with pytest.raises(ValueError):
        PeerPin("tls", "ABC")
    with pytest.raises(ValueError):
        PeerPin("plain", A)


# What a peer announces (SPEC.md § 19.5).


def _reply(**changes: Any) -> bytes:
    doc: dict[str, Any] = {
        "schema": 1, "lantern": "peer", "uid": "p1", "name": "Lea's Switch", "port": 47116, "base": "/lantern",
        "tls": True, "slots": 2, "servers": ["s1"], "spki": A,
    }  # fmt: skip
    doc.update(changes)
    return json.dumps({k: v for k, v in doc.items() if v is not None}).encode()


def test_l_19_5_3_the_reply_and_the_txt_record_carry_spki() -> None:
    peer = read_peer_reply(_reply(), "192.168.1.5")
    assert peer is not None and peer.spki == A
    older = read_peer_reply(_reply(spki=None), "192.168.1.5")
    assert older is not None and older.spki is None  # an older peer
    assert read_peer_reply(_reply(spki=A.upper()), "192.168.1.5") is None  # not lower-case hex
    assert read_peer_reply(_reply(spki="ab"), "192.168.1.5") is None
    plain = read_peer_reply(_reply(tls=False), "192.168.1.5")
    assert plain is not None and plain.spki is None  # a plain peer gives none
    txt = {b"servers": b"s1", b"path": b"/lantern", b"v": b"1", b"tls": b"1", b"spki": A.encode()}
    found = peer_from_txt("192.168.1.5", 47116, txt, "Lea")
    assert found is not None and found.spki == A
    assert peer_from_txt("192.168.1.5", 47116, {**txt, b"spki": b"zz"}, "Lea") is None
    bare = peer_from_txt("192.168.1.5", 47116, {k: v for k, v in txt.items() if k != b"spki"}, "Lea")
    assert bare is not None and bare.spki is None


def _certificate(name: str) -> tuple[str, str]:
    pytest.importorskip("cryptography")
    from hostile_server import make_certificate

    cert, key = make_certificate(name)
    return str(cert), str(key)


def _tls_peer(tmp_path: Path, files: dict[str, Any], name: str = "Noor") -> tuple[Peer, str]:
    cert, key = _certificate(name)
    (tmp_path / f"{name}.crt").write_text(cert, encoding="ascii")
    (tmp_path / f"{name}.key").write_text(key, encoding="ascii")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tmp_path / f"{name}.crt", tmp_path / f"{name}.key")
    spki = spki_sha256(cert)
    peer = Peer(("127.0.0.1", 0), files, {UID: ed25519.public_key(GRANT_SEED)}, tls=ctx, spki=spki, name=name)
    threading.Thread(target=peer.serve_forever, daemon=True).start()
    return peer, spki


def test_l_19_5_3_a_peer_announces_its_spki_and_a_tls_peer_without_one_is_refused(tmp_path: Path) -> None:
    peer, spki = _tls_peer(tmp_path, {})
    try:
        reply = peer.reply(
            json.dumps({"schema": 1, "lantern": "discover", "peers": True}).encode(), "127.0.0.1", _limiter()
        )
        assert reply is not None and json.loads(reply)["spki"] == spki and json.loads(reply)["tls"] is True
    finally:
        peer.shutdown()
        peer.server_close()
    no_spki = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    no_spki.minimum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ValueError):
        Peer(("127.0.0.1", 0), {}, {}, tls=no_spki)
    with pytest.raises(ValueError):
        Peer(("127.0.0.1", 0), {}, {}, spki=A)
    plain = Peer(("127.0.0.1", 0), {}, {})
    try:
        out = plain.reply(
            json.dumps({"schema": 1, "lantern": "discover", "peers": True}).encode(), "127.0.0.1", _limiter()
        )
        assert out is not None and "spki" not in json.loads(out)
    finally:
        plain.server_close()


def _limiter() -> Any:
    from lantern.server.pairing import Limiter

    return Limiter(5, 1.0)


# The client, over a peer that speaks HTTPS.


@pytest.fixture
def library() -> Iterator[tuple[str, Any, dict[str, Any], Any]]:
    pytest.importorskip("werkzeug")
    app = make_lantern(build_library(), accounts=demo_accounts(), stream_probe=0.1)
    lib = app.library
    apps = [a for a in lib.apps() if a.platform == "switch" and a.size > 1000]
    files = {}
    for a in apps:
        ref = lib.file(a.file.rsplit("/", 1)[1])
        assert ref is not None
        files[a.sha256] = ref
    with serve("flask", app) as url:
        yield url, app, files, apps[0]


def _client(url: str, **options: Any) -> LanternClient:
    from demo import DEMO_KEY, DEMO_TOKEN

    return LanternClient(url, user_agent="PeerTrust/1.0", platform="switch", token=DEMO_TOKEN, key=DEMO_KEY, **options)


def test_the_client_pins_a_peer_at_first_sight_and_refuses_a_changed_certificate(
    library: tuple[str, Any, dict[str, Any], Any], tmp_path: Path
) -> None:
    url, _app, files, target = library
    peer, spki = _tls_peer(tmp_path, files)
    found = FoundPeer("127.0.0.1", peer.port, "/lantern", True, peer.uid, "Noor", 2, (UID,), spki)
    questions: list[PeerQuestion] = []
    try:

        def refuse(q: PeerQuestion) -> Any:
            questions.append(q)
            return "refuse"

        with _client(url, peer_chooser=refuse) as c:
            got = c.download_from(target, tmp_path / "a.nsp", mirrors=False, peers=[found])
            assert hashlib.sha256(got.read_bytes()).hexdigest() == target.sha256
            assert peer.served == 1 and not questions  # first sight: pinned, not asked
            assert c.peer_pins.pinned(peer.uid) == PeerPin("tls", spki)
            c.download_from(target, tmp_path / "b.nsp", mirrors=False, peers=[found])
            assert peer.served == 2  # known
            # The certificate the peer announces is another: changed, refused by default, the server serves.
            lying = FoundPeer("127.0.0.1", peer.port, "/lantern", True, peer.uid, "Noor", 2, (UID,), B)
            c.download_from(target, tmp_path / "c.nsp", mirrors=False, peers=[lying])
            assert peer.served == 2 and [q.state for q in questions] == ["changed"]
            assert questions[0].default == "refuse" and questions[0].pinned == PeerPin("tls", spki)
    finally:
        peer.shutdown()
        peer.server_close()


def test_the_client_without_a_chooser_sends_no_grant_to_a_peer_it_cannot_trust(
    library: tuple[str, Any, dict[str, Any], Any], tmp_path: Path
) -> None:
    url, _app, files, target = library
    peer, _spki = _tls_peer(tmp_path, files)
    older = FoundPeer("127.0.0.1", peer.port, "/lantern", True, peer.uid, "Noor", 2, (UID,), None)
    plain = Peer(("127.0.0.1", 0), files, {UID: ed25519.public_key(GRANT_SEED)})
    threading.Thread(target=plain.serve_forever, daemon=True).start()
    unprotected = FoundPeer("127.0.0.1", plain.port, "/lantern", False, plain.uid, "Plain", 2, (UID,))
    try:
        with _client(url) as c:  # no chooser: nobody to ask
            got = c.download_from(target, tmp_path / "a.nsp", mirrors=False, peers=[older, unprotected])
            assert got.stat().st_size == target.size  # from the server
            assert peer.served == 0 and plain.served == 0 and c.peer_pins.all() == {}
        # An older peer, the user trusts once: served, nothing kept.
        with _client(url, peer_chooser=lambda q: "trust-once") as c:
            c.download_from(target, tmp_path / "b.nsp", mirrors=False, peers=[older])
            assert peer.served == 1 and c.peer_pins.all() == {}
        # An unprotected peer, pinned as plain: served, and known afterwards.
        with _client(url, peer_chooser=lambda q: "pin") as c:
            c.download_from(target, tmp_path / "c.nsp", mirrors=False, peers=[unprotected])
            assert plain.served == 1 and c.peer_pins.pinned(plain.uid) == PeerPin("plain")
    finally:
        for p in (peer, plain):
            p.shutdown()
            p.server_close()


def test_the_connection_must_carry_the_key_that_was_decided(
    library: tuple[str, Any, dict[str, Any], Any], tmp_path: Path
) -> None:
    """[L-19.6-1] The key is checked on the connection that is used, before the request (the grant) is sent."""
    url, _app, files, target = library
    peer, spki = _tls_peer(tmp_path, files)
    pins = MemoryPeerPins()
    pins.pin(peer.uid, PeerPin("tls", spki))
    found = FoundPeer("127.0.0.1", peer.port, "/lantern", True, peer.uid, "Noor", 2, (UID,), spki)
    try:
        with _client(url, peer_pins=pins) as c:
            [source] = c._route(target, sources=False, mirrors=False, peers=[found], platform=None).sources()
            assert source.pin == spki
            transport = c._side_transport(True, source.pin)
            assert transport.pin == spki  # type: ignore[attr-defined]
            wrong = c._side_transport(True, B)
            from lantern.client.shared import whole_request

            with pytest.raises(PinMismatch):
                wrong.send(whole_request("T/1", source.url, source.headers), timeout=5)
            assert peer.served == 0
    finally:
        peer.shutdown()
        peer.server_close()


def test_the_async_client_vets_peers_too(library: tuple[str, Any, dict[str, Any], Any], tmp_path: Path) -> None:
    pytest.importorskip("httpx")
    from demo import DEMO_KEY, DEMO_TOKEN
    from lantern.client import AsyncLanternClient

    url, _app, files, target = library
    peer, spki = _tls_peer(tmp_path, files)
    found = FoundPeer("127.0.0.1", peer.port, "/lantern", True, peer.uid, "Noor", 2, (UID,), spki)
    older = FoundPeer("127.0.0.1", peer.port, "/lantern", True, "other", "Noor", 2, (UID,), None)
    asked: list[str] = []

    async def chooser(q: PeerQuestion) -> Any:
        asked.append(q.state)
        return "refuse"

    async def run() -> None:
        async with AsyncLanternClient(
            url, user_agent="PeerTrust/1.0", token=DEMO_TOKEN, key=DEMO_KEY, peer_chooser=chooser
        ) as c:
            got = await c.download_from(target, tmp_path / "a.nsp", mirrors=False, peers=[found])
            assert hashlib.sha256(got.read_bytes()).hexdigest() == target.sha256 and peer.served == 1
            assert c.peer_pins.pinned(peer.uid) == PeerPin("tls", spki)
            await c.download_from(target, tmp_path / "b.nsp", mirrors=False, peers=[older])
            assert asked == ["unpinnable"] and peer.served == 1  # refused: the server's file

    try:
        asyncio.run(run())
    finally:
        peer.shutdown()
        peer.server_close()


# The peer shows the key it was made with, A here; B is another. What a differential update does with it (§ 22.3).
DELTA_CASES = [
    # tls, announced, pinned, answer, asked, whether the peer serves the ranges
    pytest.param(False, None, None, "refuse", ["unprotected"], False, id="plain HTTP, refused"),
    pytest.param(True, None, None, "refuse", ["unpinnable"], False, id="no fingerprint announced, refused"),
    pytest.param(True, "B", None, "refuse", ["unpinnable"], False, id="another fingerprint announced, refused"),
    pytest.param(True, "A", "B", "refuse", ["changed"], False, id="another key pinned, refused"),
    pytest.param(True, "B", "B", "refuse", ["changed"], False, id="another key shown than announced, refused"),
    pytest.param(False, None, "A", "refuse", ["downgraded"], False, id="a pinned certificate, now plain, refused"),
    pytest.param(True, None, None, None, [], False, id="nobody to ask"),
    pytest.param(True, "A", "B", "trust-once", ["changed"], True, id="another key pinned, trusted once"),
    pytest.param(True, "A", None, "refuse", [], True, id="first sight"),
    pytest.param(True, "A", "A", "refuse", [], True, id="known"),
]


@pytest.mark.parametrize("client", ["sync", "async"])
@pytest.mark.parametrize(("tls", "announced", "pinned", "answer", "asked", "serves"), DELTA_CASES)
def test_l_19_6_1_a_differential_update_judges_a_peer_before_the_grant(
    tmp_path: Path,
    client: str,
    tls: bool,
    announced: str | None,
    pinned: str | None,
    answer: Any,
    asked: list[str],
    serves: bool,
) -> None:
    pytest.importorskip("werkzeug")
    from demo import DEMO_KEY, DEMO_TOKEN, delta_pair
    from lantern.client import AsyncLanternClient

    if client == "async":
        pytest.importorskip("httpx")
    older, newer = delta_pair()
    app = make_lantern(build_library(delta=True), accounts=demo_accounts(), stream_probe=0.1)
    target = next(a for a in app.library.apps() if a.sha256 == hashlib.sha256(newer).hexdigest())
    ref = app.library.file(target.file.rsplit("/", 1)[1])
    assert ref is not None
    if tls:
        peer, shown = _tls_peer(tmp_path, {target.sha256: ref})
    else:
        peer, shown = Peer(("127.0.0.1", 0), {target.sha256: ref}, {UID: ed25519.public_key(GRANT_SEED)}), A
        threading.Thread(target=peer.serve_forever, daemon=True).start()
    seen: list[str | None] = []
    answers = peer.answer

    def answered(request: Any) -> Any:
        seen.append(request.header("Range"))
        return answers(request)

    peer.answer = answered  # type: ignore[method-assign]
    keys = {"A": shown, "B": B, None: None}
    found = FoundPeer("127.0.0.1", peer.port, "/lantern", tls, peer.uid, "Noor", 2, (UID,), keys[announced])
    pins = MemoryPeerPins()
    if pinned is not None:
        pins.pin(peer.uid, PeerPin("tls", keys[pinned]))
    questions: list[str] = []

    def choose(q: PeerQuestion) -> Any:
        questions.append(q.state)
        return answer

    options: dict[str, Any] = {
        "user_agent": "PeerTrust/1.0",
        "platform": "switch",
        "token": DEMO_TOKEN,
        "key": DEMO_KEY,
        "peer_pins": pins,
        "peer_chooser": choose if answer is not None else None,
    }
    dest = tmp_path / "update.nsz"

    async def awaited(url: str) -> Any:
        async with AsyncLanternClient(url, **options) as c:
            await c.download_delta(target, dest, seeds=[older], mirrors=False, peers=[found])
            return c.last_delta

    try:
        with serve("flask", app) as url:
            if client == "async":
                report = asyncio.run(awaited(url))
            else:
                with LanternClient(url, **options) as c:
                    c.download_delta(target, dest, seeds=[older], mirrors=False, peers=[found])
                    report = c.last_delta
    finally:
        peer.shutdown()
        peer.server_close()
    assert dest.read_bytes() == newer
    assert report is not None and report.used and report.ranges > 0  # put together from ranges, not read whole
    assert questions == asked
    assert len(seen) == (report.ranges if serves else 0)  # not a request, so not a grant, to a peer refused
    assert None not in seen


PEER_UID = "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"


@pytest.mark.parametrize("case", VECTORS["identity"], ids=lambda c: c["name"])
def test_l_19_5_5_the_uid_of_a_peer_found_by_dns_sd(case: dict[str, Any]) -> None:
    """[L-19.5-5] [L-19.5-6] From the record's `uid` and a reply's, never from the instance name."""
    txt = {b"servers": b"s1", b"path": b"/lantern", b"v": b"1", b"tls": b"0"}
    if case["txt_uid"] is not None:
        txt[b"uid"] = case["txt_uid"].encode()
    found = peer_from_txt("192.168.1.5", 47116, txt, case["instance"], case["reply_uid"])
    assert found is not None and found.uid == case["uid"]
    assert found.name == case["instance"]  # the instance is a label for people
    assert peer_identity(case["txt_uid"], case["reply_uid"]) == case["uid"]


def test_l_19_5_4_a_reply_whose_uid_is_not_a_uuid_keeps_the_peer_without_a_uid() -> None:
    assert read_peer_reply(_reply(uid=PEER_UID), "192.168.1.5").uid == PEER_UID  # type: ignore[union-attr]
    for uid in ("p1", PEER_UID.upper(), "x" * 36):
        peer = read_peer_reply(_reply(uid=uid), "192.168.1.5")
        assert peer is not None and peer.uid is None


@pytest.mark.parametrize("case", VECTORS["no_uid"], ids=lambda c: c["name"])
def test_l_19_6_10_a_peer_with_no_uid_always_asks_and_cannot_be_pinned(case: dict[str, Any]) -> None:
    state = peer_state(
        _pin(case["pin"]),
        tls=case["tls"],
        announced=case["announced_spki"],
        presented=case["presented_spki"],
        identified=False,
    )
    assert state == case["state"] and state in ASKING
    peer = _peer(uid=None, tls=case["tls"], spki=case["announced_spki"])
    pins = MemoryPeerPins()
    asked: list[PeerQuestion] = []

    def pin_it(question: PeerQuestion) -> Any:
        asked.append(question)
        return "pin"  # not offered: a refusal

    assert vet_peer(peer, case["presented_spki"], pins, pin_it) is None
    assert [list(q.choices) for q in asked] == [case["choices"]] and asked[0].default == case["default"]
    assert pins.all() == {}  # nothing kept, and nothing looked up
    once = vet_peer(peer, case["presented_spki"], pins, lambda _: "trust-once")
    assert once is not None and pins.all() == {}
    assert vet_peer(peer, case["presented_spki"], pins, None) is None  # no one to ask: refused (L-19.6-5)


def test_l_19_5_4_a_peer_advertises_its_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("zeroconf")
    import lantern.peer as peer_module

    registered: list[Any] = []

    class Zc:
        def register_service(self, info: Any) -> None:
            registered.append(info)

    monkeypatch.setattr(peer_module, "open_zeroconf", lambda *a, **k: Zc())
    peer = Peer(("127.0.0.1", 0), {}, {UID: ed25519.public_key(GRANT_SEED)}, name="Lea")
    try:
        peer.advertise_dnssd("127.0.0.1")
    finally:
        peer.server_close()
    assert registered[0].properties[b"uid"] == peer.uid.encode()
