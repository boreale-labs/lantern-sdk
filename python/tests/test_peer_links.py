"""A link between two devices (SPEC.md § 19.8): its addresses, 169.254.0.0/16, are among a device's networks
over HTTPS alone, and only while the app says that its user opened one. The specification's vectors, then as
many refusals as acceptances, on the client and on the peer."""

from __future__ import annotations

import json
import ssl
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from lantern.client import AsyncLanternClient, LanternClient
from lantern.client.nearby import holders_of
from lantern.client.shared import peer_sources, peers_to_ask
from lantern.discovery import FoundPeer
from lantern.grants import is_link, is_private, near_peer, peer_address, peer_over_link, plain_http_to
from lantern.http import Headers
from lantern.offline import KeptPermit
from lantern.peer import Peer
from lantern.peer_trust import MemoryPeerPins, PeerPin, PeerQuestion, question_for, vet_peer, vet_peers
from lantern.server.http import ProblemError, ServerRequest

VECTORS = json.loads((SPEC / "vectors" / "peer-links.json").read_text(encoding="utf-8"))
A = "ab" * 32
LINK, HOME, FAR = "169.254.12.34", "192.168.1.20", "192.0.2.10"


def _peer(address: str, *, tls: bool = True, uid: str | None = "p1", spki: str | None = A) -> FoundPeer:
    return FoundPeer(address, 47116, "/l", tls, uid, "Noor's console", 1, ("s1",), spki if tls else None)


def _never(question: PeerQuestion) -> Any:
    raise AssertionError(f"nobody is asked about {question.peer.address}")


def _refusing(asked: list[str]) -> Any:
    """A user who refuses, and whose questions are kept in `asked`."""

    def chooser(question: PeerQuestion) -> str:
        asked.append(question.state)
        return "refuse"

    return chooser


# The addresses (vectors/peer-links.json).


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_l_19_8_the_address_of_every_vector(case: dict[str, Any]) -> None:
    """[L-19.8-1] [L-19.8-2] [L-19.4-6] Where an address stands, and what a client does of a peer there."""
    address = case["address"]
    assert peer_address(address) == case["kind"]
    assert is_private(address) is case["plain_http"]
    assert is_link(address) is (case["kind"] == "link")
    assert peer_over_link(address, False) == case["over_plain_http"]
    assert peer_over_link(address, True) == case["over_https"]
    host = f"[{address.split('%')[0]}]" if ":" in address else address
    assert plain_http_to(f"http://{host}:47116/l/v1/blobs/sha256/{A}") is case["plain_http"]
    # one of a device's networks to a client: a private one, or the link over HTTPS once its user opened it
    assert near_peer(address, True) is case["plain_http"]
    assert near_peer(address, True, link=True) is (case["kind"] in ("loopback", "private", "link"))
    assert near_peer(address, False, link=True) is case["plain_http"]


def test_the_vectors_name_every_kind() -> None:
    assert {c["kind"] for c in VECTORS["cases"]} == {"loopback", "private", "link", "elsewhere", None}


# The client: closed unless the app says that its user opened a link (L-19.8-3).


def test_l_19_8_3_no_client_asks_a_link_s_peer_by_itself() -> None:
    """[L-19.8-3] The range is closed by default: an HTTPS peer of a link is not asked, nor connected to."""
    assert LanternClient("https://shelf.example.org/", user_agent="Links/1.0").peer_links is False
    found = [_peer(LINK), _peer(HOME, uid="p2")]
    assert [p.address for p in peers_to_ask(None, found)] == [HOME]
    assert [p.address for p in peers_to_ask(None, found, link=True)] == [LINK, HOME]


def test_l_19_8_3_no_async_client_asks_a_link_s_peer_by_itself() -> None:
    """[L-19.8-3] The same default on the async client (the `httpx` extra)."""
    pytest.importorskip("httpx")
    assert AsyncLanternClient("https://shelf.example.org/", user_agent="Links/1.0").peer_links is False


def test_l_19_8_2_a_plain_peer_of_a_link_is_never_asked_even_once_open() -> None:
    """[L-19.8-2] Open or not, plain HTTP is not spoken there; elsewhere stays out too."""
    found = [_peer(LINK, tls=False), _peer(FAR, uid="p3"), _peer("169.255.0.1", uid="p4")]
    assert peers_to_ask(None, found) == []
    assert peers_to_ask(None, found, link=True) == []


def test_l_19_8_2_plain_http_on_a_link_is_refused_without_a_question() -> None:
    """[L-19.8-2] Refused whatever its user would answer, and nothing is kept."""
    pins = MemoryPeerPins()
    plain = _peer(LINK, tls=False)
    assert vet_peer(plain, None, pins, _never) is None
    assert vet_peer(plain, None, pins, None) is None
    assert question_for(plain, None, pins) is None
    assert pins.all() == {}
    assert vet_peers([plain], pins, _never, lambda p: pytest.fail("no certificate is read")) == []
    # the same peer on a home's network still asks, as § 19.6 says
    asked: list[str] = []
    at_home = _peer(HOME, tls=False)
    assert vet_peer(at_home, None, pins, _refusing(asked)) is None
    assert asked == ["unprotected"]


def test_l_19_8_2_a_plain_pin_is_not_used_on_a_link() -> None:
    """[L-19.8-2] A `plain` pin made on a home's network lets nothing through on a link, and stays what it was."""
    pins = MemoryPeerPins()
    pins.pin("p1", PeerPin("plain"))
    assert vet_peer(_peer(HOME, tls=False), None, pins, _never) is not None  # known, at home
    assert vet_peer(_peer(LINK, tls=False), None, pins, _never) is None
    assert pins.all() == {"p1": PeerPin("plain")}


def test_l_19_8_2_over_https_the_states_of_19_6_apply_as_they_are() -> None:
    """[L-19.8-2] First sight pins, a known peer goes on, a changed one asks and is refused by default."""
    pins = MemoryPeerPins()
    first = vet_peer(_peer(LINK), A, pins, _never)
    assert first is not None and first.state == "first sight" and first.spki == A
    again = vet_peer(_peer(LINK), A, pins, _never)
    assert again is not None and again.state == "known"
    other = "cd" * 32
    asked: list[str] = []
    assert vet_peer(_peer(LINK, spki=other), other, pins, _refusing(asked)) is None
    assert asked == ["changed"]
    assert vet_peer(_peer(LINK, spki=other), other, pins, None) is None  # nobody to ask
    assert pins.all() == {"p1": PeerPin("tls", A)}


def test_l_19_8_2_no_grant_goes_in_the_clear_over_a_link() -> None:
    """[L-19.8-2] The grant goes to a link's peer over HTTPS, never over plain HTTP, never elsewhere."""

    class File:
        sha256 = A

    class Grant:
        grant = "g"

    chosen = [_peer(LINK), _peer(LINK, tls=False, uid="p2"), _peer(FAR, uid="p3"), _peer(HOME, tls=False, uid="p4")]
    got = peer_sources(File(), chosen, Grant())  # type: ignore[arg-type]
    assert [s.url.split("/")[2] for s in got] == [f"{LINK}:47116", f"{HOME}:47116"]
    assert got[0].url.startswith("https://") and got[0].headers == {"Lantern-Grant": "g"}


def test_l_19_8_3_a_permit_goes_to_a_link_s_console_only_once_open() -> None:
    """[L-19.8-3] [L-27.5-7] Without its server too: closed by default, HTTPS alone."""
    kept = KeptPermit("s1", b"k" * 32, "permit", (A,), 2_000_000_000, 1_900_000_000, "root", "account", peers=True)
    found = [_peer(LINK), _peer(LINK, tls=False, uid="p2"), _peer(HOME, uid="p3")]
    assert [h.peer.address for h in holders_of(kept, found) if h.peer] == [HOME]
    assert [h.peer.address for h in holders_of(kept, found, link=True) if h.peer] == [LINK, HOME]


# The peer.


def _tls(tmp_path: Path) -> ssl.SSLContext:
    pytest.importorskip("cryptography")
    from hostile_server import make_certificate

    cert, key = make_certificate("Noor")
    (tmp_path / "peer.crt").write_text(str(cert), encoding="ascii")
    (tmp_path / "peer.key").write_text(str(key), encoding="ascii")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tmp_path / "peer.crt", tmp_path / "peer.key")
    return ctx


def _refusal(peer: Peer, remote: str) -> str | None:
    """Why a peer turns `remote` away before it reads its grant: "link" (HTTPS alone there), "networks" (not one
    of its own); None when it goes on to judge the grant."""
    path = f"/lantern/v1/blobs/sha256/{A}"
    try:
        peer.answer(ServerRequest("GET", path, {}, Headers({}), b"", target=path, remote=remote))
    except ProblemError as e:
        if e.status == 403 and e.code == "forbidden" and "link between two devices" in (e.detail or ""):
            return "link"
        if e.status == 403 and e.code == "forbidden" and "own networks" in (e.detail or ""):
            return "networks"
    return None


ASK = json.dumps({"schema": 1, "lantern": "discover", "peers": True}).encode()


def _limiter() -> Any:
    from lantern.server.pairing import Limiter

    return Limiter(10, 1.0)


def test_l_19_8_1_a_peer_without_a_certificate_neither_starts_nor_answers_on_a_link() -> None:
    """[L-19.8-1] Plain HTTP: no start at a link's address, no start with `links`, 403 and no reply to its devices."""
    with pytest.raises(ValueError, match="HTTPS only on a link"):
        Peer((LINK, 0), {}, {})
    with pytest.raises(ValueError, match="HTTPS only on a link"):
        Peer(("127.0.0.1", 0), {}, {}, links=True)
    plain = Peer(("127.0.0.1", 0), {}, {})
    try:
        assert plain.links is False
        assert _refusal(plain, LINK) == "link"
        assert _refusal(plain, HOME) is None
        assert plain.reply(ASK, LINK, _limiter()) is None
        assert plain.reply(ASK, HOME, _limiter()) is not None
    finally:
        plain.server_close()


def test_l_19_8_3_a_peer_answers_a_link_only_once_its_user_opened_one(tmp_path: Path) -> None:
    """[L-19.8-1] [L-19.8-3] HTTPS: closed by default, open with `links`; elsewhere stays out either way."""
    closed = Peer(("127.0.0.1", 0), {}, {}, tls=_tls(tmp_path), spki=A)
    try:
        assert _refusal(closed, LINK) == "networks"
        assert closed.reply(ASK, LINK, _limiter()) is None
        assert _refusal(closed, HOME) is None
    finally:
        closed.server_close()
    opened = Peer(("127.0.0.1", 0), {}, {}, tls=_tls(tmp_path), spki=A, links=True)
    try:
        assert _refusal(opened, LINK) is None  # then judged as any caller: by its grant
        assert opened.reply(ASK, LINK, _limiter()) is not None
        assert _refusal(opened, "169.253.255.255") == "networks" and _refusal(opened, "169.255.0.1") == "networks"
        assert _refusal(opened, FAR) == "networks"
        assert opened.reply(ASK, FAR, _limiter()) is None
    finally:
        opened.server_close()
