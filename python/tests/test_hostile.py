"""The Python client against the malicious test server (tools/hostile_server.py):
for each scenario, the client refuses what it must, and sends nothing it must not."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest

import lantern
from fakes import FakeTransport
from hostile_server import FILE, FILE_SHA256, SCENARIOS, HostileServer, message_picture, scenarios
from lantern import homebrew as hb
from lantern.asks import PairingProgress
from lantern.client import LanternClient
from lantern.discovery import FoundPeer
from lantern.models import App, QueuePlace
from lantern.pickups import pickup_action
from lantern.signatures import DeviceKey
from lantern.static import StaticLibrary
from lantern.transfers import read_pace

AGENT = "LanternHostileTest/1.0"
KEY = DeviceKey(bytes(range(32)))  # a fictional device's


def needs_tls(scenario: str) -> None:
    if SCENARIOS[scenario].tls:
        pytest.importorskip("cryptography")


@pytest.fixture
def hostile(request: pytest.FixtureRequest) -> Iterator[HostileServer]:
    scenario: str = request.param
    needs_tls(scenario)
    with HostileServer(scenario) as server:
        yield server


def client(server: HostileServer, **options: object) -> LanternClient:
    options.setdefault("token", server.token)
    return LanternClient(server.url, user_agent=AGENT, platform="switch", **options)  # type: ignore[arg-type]


def the_app(c: LanternClient) -> App:
    return c.apps().items[0]


COVERED = {
    "spki-wrong",
    "key-changed",
    "manifest-dotdot",
    "manifest-relative",
    "manifest-outside",
    "newer-schema",
    "oversized-document",
    "deep-document",
    "long-string",
    "page-too-long",
    "manifest-too-long",
    "bad-digest",
    "wrong-bytes",
    "extra-bytes",
    "truncated",
    "wrong-content-range",
    "small-order-key",
    "expired-challenge",
    "replayed-challenge",
    "pairing-elsewhere",
    "pairing-interval",
    "pairing-state",
    "redirect",
    "later-for-ever",
    "maintenance-hostile",
    "queue-hostile",
    "pickups-hostile",
    "companions-hostile",
    "forged-grant",
    "expired-grant",
    "oversized-event",
    "mirror-wrong-bytes",
    "mirror-url-injection",
    "file-url-injection",
    "static-newer-schema",
    "public-peer",
    "upload-chunk-size",
    "message-image",
    "sources-hostile",
}


def test_every_scenario_is_tested() -> None:
    assert set(SCENARIOS) == COVERED
    # What `--list` gives runs in every library; a scenario some do not have yet is left out of it.
    listed, every = ({s["name"] for s in scenarios(every=e)} for e in (False, True))
    assert every == COVERED and every - listed == {s.name for s in SCENARIOS.values() if s.awaited}


@pytest.mark.parametrize("hostile", ["spki-wrong"], indirect=True)
def test_a_key_other_than_the_pinned_one(hostile: HostileServer) -> None:
    assert hostile.pin is not None
    with client(hostile, key=KEY, pin=hostile.pin) as c, pytest.raises(lantern.PinMismatch) as e:
        c.handshake()
    assert e.value.pinned == hostile.pin and e.value.seen == hostile.other_pin
    assert hostile.requests == []  # nothing was sent over the connection


@pytest.mark.parametrize("hostile", ["spki-wrong"], indirect=True)
def test_a_key_other_than_the_pinned_one_over_httpx(hostile: HostileServer) -> None:
    pytest.importorskip("httpx")
    from lantern.client.httpx_transport import HttpxTransport

    assert hostile.pin is not None
    with client(hostile, transport=HttpxTransport(pin=hostile.pin)) as c, pytest.raises(lantern.PinMismatch):
        c.handshake()
    assert hostile.requests == []


@pytest.mark.parametrize("hostile", ["key-changed"], indirect=True)
def test_a_key_that_changed(hostile: HostileServer) -> None:
    assert hostile.pin is not None
    with client(hostile, key=KEY, pin=hostile.pin) as c:
        assert c.handshake().uid
        with pytest.raises(lantern.PinMismatch):
            c.apps()
    assert [r["path"] for r in hostile.requests] == ["/.well-known/lantern"]


@pytest.mark.parametrize("hostile", ["manifest-dotdot", "manifest-relative", "manifest-outside"], indirect=True)
def test_a_hostile_manifest(hostile: HostileServer) -> None:
    with client(hostile) as c:
        entry = c.homebrew_entry("org.example.paperlamp")
        assert hb.manifest_problems(hb.manifest_of(entry.package)) or hostile.scenario.name == "manifest-outside"
        with pytest.raises(hb.Refused):
            hb.install_plan(entry)


@pytest.mark.parametrize("hostile", ["newer-schema"], indirect=True)
def test_a_newer_schema(hostile: HostileServer) -> None:
    with client(hostile) as c:
        with pytest.raises(lantern.NewerSchema) as e:
            c.handshake()
        assert e.value.schema == 2 and c.hello is None
        with pytest.raises(lantern.NewerSchema):
            c.homebrew_entry("org.example.paperlamp")


@pytest.mark.parametrize(
    "hostile", ["oversized-document", "deep-document", "long-string", "page-too-long"], indirect=True
)
def test_documents_beyond_the_limits(hostile: HostileServer) -> None:
    with client(hostile) as c:
        c.handshake()
        with pytest.raises(lantern.DocumentError):
            c.apps()


@pytest.mark.parametrize("hostile", ["manifest-too-long"], indirect=True)
def test_a_manifest_beyond_the_limits(hostile: HostileServer) -> None:
    with client(hostile) as c, pytest.raises(lantern.DocumentError):
        c.homebrew_entry("org.example.paperlamp")


@pytest.mark.parametrize("hostile", ["bad-digest", "wrong-bytes", "extra-bytes"], indirect=True)
def test_a_download_that_is_not_its_document(hostile: HostileServer, tmp_path: Path) -> None:
    dest = tmp_path / "frost.nsp"
    with client(hostile) as c:
        app = the_app(c)
        with pytest.raises(lantern.IntegrityError):
            c.download_app(app, dest)
        with pytest.raises(lantern.IntegrityError):
            c.fetch(app.file, sha256=app.sha256, size=app.size)
    assert not dest.exists() and not (tmp_path / "frost.nsp.part").exists()


@pytest.mark.parametrize("hostile", ["later-for-ever"], indirect=True)
def test_a_wait_of_years(hostile: HostileServer, tmp_path: Path) -> None:
    with client(hostile) as c:
        app = the_app(c)
        with pytest.raises(lantern.SlowDown) as e:
            c.download_from(app, tmp_path / "frost.nsp")
    assert e.value.retry_after == 999999999
    assert read_pace(e.value.headers["Lantern-Pace"]) is None
    assert sum("/files/" in r["path"] for r in hostile.requests) == 1


@pytest.mark.parametrize("hostile", ["maintenance-hostile"], indirect=True)
def test_a_maintenance_that_is_wrong_everywhere(hostile: HostileServer, tmp_path: Path) -> None:
    with client(hostile) as c:
        app = the_app(c)
        for _ in range(3):
            with pytest.raises(lantern.InMaintenance) as e:
                c.download_from(app, tmp_path / "frost.nsp")
            said = e.value.maintenance
            assert (said.active, said.end, said.text, said.open) == (True, None, None, [])
            assert 598 <= e.value.retry_after <= 600
        c.handshake()  # the user asks: it says nothing of a maintenance, so that calls go on, with the token
        assert the_app(c) == app
    assert sum("/files/" in r["path"] for r in hostile.requests) == 1
    assert all(r["authorization"] for r in hostile.requests)


@pytest.mark.parametrize("hostile", ["queue-hostile"], indirect=True)
def test_a_place_that_is_wrong_everywhere(hostile: HostileServer, tmp_path: Path) -> None:
    told: list[QueuePlace] = []
    clock = [1000.0]

    def place(at: QueuePlace) -> bool:
        told.append(at)
        return len(told) < 3

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    with client(hostile, on_queue=place, sleep=sleep) as c:
        c.core.clock = lambda: clock[0]
        app = the_app(c)
        with pytest.raises(lantern.Queued) as e:
            c.download_app(app, tmp_path / "frost.nsp")
        assert told == [QueuePlace(state="waiting", retry=60, keep=120, priority=False)] * 3 and e.value.left
    assert clock[0] == 1120.0
    assert sum("/files/" in r["path"] for r in hostile.requests) == 3


@pytest.mark.parametrize("hostile", ["truncated"], indirect=True)
def test_a_truncated_download(hostile: HostileServer, tmp_path: Path) -> None:
    dest = tmp_path / "frost.nsp"
    with client(hostile) as c:
        app = the_app(c)
        with pytest.raises(lantern.TransportError):
            c.download_app(app, dest)
        assert not dest.exists() and (tmp_path / "frost.nsp.part").stat().st_size == app.size // 2
        c.download_app(app, dest)  # resumed with a Range, and checked whole
    assert hostile.requests[-1]["path"] == "/api/lantern/v1/files/f_frost"
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == app.sha256


@pytest.mark.parametrize("hostile", ["wrong-content-range"], indirect=True)
def test_a_wrong_content_range(hostile: HostileServer, tmp_path: Path) -> None:
    dest = tmp_path / "frost.nsp"
    with client(hostile) as c:
        app = the_app(c)
        (tmp_path / "frost.nsp.part").write_bytes(b"\x03" * 100)
        with pytest.raises(lantern.UnexpectedResponse):
            c.download_app(app, dest)
    assert not dest.exists()


@pytest.mark.parametrize("hostile", ["small-order-key"], indirect=True)
def test_a_forged_signature_of_a_small_order_key(hostile: HostileServer) -> None:
    with client(hostile) as c:
        entry = c.homebrew_entry("org.example.paperlamp")
    assert entry.signature is not None
    assert hb.verify_signature(entry) is False


@pytest.mark.parametrize("hostile", ["expired-challenge", "replayed-challenge"], indirect=True)
def test_a_signature_refused_again_and_again(hostile: HostileServer) -> None:
    expected = lantern.SignatureExpired if hostile.scenario.name == "expired-challenge" else lantern.SignatureReplayed
    with client(hostile, key=KEY) as c:
        with pytest.raises(expected) as e:
            c.handshake()
        assert e.value.accept_signature is not None and e.value.accept_signature.components[0] == "@method"
    assert len(hostile.requests) == 2  # signed again once, then given up


@pytest.mark.parametrize("hostile", ["pairing-elsewhere"], indirect=True)
def test_a_pairing_code_that_points_elsewhere(hostile: HostileServer) -> None:
    with client(hostile, token=None) as c, pytest.raises(lantern.DocumentError):
        c.pair("Lea's console", ["library"])
    assert [r["path"] for r in hostile.requests] == ["/.well-known/lantern", "/api/lantern/v1/pairing"]
    assert all(r["authorization"] is None for r in hostile.requests)


@pytest.mark.parametrize("hostile", ["pairing-interval"], indirect=True)
def test_a_pairing_interval_outside_1_to_60(hostile: HostileServer) -> None:
    # 0, -1, 61, 86400 and 1 TiB seconds, one per request: each one refused, none waited for or polled
    with client(hostile, token=None) as c:
        for _ in range(5):
            with pytest.raises((lantern.DocumentError, lantern.UnexpectedResponse)):
                c.pair("Lea's console", ["library"])
    assert [r["path"] for r in hostile.requests].count("/api/lantern/v1/pairing") == 5
    assert not any("/pairing/p_hostile" in r["path"] for r in hostile.requests)


@pytest.mark.parametrize("hostile", ["pairing-state"], indirect=True)
def test_a_pairing_state_that_cannot_be(hostile: HostileServer) -> None:
    # L-5.2-19, L-5.2-20: a time beyond a code's life, a negative one, a text, a state of 64 KiB, what is not JSON,
    # an array, a megabyte: each read as waiting, on the device's own count; then an end the server names wrongly
    shown: list[PairingProgress] = []
    with client(hostile, token=None) as c:
        pairing = c.pair("Lea's console", ["library"], key=False)
        with pytest.raises(lantern.Gone):
            c.wait_for_pairing(pairing, sleep=lambda s: None, on_progress=shown.append)
    assert [p.state for p in shown] == ["waiting"] * 7 + ["ended"]
    assert all(p.left is not None and 590 <= p.left <= 600 for p in shown[:-1]) and shown[-1].left is None
    assert [r["path"] for r in hostile.requests].count("/api/lantern/v1/pairing/p_hostile") == 8


@pytest.mark.parametrize("hostile", ["redirect"], indirect=True)
def test_a_redirect(hostile: HostileServer) -> None:
    with client(hostile) as c, pytest.raises(lantern.UnexpectedResponse):
        c.handshake()
    assert len(hostile.requests) == 1


@pytest.mark.parametrize("hostile", ["forged-grant", "expired-grant"], indirect=True)
def test_a_grant_that_does_not_verify(hostile: HostileServer, tmp_path: Path) -> None:
    peer_requests = FakeTransport(lambda r: (500, {}, b""))
    peer = FoundPeer("192.168.1.30", 47116, "/lantern", False, "a-peer", "Noor's console", 2, (hostile_uid(),))
    with client(hostile, peer_transport=peer_requests, peer_chooser=lambda q: "trust-once") as c:
        with pytest.raises(lantern.IntegrityError):
            c.grant(FILE_SHA256, len(FILE))
        got = c.download_from(the_app(c), tmp_path / "frost.nsp", peers=[peer])  # the server's file, then
        assert hashlib.sha256(got.read_bytes()).hexdigest() == FILE_SHA256
    assert peer_requests.requests == []  # the grant went to no peer


@pytest.mark.parametrize("hostile", ["public-peer"], indirect=True)
def test_a_peer_at_a_public_address(hostile: HostileServer, tmp_path: Path) -> None:
    peer_requests = FakeTransport(lambda r: (200, {}, FILE))
    peer = FoundPeer("203.0.113.9", 47116, "/lantern", True, "a-peer", "Noor's console", 2, (hostile_uid(),))
    with client(hostile, peer_transport=peer_requests, peer_chooser=lambda q: "trust-once") as c:
        got = c.download_from(the_app(c), tmp_path / "frost.nsp", peers=[peer])  # the server's file
        assert hashlib.sha256(got.read_bytes()).hexdigest() == FILE_SHA256
    assert peer_requests.requests == []  # the grant went to no public address
    assert not any(r["grant"] for r in hostile.requests)


def hostile_uid() -> str:
    from hostile_server import UID

    return UID


@pytest.mark.parametrize("hostile", ["oversized-event"], indirect=True)
def test_an_oversized_event(hostile: HostileServer) -> None:
    with client(hostile) as c:
        stream = c.events()
        assert next(stream).event == "ready"
        with pytest.raises(lantern.DocumentError):
            next(stream)
        with pytest.raises(StopIteration):
            next(stream)  # the stream is closed, not resumed


@pytest.mark.parametrize("hostile", ["mirror-wrong-bytes"], indirect=True)
def test_a_mirror_of_other_bytes(hostile: HostileServer, tmp_path: Path) -> None:
    dest = tmp_path / "frost.nsp"
    with client(hostile) as c:
        app = the_app(c)
        assert app.mirrors
        got = c.download_from(app, dest)
    assert hashlib.sha256(got.read_bytes()).hexdigest() == app.sha256
    paths = [(r["path"], r["authorization"]) for r in hostile.requests if r["method"] == "GET"]
    assert ("/mirror/f_frost", None) in paths  # tried, without the token (L-19.1-2)
    assert paths[-1][0] == "/api/lantern/v1/files/f_frost"  # then the server's
    assert not (tmp_path / "frost.nsp.part").exists()


@pytest.mark.parametrize("hostile", ["sources-hostile"], indirect=True)
def test_sources_that_lie_or_lead_elsewhere(hostile: HostileServer, tmp_path: Path) -> None:
    """[L-19.7-5] [L-19.7-7] [L-19.7-8] [L-19.7-9] [L-19.7-11]"""
    with client(hostile) as c:
        app = the_app(c)
        got = c.download_from(app, tmp_path / "frost.nsp")
    assert hashlib.sha256(got.read_bytes()).hexdigest() == app.sha256
    asked = [r for r in hostile.requests if r["path"].startswith("/source/")]
    assert [r["path"] for r in asked] == ["/source/moved", "/source/half", "/source/other"]
    assert all(r["grant"] and r["authorization"] is None for r in asked)
    assert not any(r["path"].startswith("/elsewhere/") for r in hostile.requests)
    assert hostile.requests[-1]["path"] == "/api/lantern/v1/files/f_frost" and hostile.requests[-1]["grant"] is None
    assert not (tmp_path / "frost.nsp.part").exists()


@pytest.mark.parametrize("hostile", ["mirror-url-injection"], indirect=True)
def test_a_mirror_url_with_a_control_character(hostile: HostileServer, tmp_path: Path) -> None:
    dest = tmp_path / "frost.nsp"
    with client(hostile) as c:
        app = the_app(c)
        assert app.mirrors is not None and len(app.mirrors) == 3
        got = c.download_from(app, dest)
    assert hashlib.sha256(got.read_bytes()).hexdigest() == app.sha256
    assert not any(r["injected"] for r in hostile.requests)  # no header smuggled into a request
    paths = [r["path"] for r in hostile.requests if r["method"] == "GET"]
    assert paths[-1] == "/api/lantern/v1/files/f_frost"  # the server's file, in the end


@pytest.mark.parametrize("hostile", ["file-url-injection"], indirect=True)
def test_a_file_path_with_a_control_character(hostile: HostileServer, tmp_path: Path) -> None:
    with client(hostile) as c:
        apps = c.apps().items
        assert len(apps) == 5
        for i, a in enumerate(apps):
            with pytest.raises(lantern.LanternError):
                c.download_from(a, tmp_path / f"f{i}.nsp", mirrors=False)
    assert not any(r["injected"] for r in hostile.requests)  # no header smuggled into a request
    assert all(" " not in r["path"] and all(0x20 < ord(ch) < 0x7F for ch in r["path"]) for r in hostile.requests)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("hostile", ["static-newer-schema"], indirect=True)
def test_a_static_library_of_a_newer_schema(hostile: HostileServer) -> None:
    with StaticLibrary(hostile.url + "static/") as s:
        with pytest.raises(lantern.NewerSchema):
            s.handshake()
        assert s.hello is None
        with pytest.raises(lantern.NewerSchema):
            list(s.iter_apps("switch"))
    assert all(r["method"] == "GET" and r["authorization"] is None for r in hostile.requests)


@pytest.mark.parametrize("hostile", ["upload-chunk-size"], indirect=True)
def test_a_chunk_size_beyond_the_bound(hostile: HostileServer, tmp_path: Path) -> None:
    """A chunk_size of 1 TiB, in the start and in the HEAD: refused where read, no chunk sent (L-13)."""
    source = tmp_path / "save.bin"
    source.write_bytes(bytes(10))
    with client(hostile) as c:
        with pytest.raises(lantern.UnexpectedResponse):
            c.upload_save("0100ABCD00010000", source)
        with pytest.raises(lantern.UnexpectedResponse):
            c.upload_save("0100ABCD00010000", source, resume=hostile.url + "api/lantern/v1/uploads/u_hostile")
    assert not [r for r in hostile.requests if r["method"] == "PATCH"]


@pytest.mark.parametrize("hostile", ["pickups-hostile"], indirect=True)
def test_games_left_that_are_not_for_this_console(hostile: HostileServer) -> None:
    """L-23.3-7, L-23.4-1: they are skipped, and no error."""
    with client(hostile) as c:
        found = list(c.iter_pickups(console="current", state="open"))
        does = {p.id: pickup_action(p, "d_me", "ask") for p in found}
    assert does.pop("pk_right") == "ask" and set(does.values()) == {"skip"}
    assert sum("/pickups" in r["path"] for r in hostile.requests) == 1


@pytest.mark.parametrize("hostile", ["companions-hostile"], indirect=True)
def test_companions_that_are_not_ones(hostile: HostileServer) -> None:
    """L-26.3-1, and an invitation of another server than the one asked for."""
    with client(hostile) as c:
        found = c.companions()
        assert [(there.name, there.urls) for there in found] == [("Holiday house", ["https://holidays.example.org"])]
        with pytest.raises(lantern.UnexpectedResponse):
            c.companion_invitation(found[0].uid)


@pytest.mark.parametrize("hostile", ["message-image"], indirect=True)
def test_a_message_whose_image_is_not_the_one_said(hostile: HostileServer) -> None:
    """L-5.9-38: the message is shown without it, and no error."""
    with client(hostile) as c:
        found = c.messages().items
        assert len(found) == 6 and all(m.body and m.image is not None for m in found)
        shown = {m.id: c.message_image(m.image) for m in found if m.image is not None}
    assert shown.pop("m_right") == message_picture()
    assert set(shown.values()) == {None}
    assert not any(r["path"].startswith("/elsewhere/") for r in hostile.requests)
