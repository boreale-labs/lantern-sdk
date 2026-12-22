"""Where discovery listens: the LAN interface by default, every interface only when asked."""

from __future__ import annotations

import ipaddress
import socket
import sys
import time

import pytest

from demo import make_lantern
from lantern import discovery, ed25519
from lantern import peer as peer_module
from lantern._net import LIMITED_BROADCAST, UdpListeners, lan_address
from lantern.peer import Peer
from lantern.server.discovery import DiscoveryResponder


def _handler(data: bytes, source: tuple[str, int], sock: socket.socket) -> None:
    sock.sendto(b"pong:" + data, source)


def test_the_lan_address_is_an_ipv4_one() -> None:
    assert isinstance(ipaddress.ip_address(lan_address()), ipaddress.IPv4Address)


def test_by_default_it_listens_on_the_lan_interface_and_not_on_every_one() -> None:
    listeners = UdpListeners(0, None, _handler, size=64)
    try:
        bound = [s.getsockname()[0] for s in listeners.sockets]
        assert bound[0] == lan_address()
        assert "0.0.0.0" not in bound
    finally:
        listeners.close()


def test_a_host_asked_for_is_bound_as_given() -> None:
    listeners = UdpListeners(0, "127.0.0.1", _handler, size=64)
    try:
        assert [s.getsockname()[0] for s in listeners.sockets] == ["127.0.0.1"]
        listeners.start()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(b"x", ("127.0.0.1", listeners.port))
            assert client.recvfrom(64)[0] == b"pong:x"
    finally:
        listeners.close()


def test_every_interface_is_an_explicit_choice() -> None:
    every = str(ipaddress.IPv4Address(0))  # the caller's choice: the address of "every interface"
    listeners = UdpListeners(0, every, _handler, size=64)
    try:
        assert listeners.sockets[0].getsockname()[0] == every
        assert len(listeners.sockets) == 1
    finally:
        listeners.close()


def test_the_default_responder_answers_a_client_on_the_lan_address() -> None:
    responder = DiscoveryResponder(make_lantern(), 8443, port=0).start()
    try:
        found = discovery.discover([lan_address()], port=responder.port, timeout=1.0)
        assert [f.port for f in found] == [8443]
    finally:
        responder.stop()


# Both ends with their defaults: the client's datagram goes to a broadcast address, and the responder has to hear it.
# A broadcast sent from this machine is looped back to it, so one host is enough.
on_a_network = pytest.mark.skipif(
    ipaddress.ip_address(lan_address()).is_loopback, reason="no network interface to broadcast on"
)


@on_a_network
def test_the_default_responder_hears_the_default_client() -> None:
    app = make_lantern()
    responder = DiscoveryResponder(app, 8443, port=0).start()
    try:
        found = discovery.discover(port=responder.port, timeout=1.0)
    finally:
        responder.stop()
    assert [(f.uid, f.port) for f in found] == [(app.uid, 8443)]


@on_a_network
@pytest.mark.skipif(sys.platform != "linux", reason="known to bind 255.255.255.255 on Linux only")
def test_the_default_responder_hears_the_limited_broadcast() -> None:
    """What the other languages' clients send to when they are given no address."""
    app = make_lantern()
    responder = DiscoveryResponder(app, 8443, port=0).start()
    try:
        found = discovery.discover([LIMITED_BROADCAST], port=responder.port, timeout=1.0)
    finally:
        responder.stop()
    assert [(f.uid, f.port) for f in found] == [(app.uid, 8443)]


@on_a_network
@pytest.mark.skipif(sys.platform != "linux", reason="known to bind 255.255.255.255 on Linux only")
def test_a_limited_broadcast_from_another_network_is_dropped() -> None:
    """255.255.255.255 belongs to no interface: hearing it must not open the ones that are not the LAN's."""
    heard: list[bytes] = []
    listeners = UdpListeners(0, None, lambda data, source, sock: heard.append(data), size=64)
    network = listeners._network
    listeners.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            listeners._network = ipaddress.IPv4Network("198.51.100.0/24")  # this machine is now a stranger to it
            client.sendto(b"stranger", (LIMITED_BROADCAST, listeners.port))
            time.sleep(0.5)
            assert heard == []
            listeners._network = network
            client.sendto(b"neighbour", (LIMITED_BROADCAST, listeners.port))
            deadline = time.monotonic() + 2
            while not heard and time.monotonic() < deadline:
                time.sleep(0.01)
            assert heard == [b"neighbour"]
    finally:
        listeners.close()


@on_a_network
def test_the_default_peer_hears_the_default_search(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(peer_module, "is_private", lambda address: True)  # wherever this machine is
    peer = Peer(("127.0.0.1", 0), {}, {"shelf": ed25519.public_key(bytes(32))}, name="Noor's console")
    listeners = peer.discovery(0)
    try:
        found = discovery.discover_peers(port=listeners.port, timeout=1.0)
        assert [(p.name, p.port) for p in found] == [("Noor's console", peer.port)]
    finally:
        listeners.close()
        peer.server_close()


def test_where_a_search_sends_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discovery, "lan_address", lambda: "192.0.2.10")
    assert discovery._targets(None) == (LIMITED_BROADCAST, "192.0.2.255")
    assert discovery._targets(["192.0.2.7"]) == ["192.0.2.7"]
    monkeypatch.setattr(discovery, "lan_address", lambda: "127.0.0.1")
    assert discovery._targets(None) == (LIMITED_BROADCAST,)
