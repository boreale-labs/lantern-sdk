"""Where discovery listens: the LAN interface by default, every interface only when asked."""

from __future__ import annotations

import ipaddress
import socket

from demo import make_lantern
from lantern import discovery
from lantern._net import UdpListeners, lan_address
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
