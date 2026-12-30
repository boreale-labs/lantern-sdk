"""The listening thread: it serves whatever the descriptors' numbers are, and it never stops in silence."""

from __future__ import annotations

import contextlib
import logging
import os
import socket
import threading
from collections.abc import Iterator

import pytest

from demo import make_lantern
from lantern import _net, discovery
from lantern._net import UdpListeners
from lantern.server.discovery import DiscoveryResponder

#: What `select()` cannot watch: a descriptor numbered this or more.
FD_SETSIZE = 1024


@pytest.fixture
def high_descriptors() -> Iterator[None]:
    """Every descriptor below FD_SETSIZE taken: the next socket opened is numbered above it, as in a loaded server."""
    resource = pytest.importorskip("resource")  # no such limit, nor such numbers, on Windows
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = FD_SETSIZE + 256
    if hard != resource.RLIM_INFINITY and hard < wanted:
        pytest.skip(f"this system allows {hard} descriptors")
    if soft != resource.RLIM_INFINITY and soft < wanted:
        resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
    taken: list[int] = []
    try:
        while not taken or taken[-1] < FD_SETSIZE:
            taken.append(os.open(os.devnull, os.O_RDONLY))
        yield
    finally:
        for descriptor in taken:
            os.close(descriptor)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def _pong(data: bytes, source: tuple[str, int], sock: socket.socket) -> None:
    sock.sendto(b"pong:" + data, source)


def _ask(port: int, data: bytes) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(data, ("127.0.0.1", port))
        return client.recvfrom(64)[0]


def test_a_server_and_a_search_work_above_descriptor_1024(high_descriptors: None) -> None:
    app = make_lantern()
    responder = DiscoveryResponder(app, 8443, host="127.0.0.1", port=0).start()
    try:
        assert responder._listeners.sockets[0].fileno() >= FD_SETSIZE
        found = discovery.discover(["127.0.0.1"], port=responder.port, timeout=1.0)
    finally:
        responder.stop()
    assert [f.uid for f in found] == [app.uid]


class _FailsOnce(_net.Selector):  # type: ignore[misc, valid-type]
    failures = 1

    def select(self, timeout: float | None = None) -> list[object]:
        if type(self).failures:
            type(self).failures -= 1
            raise OSError("no buffer space")
        return super().select(timeout)  # type: ignore[no-any-return]


def test_an_error_is_logged_and_listening_starts_again(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(_net, "Selector", _FailsOnce)
    listeners = UdpListeners(0, "127.0.0.1", _pong, size=64)
    listeners.start()
    try:
        assert _ask(listeners.port, b"still there?") == b"pong:still there?"
    finally:
        listeners.close()
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert "no buffer space" in caplog.text


def test_a_datagram_that_breaks_the_handler_is_logged_and_the_next_is_served(caplog: pytest.LogCaptureFixture) -> None:
    def handler(data: bytes, source: tuple[str, int], sock: socket.socket) -> None:
        if data == b"break":
            raise RuntimeError("handler broke")
        _pong(data, source, sock)

    listeners = UdpListeners(0, "127.0.0.1", handler, size=64)
    listeners.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.sendto(b"break", ("127.0.0.1", listeners.port))
        assert _ask(listeners.port, b"next") == b"pong:next"
    finally:
        listeners.close()
    assert "handler broke" in caplog.text


def test_a_socket_closed_under_it_ends_the_thread_and_says_so(caplog: pytest.LogCaptureFixture) -> None:
    listeners = UdpListeners(0, "127.0.0.1", _pong, size=64)
    with contextlib.suppress(OSError):
        listeners.sockets[0].close()
    listeners.start()
    listeners._thread.join(3)
    assert not listeners._thread.is_alive()
    assert "stopped listening" in caplog.text
    listeners.close()


def test_closing_it_says_nothing(caplog: pytest.LogCaptureFixture) -> None:
    listeners = UdpListeners(0, "127.0.0.1", _pong, size=64)
    listeners.start()
    listeners.close()
    assert not any(t is listeners._thread for t in threading.enumerate())
    assert caplog.records == []
