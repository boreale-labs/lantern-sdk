"""Where a LAN-facing socket listens. Internal to `lantern`.

By default a discovery socket listens on the machine's LAN interface only (never on every interface, so a VPN, a
container bridge or a public address of the machine does not hear it). Reaching every interface is an explicit
choice: the caller names it (`host="0.0.0.0"`).

A broadcast datagram (what a client's discovery sends, SPEC.md § 4.1) is delivered, on Linux and macOS, to a socket
bound to the very address it was sent to or to every interface, never to one bound to the machine's own address
(Windows delivers it to both). A client sends to its network's broadcast address (192.168.1.255) or to the limited one
(255.255.255.255), two addresses for the system. So the LAN is heard on three: the machine's own, its network's
broadcast one and the limited one. The limited one belongs to no interface: what comes to it from outside the LAN's
network is dropped, so it does not open the other interfaces."""

from __future__ import annotations

import contextlib
import ipaddress
import select
import socket
import threading
from collections.abc import Callable

# The LAN's usual size (a home network); a server on another prefix passes its own.
LAN_PREFIX = 24
#: The limited broadcast address: every host of the link, whatever its network.
LIMITED_BROADCAST = "255.255.255.255"

Handler = Callable[[bytes, tuple[str, int], socket.socket], None]


def lan_address() -> str:
    """This machine's IPv4 address on its LAN: the one a datagram to a public address would leave from (the
    system's routing is asked, nothing is sent). Loopback where there is no network."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))  # TEST-NET-1 (RFC 5737): the route is chosen, no packet leaves
        address: str = probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        probe.close()
    return address


class UdpListeners:
    """UDP sockets on one port, served by one thread, reading datagrams of up to `size` bytes. `host` None is
    the LAN interface (its address, its network's broadcast one and the limited broadcast, from that network);
    any other value is bound as given ("0.0.0.0" is every interface, "127.0.0.1" only this machine)."""

    def __init__(
        self,
        port: int,
        host: str | None,
        handler: Handler,
        *,
        size: int,
        prefix: int = LAN_PREFIX,
        reuse_port: bool = False,
    ) -> None:
        self._handler, self._size = handler, size
        address = lan_address() if host is None else host
        first = self._socket(address, port, reuse_port)
        self.sockets = [first]
        self.port: int = first.getsockname()[1]
        self._limited: socket.socket | None = None
        self._network = ipaddress.IPv4Network("0.0.0.0/0")  # what the limited broadcast is heard from
        if host is None and not ipaddress.ip_address(address).is_loopback:
            self._network = ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)
            # a system may refuse either (Windows hears both broadcasts on the first socket)
            with contextlib.suppress(OSError):
                self.sockets.append(self._socket(str(self._network.broadcast_address), self.port, reuse_port))
            with contextlib.suppress(OSError):
                self._limited = self._socket(LIMITED_BROADCAST, self.port, reuse_port)
                self.sockets.append(self._limited)
        self.address = address
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    @staticmethod
    def _socket(address: str, port: int, reuse_port: bool) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if reuse_port and hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.bind((address, port))
        except OSError:
            sock.close()
            raise
        return sock

    def getsockname(self) -> tuple[str, int]:
        """The address and port of the first socket (the LAN interface's, or the one asked for)."""
        name: tuple[str, int] = self.sockets[0].getsockname()
        return name

    def start(self) -> None:
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select(self.sockets, [], [], 0.25)
            except (OSError, ValueError):
                return  # closed
            for sock in ready:
                try:
                    data, source = sock.recvfrom(self._size)
                except OSError:
                    continue
                if sock is self._limited and ipaddress.ip_address(source[0]) not in self._network:
                    continue  # heard on another interface
                self._handler(data, source, sock)

    def close(self) -> None:
        self._stop.set()
        if self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(2)
        for sock in self.sockets:
            with contextlib.suppress(OSError):
                sock.close()
