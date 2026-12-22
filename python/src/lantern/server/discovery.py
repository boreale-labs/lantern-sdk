"""LAN discovery, on the server's side (SPEC.md § 4.1): the reply to a
client's datagram, a responder on UDP 47115, and a DNS-SD advertisement
(`_lantern._tcp`, the `dnssd` extra).

    responder = DiscoveryResponder(app, https_port=443).start()  # on the LAN interface;
    # host="0.0.0.0" to hear every interface
    ...
    responder.stop()

A server answers only a datagram it can read, only to addresses of local
networks (L-4.1-2), a few times a second at most per address (L-4.1-3),
with its handshake's uid, base and versions and its HTTPS port (L-4.1-1).
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import socket
from collections.abc import Sequence
from typing import Any

from lantern._base import SCHEMA, JSONValue
from lantern._net import LAN_PREFIX, UdpListeners
from lantern.discovery import PORT, SERVICE, IPVersion, dnssd_addresses, open_zeroconf
from lantern.limits import DATAGRAM, NAME, clip
from lantern.server.app import LanternApp
from lantern.server.pairing import Limiter


def discovery_reply(app: LanternApp, https_port: int, data: bytes, address: str, limiter: Limiter) -> bytes | None:
    """The reply to one datagram from `address`, or None to stay silent."""
    if len(data) > DATAGRAM:
        return None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.is_global:
        return None  # not from a local network
    try:
        doc: JSONValue = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(doc, dict) or doc.get("lantern") != "discover":
        return None
    schema = doc.get("schema")
    if not isinstance(schema, int) or isinstance(schema, bool) or schema != SCHEMA:
        return None  # not a request this server can read (SPEC.md § 3.2)
    if limiter.hit(address):
        return None
    reply = {
        "schema": SCHEMA,
        "lantern": "server",
        "uid": app.uid,
        "name": clip(app.name, NAME),
        "port": https_port,
        "base": app.base,
        "versions": [1],
    }
    raw = json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode()
    return raw if len(raw) <= DATAGRAM else None


class DiscoveryResponder:
    """Answers discovery datagrams on UDP `port` (47115) in a thread."""

    def __init__(
        self,
        app: LanternApp,
        https_port: int,
        *,
        port: int = PORT,
        host: str | None = None,
        prefix: int = LAN_PREFIX,
    ) -> None:
        """`host` None (the default): the LAN interface, on its own address and on the broadcast ones, its
        network's and 255.255.255.255 (`prefix`: the network's size, 24 for a home network). Another value is
        bound as given: "0.0.0.0" to hear every interface, "127.0.0.1" to hear this machine alone."""
        self.app, self.https_port = app, https_port
        self.limiter = Limiter(5, 1.0)
        self._listeners = UdpListeners(port, host, self._answer, size=DATAGRAM + 1, prefix=prefix)
        self.port: int = self._listeners.port

    def start(self) -> DiscoveryResponder:
        self._listeners.start()
        return self

    def _answer(self, data: bytes, peer: tuple[str, int], sock: socket.socket) -> None:
        reply = discovery_reply(self.app, self.https_port, data, peer[0], self.limiter)
        if reply is not None:
            with contextlib.suppress(OSError):
                sock.sendto(reply, peer)

    def stop(self) -> None:
        self._listeners.close()


def advertise_dnssd(
    app: LanternApp,
    https_port: int,
    address: str | Sequence[str],
    *,
    interfaces: Any = None,
    ip_version: IPVersion = "all",
) -> Any:
    """Advertises the server with DNS-SD as `_lantern._tcp` (L-4.1-4), with the
    TXT keys uid, path and v; gives the zeroconf.Zeroconf to close() when the
    server stops. `address` is one address or several, IPv4 and IPv6 alike (a
    dual-stack server gives both); the advertisement answers on IPv4 and IPv6
    (`ip_version`). Needs the `dnssd` extra (the zeroconf package)."""
    try:
        from zeroconf import ServiceInfo
    except ImportError as e:  # pragma: no cover - the extra is missing
        raise ImportError("DNS-SD needs the dnssd extra: pip install 'lantern-protocol[dnssd]'") from e
    label = "".join(c if c.isalnum() or c in " -" else "-" for c in app.name)[:63].strip() or "Lantern"
    info = ServiceInfo(
        SERVICE,
        f"{label}.{SERVICE}",
        addresses=dnssd_addresses(address),
        port=https_port,
        properties={"uid": app.uid, "path": app.base, "v": "1"},
    )
    zc = open_zeroconf(interfaces, ip_version)
    zc.register_service(info)
    return zc
