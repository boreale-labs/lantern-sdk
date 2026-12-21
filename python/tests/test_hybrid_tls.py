"""SPEC.md § 2, L-2-12: the client leaves its TLS library able to offer the hybrid post-quantum exchange.

The library's own groups are the setting (no `set_ecdh_curve`, no `set_groups`): the ClientHello a context
sends names `X25519MLKEM768` (0x11EC) whenever the OpenSSL Python is linked with has it, which is OpenSSL 3.5
and later. Nothing is asserted of an older OpenSSL: it has no such exchange (the SDK's documentation says so)."""

from __future__ import annotations

import socket
import ssl
import threading
from collections.abc import Callable

import pytest

from lantern.client.tls import unverified_context, verified_context

X25519MLKEM768 = 0x11EC
SUPPORTED_GROUPS = 0x000A

needs_openssl_3_5 = pytest.mark.skipif(
    ssl.OPENSSL_VERSION_INFO < (3, 5),
    reason=f"{ssl.OPENSSL_VERSION} has no ML-KEM: the platform's limit, not the SDK's",
)


def _groups(hello: bytes) -> list[int]:
    """The supported_groups of a ClientHello record (RFC 8446 § 4.1.2, § 4.2.7)."""
    assert hello[0] == 0x16 and hello[5] == 0x01, "a TLS handshake record holding a ClientHello"
    body = hello[9:]  # after the record header (5) and the handshake header (4)
    position = 2 + 32  # legacy_version, random
    position += 1 + body[position]  # session id
    position += 2 + int.from_bytes(body[position : position + 2], "big")  # cipher suites
    position += 1 + body[position]  # compression methods
    end = position + 2 + int.from_bytes(body[position : position + 2], "big")
    position += 2
    while position < end:
        kind = int.from_bytes(body[position : position + 2], "big")
        size = int.from_bytes(body[position + 2 : position + 4], "big")
        if kind == SUPPORTED_GROUPS:
            data = body[position + 6 : position + 4 + size]
            return [int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2)]
        position += 4 + size
    return []


def _client_hello(context: ssl.SSLContext) -> bytes:
    """What `context` sends first to a server that never answers."""
    listener = socket.create_server(("127.0.0.1", 0))
    seen: list[bytes] = []

    def accept() -> None:
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(5)
            seen.append(connection.recv(16384))

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    plain = socket.create_connection(listener.getsockname(), timeout=5)
    try:
        with pytest.raises((ssl.SSLError, OSError)):
            context.wrap_socket(plain, server_hostname="localhost")
    finally:
        plain.close()
    thread.join(10)
    listener.close()
    return seen[0]


@needs_openssl_3_5
@pytest.mark.parametrize("make", [verified_context, unverified_context], ids=["verified", "unverified"])
def test_the_client_offers_the_hybrid_post_quantum_exchange(make: Callable[[], ssl.SSLContext]) -> None:
    groups = _groups(_client_hello(make()))
    assert X25519MLKEM768 in groups, f"supported_groups {[hex(g) for g in groups]}"
