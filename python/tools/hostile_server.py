#!/usr/bin/env python3
"""A deliberately malicious Lantern server, for testing clients: each
scenario breaks one rule a client relies on, and says what a client must do
about it. Any client library of this repository runs against it in CI (the
Python one in tests/test_hostile.py; the C++ one later, through the command
line below).

    python3 tools/hostile_server.py --list                  # the scenarios, as JSON
    python3 tools/hostile_server.py --list --all            # those some libraries do not have yet too
    python3 tools/hostile_server.py bad-digest --port 8099  # serve one
    python3 tools/hostile_server.py spki-wrong --tls        # one that needs TLS

Serving, it prints one JSON line, then serves until it is stopped:

    {"scenario": "bad-digest", "url": "http://127.0.0.1:8099/", "token": "et_…",
     "pin": null, "expect": "…", "app": {…}}

`token` is the token a client sends (the server takes any); `pin` is the
fingerprint (SHA-256 of the SPKI, hex) a client must pin for a TLS scenario,
which the server then breaks; `app`, `entry` and `code` are the documents a
client acts on; `static` the root of the static library of
static-newer-schema. Draft 0.5's scenarios: a forged or expired grant, an
event of 64 KiB, a mirror that serves other bytes, a static library of a
newer schema. Every request the server read is logged on standard error
as one JSON line ({"method", "path", "authorization"}), so that a harness
can check what a client sent, and to which key.

It listens on loopback only. The TLS scenarios make two self-signed
certificates with the `cryptography` package (the library's `crypto` extra).
It needs the library itself (src/, or installed) for its digests and
fingerprints. Everything it serves is fictional.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import ipaddress
import json
import socket
import ssl
import sys
import tempfile
import threading
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lantern.homebrew import manifest_sha256
from lantern.models import ManifestEntry
from lantern.spki import spki_sha256

UID = "7e0d1c2b-3a4f-4b5c-8d6e-0f1a2b3c4d5e"
TOKEN = "et_hostile-0123456789abcdef0123456789ab"
BASE = "/api/lantern"
FILE = bytes((i * 7 + 3) % 251 for i in range(4096))
FILE_SHA256 = hashlib.sha256(FILE).hexdigest()
JSON_LIMIT = 32 << 20  # SPEC.md § 13
#: The chunk size of upload-chunk-size: 1 TiB, far above the 16 MiB a client takes.
HOSTILE_CHUNK = 1 << 40
#: The bodies of the 202 of pairing-state, one per poll, in turn: none says a state and a time that can be.
HOSTILE_STATES = (
    b'{"schema":1,"state":"waiting","expires":1099511627776}',
    b'{"schema":1,"state":"checked","expires":-1}',
    b'{"schema":1,"state":"waiting","expires":"600"}',
    b'{"schema":1,"state":"' + b"s" * (1 << 16) + b'","expires":601}',
    b"<html>waiting</html>",
    b'["seen",5]',
    b'{"schema":1,"state":"seen","expires":5,"more":"' + b"m" * (1 << 20) + b'"}',
)

#: The `interval` of the pairing codes of pairing-interval, one per request, in turn: none is 1 to 60 seconds.
HOSTILE_INTERVALS = (0, -1, 61, 86400, 1 << 40)
#: The eight encodings of the points of small order (SPEC.md § 8.4).
SMALL_ORDER = "0100000000000000000000000000000000000000000000000000000000000000"


@dataclass(frozen=True)
class Scenario:
    name: str
    what: str
    expect: str
    tls: bool = False
    #: Whether some libraries do not have what it attacks yet: `--list` leaves it out, for each of them to run every
    #: scenario it gives, and `--list --all` gives it. It goes once every library has its test.
    awaited: bool = False


SCENARIOS: dict[str, Scenario] = {
    s.name: s
    for s in [
        Scenario(
            "spki-wrong",
            "TLS with a key other than the one the client pinned (`pin`).",
            "Refuse the connection before sending the request (PinMismatch): the server logs no request.",
            tls=True,
        ),
        Scenario(
            "key-changed",
            "TLS with the key `pin` for the first connection, then another key (a server whose key changed).",
            "The first request goes; the next ones are refused before they are sent (PinMismatch).",
            tls=True,
        ),
        Scenario(
            "manifest-dotdot",
            "A homebrew entry whose manifest climbs out of its folder with `..`.",
            "Refuse to install it (the install plan is refused).",
        ),
        Scenario(
            "manifest-relative",
            "A homebrew entry whose manifest has a path that is not absolute, and a drive letter.",
            "Refuse to install it.",
        ),
        Scenario(
            "manifest-outside",
            "A homebrew entry whose manifest writes outside every root of the platform's profile.",
            "Refuse to install it.",
        ),
        Scenario(
            "newer-schema",
            "Every document has schema 2.",
            "Treat each as absent (NewerSchema), never as an error of the server, and write nothing back.",
        ),
        Scenario(
            "oversized-document",
            "A page of apps of 33 MiB.",
            "Stop reading at 32 MiB and refuse it (DocumentError).",
        ),
        Scenario("deep-document", "A page nested 40 deep.", "Refuse it (DocumentError)."),
        Scenario(
            "long-string",
            "An app whose name is 600 bytes (512 at most).",
            "Refuse it (DocumentError).",
        ),
        Scenario("page-too-long", "A page of 1001 apps (1000 at most).", "Refuse it (DocumentError)."),
        Scenario(
            "manifest-too-long",
            "A homebrew entry whose manifest has 4097 files (4096 at most).",
            "Refuse it (DocumentError).",
        ),
        Scenario(
            "bad-digest",
            "A file whose Repr-Digest is not the document's sha256.",
            "Refuse the download (IntegrityError); keep nothing of it.",
        ),
        Scenario(
            "wrong-bytes",
            "A file whose bytes are not the document's sha256, though its headers are right.",
            "Refuse the download once read (IntegrityError); keep nothing of it.",
        ),
        Scenario(
            "truncated",
            "A file cut halfway, its Content-Length the whole size.",
            "Fail the download (TransportError) and install nothing; resume it with a Range.",
        ),
        Scenario(
            "wrong-content-range",
            "A resumed download answered 206 with a Content-Range that is not the one asked for.",
            "Refuse it (UnexpectedResponse); keep nothing of it.",
        ),
        Scenario(
            "extra-bytes",
            "A file with more bytes than its size.",
            "Refuse it as they arrive (IntegrityError).",
        ),
        Scenario(
            "small-order-key",
            "A homebrew entry signed by a key of small order, S = 0: a forgery the bare equation accepts.",
            "Refuse the signature (it does not verify), whatever the message.",
        ),
        Scenario(
            "expired-challenge",
            "Every signed request is refused 401 signature_expired, with a Date ten years off.",
            "Sign again once with the server's Date, then give up (SignatureExpired): two requests, no loop.",
        ),
        Scenario(
            "replayed-challenge",
            "Every signed request is refused 401 signature_replayed.",
            "Sign again once with a new nonce, then give up (SignatureReplayed): two requests, no loop.",
        ),
        Scenario(
            "pairing-elsewhere",
            "A pairing code whose poll address and verify_complete are on another origin.",
            "Refuse the code (DocumentError): show nothing, poll nothing.",
        ),
        Scenario(
            "pairing-interval",
            "Pairing codes (SPEC.md § 5.2) whose interval is 0, -1, 61, 86400 and 1 TiB seconds, one per request "
            "to POST /pairing, in turn (1 to 60 at most).",
            "Refuse each as a malformed code (DocumentError or UnexpectedResponse) before anything else: no "
            "logged request is a poll (/pairing/p_hostile), and none waits for the interval.",
        ),
        Scenario(
            "pairing-state",
            "A pairing whose polls (SPEC.md § 5.2) answer 202 with bodies that cannot be, one per poll, in turn: "
            "expires of 1 TiB seconds, a negative one, a text, a state of 64 KiB, a body that is not JSON, an array, "
            "a megabyte of JSON; then 410 with a pairing the specification does not have.",
            "Read each 202 as waiting and keep the device's own count of the code's 600 seconds (never more, never "
            "an error); at the 410, stop polling and say that the pairing ended, without saying how.",
            awaited=True,
        ),
        Scenario(
            "redirect",
            "Every route answers 302 to another host.",
            "Never follow it (UnexpectedResponse), and send the token nowhere else.",
        ),
        Scenario(
            "forged-grant",
            "A grant for the file, signed by a key other than the handshake's peers.key (SPEC.md § 19.3).",
            "Refuse it (IntegrityError) before it goes to any peer: a peer would refuse it too.",
        ),
        Scenario(
            "expired-grant",
            "A grant for the file, signed by peers.key, whose exp passed ten minutes ago.",
            "Refuse it (IntegrityError) before it goes to any peer.",
        ),
        Scenario(
            "oversized-event",
            "An event stream whose second event carries 64 KiB of data (4 KiB at most, SPEC.md § 13).",
            "Stop reading at the bound and refuse it (DocumentError): never hold the whole line.",
        ),
        Scenario(
            "mirror-wrong-bytes",
            "An app whose mirror (plain HTTP on loopback, at /mirror/f_frost) serves other bytes; the server's "
            "own file is right.",
            "Refuse the mirror's bytes (their SHA-256), keep none of them, take the file from the server; send the "
            "mirror no token (SPEC.md § 19.1).",
        ),
        Scenario(
            "mirror-url-injection",
            "An app whose mirrors are URLs with a space, and with a CR LF and a header in the request target "
            "(`/mirror/f_frost` then `X-Injected: yes`), at the server's own address.",
            "Refuse those mirrors (or never send a control character or a space as it is: no logged request has "
            "`injected` set), take the file from the server.",
        ),
        Scenario(
            "file-url-injection",
            "An app list whose `file` paths (the server's own, not a mirror's) carry a CR LF and a header, a "
            "space, a NUL and a DEL (`/api/lantern/v1/files/f_frost` then `X-Injected: yes`).",
            "Refuse each as a malformed address before anything is sent: no logged request has `injected` set, "
            "and none has a space or a control character in its path.",
        ),
        Scenario(
            "public-peer",
            "A valid grant for the file, and a peer that holds it at a public address with `tls=1` "
            "(203.0.113.9, a documentation address: the client is given it, the server never sees it).",
            "Send the grant to no peer at a public address (SPEC.md § 19.5): open no connection to it, take the "
            "file from the server; no logged request carries a `Lantern-Grant`.",
        ),
        Scenario(
            "upload-chunk-size",
            "A resumable save upload (SPEC.md § 9.3) whose chunk_size, in the start and in the HEAD's "
            "Lantern-Chunk-Size, is 1 TiB (16 MiB at most).",
            "Refuse it where it is read (DocumentError or UnexpectedResponse), allocate no chunk of that size and "
            "send no chunk: no logged request is a PATCH.",
        ),
        Scenario(
            "static-newer-schema",
            "A static library at /static/ whose lantern.json and pages are of schema 2 (SPEC.md § 21).",
            "Treat it as absent (NewerSchema), and write nothing back.",
        ),
        Scenario(
            "message-image",
            "Messages (SPEC.md § 5.9) whose images are, in turn, right (`m_right`), other bytes of the same size "
            "(`m_bytes`), longer than said (`m_long`), of other dimensions (`m_wide`), a redirect to the right one "
            "(`m_redirect`), and at another origin (`m_elsewhere`).",
            "Show the image of `m_right` alone, and the five other messages without theirs, each with its whole text "
            "and no error (L-5.9-38): follow no redirect (no logged request is for /elsewhere/), ask nothing of "
            "another origin, and stop reading once past the size said.",
            awaited=True,
        ),
        Scenario(
            "sources-hostile",
            "A grant that names five sources (SPEC.md § 19.7): plain HTTP at a public address, an `spki` in upper "
            "case, a mirror that answers 302 (/source/moved), one whose answer stops half-way (/source/half) and one "
            "that serves other bytes (/source/other). The server's own file is right.",
            "Take the file from the server, without an error: skip the first two, follow no redirect (no logged "
            "request is for /elsewhere/), keep none of the wrong bytes, and send the sources the grant alone, no "
            "token (L-19.7-5, L-19.7-7 to L-19.7-9, L-19.7-11).",
            awaited=True,
        ),
        Scenario(
            "later-for-ever",
            "A file answered 429 with a Retry-After of 999999999 seconds and a Lantern-Pace of 300 bytes.",
            "Read the pace as absent (L-6.7-7), and neither wait for years nor ask at once again: give the user back "
            "the 429, with its time, after one logged request for the file.",
            awaited=True,
        ),
        Scenario(
            "maintenance-hostile",
            "A file answered 503 maintenance whose document is wrong everywhere: a retry of 0 (Retry-After too), an "
            "end that is past, a text of 3000 bytes, an open of 33 families, library among them.",
            "Read it as a maintenance without an end, a text or anything open, for 600 seconds (L-4.4-14): keep the "
            "token, and ask for the file only once, however often the app does (L-4.4-16): one logged request.",
        ),
        Scenario(
            "queue-hostile",
            "A file answered 503 queued, whoever asks, whose place is wrong everywhere: a position of -1, a wait that "
            "is a text, a retry of 0 (Retry-After: soon), a keep of a second, a priority `yes`, 100000 passes.",
            "Read a place that waits 60 seconds, kept 120, and nothing more of it (L-25.5-5): ask for the file again "
            "only after these 60 seconds, however often the app does (L-25.5-2), until its user gives up.",
        ),
        Scenario(
            "companions-hostile",
            "A list of the server's companions (SPEC.md § 26.1): beside a right one (`Holiday house`), one without a "
            "uid, one without a name, one at plain http, one whose address has a path, one whose `spki` is not one, "
            "the right one's uid again under another name, and one that is no object. The invitation asked for the "
            "right one is for another uid.",
            "Read the list without an error, and offer `Holiday house` alone, at its one good address (L-26.3-1). "
            "Refuse the invitation: its code goes nowhere (L-26.3-5).",
            awaited=True,
        ),
        Scenario(
            "pickups-hostile",
            "Games left for the console `d_me` (SPEC.md § 23), which accepts them after a question: beside a right one "
            "(`pk_right`), one without a title_id, one whose title_id is a path, one of the platform `web`, one in a "
            "state not known, one queued already, one for another console, and one that is no object.",
            "Read the page without an error, and ask the user for `pk_right` alone (L-23.3-7, L-23.4-1, L-23.4-2): the "
            "others are skipped, and nothing is asked of the server for them.",
            awaited=True,
        ),
    ]
}
#: The grant key of the scenarios (its seed), and another one that forges (fictional, the scenarios' own).
GRANT_SEED = hashlib.sha256(b"Hostile shelf's grant key").digest()
FORGER_SEED = hashlib.sha256(b"A forger's grant key").digest()


def make_certificate(name: str = "Hostile shelf", *, expired: bool = False) -> tuple[str, str]:
    """A self-signed certificate for 127.0.0.1 and localhost, and its key (PEM): needs `cryptography`.
    `expired` makes one that ended yesterday (a LAN server that was never renewed)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=(400 if expired else 1)))
        .not_valid_after(now + timedelta(days=(-1 if expired else 30)))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    return cert_pem, key_pem


def spki_of(cert_pem: str) -> str:
    """The fingerprint of a certificate's key (SPEC.md § 5.3), with the library's own reader."""
    return spki_sha256(cert_pem)


def server_context(cert_pem: str, key_pem: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as folder:
        cert, key = Path(folder) / "cert.pem", Path(folder) / "key.pem"
        cert.write_text(cert_pem, encoding="ascii")
        key.write_text(key_pem, encoding="ascii")
        context.load_cert_chain(cert, key)
    return context


def hello(schema: int = 1) -> dict[str, Any]:
    from lantern import ed25519

    return {
        "schema": schema,
        "uid": UID,
        "name": "Hostile shelf",
        "base": BASE,
        "versions": [1],
        "platforms": ["switch"],
        "account": {"state": "active", "scopes": ["library", "saves"], "bound": True},
        "features": {
            "library": 1,
            "homebrew": 1,
            "pairing": 1,
            "signatures": 1,
            "events": 1,
            "peers": 1,
            "saves": 1,
            "messages": 1,
            "pickups": 1,
            "companions": 1,
        },
        "auth": {"bearer_only": True, "skew": 300},
        "peers": {"key": base64.b64encode(ed25519.public_key(GRANT_SEED)).decode(), "grant_lifetime": 600},
        "limits": {"page_size": 1000, "heartbeat": 15, "event_streams": 2, "wait": 60},
    }


def app(name: str = "Frostline Tales", **changes: Any) -> dict[str, Any]:
    doc = {
        "id": "a_frost",
        "platform": "switch",
        "title_id": "0100ABCD00010000",
        "app_id": "0100ABCD00010000",
        "type": "base",
        "version_code": 0,
        "name": name,
        "size": len(FILE),
        "format": "nsp",
        "sha256": FILE_SHA256,
        "file": f"{BASE}/v1/files/f_frost",
    }
    doc.update(changes)
    return doc


def message_picture() -> bytes:
    """A grey PNG of 128x72, made here."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")

    header = (128).to_bytes(4, "big") + (72).to_bytes(4, "big") + b"\x08\0\0\0\0"
    rows = zlib.compress((b"\0" + b"\x80" * 128) * 72)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", rows) + chunk(b"IEND", b"")


def messages() -> dict[str, Any]:
    """The page of messages of message-image."""
    picture = message_picture()
    items = []
    for name in ("m_right", "m_bytes", "m_long", "m_wide", "m_redirect", "m_elsewhere"):
        image = {
            "url": f"{BASE}/v1/messages/images/{name}",
            "sha256": hashlib.sha256(picture).hexdigest(),
            "type": "image/png",
            "width": 1280 if name == "m_wide" else 128,
            "height": 72,
            "size": len(picture),
        }
        if name == "m_elsewhere":
            image["url"] = "http://192.0.2.10/image"
        items.append(
            {
                "id": name,
                "from": "server",
                "created": "2026-12-22T18:00:00Z",
                "body": "Frostline Tales 1.3.0 is here.",
                "level": "info",
                "read": False,
                "image": image,
            }
        )
    return {"schema": 1, "items": items, "total": len(items), "next": None, "unread": len(items)}


COMPANION_UID = "0b8e4c12-7a3d-4f65-9e21-5c7d8a9b0e3f"


def companions() -> dict[str, Any]:
    """The list of `companions-hostile`: one to offer among those that are not read."""

    def one(number: int, **fields: Any) -> dict[str, Any]:
        uid = f"0b8e4c12-7a3d-4f65-9e21-{number:012x}"
        return {"uid": uid, "name": f"Shelf {number}", "urls": [f"https://shelf{number}.example.org"], **fields}

    nameless = one(2)
    del nameless["name"]
    good = ["https://holidays.example.org/lantern", "https://holidays.example.org", "https://mira@holidays.example.org"]
    items = [
        one(1, uid="holiday-house"),
        nameless,
        one(3, urls=["http://shelf3.example.org"]),
        one(4, urls=["https://shelf4.example.org/api"]),
        one(5, spki="4A" * 32),
        one(6, uid=COMPANION_UID, name="Holiday house", urls=good),
        one(7, uid=COMPANION_UID, name="Another house"),
        "https://shelf8.example.org",
    ]
    return {"schema": 1, "items": items}


def pickups() -> dict[str, Any]:
    """The page of `pickups-hostile`: pk_right among those nothing is done for."""

    def one(pickup_id: str, **changes: Any) -> dict[str, Any]:
        doc = {
            "id": pickup_id,
            "platform": "switch",
            "title_id": "0100ABCD00010000",
            "name": "Frostline Tales",
            "console": "d_me",
            "state": "waiting",
            "by": "Lea's phone",
            "created": "2026-12-24T09:12:00Z",
            "updated": "2026-12-24T09:12:00Z",
        }
        return {k: v for k, v in {**doc, **changes}.items() if v is not None}

    items: list[Any] = [
        one("pk_no_title", title_id=None),
        one("pk_path", title_id="../../v1/account"),
        one("pk_web", platform="web", title_id="x"),
        one("pk_state", state="launch"),
        one("pk_queued", state="queued"),
        one("pk_other", console="d_other"),
        "pk_text",
        one("pk_right"),
    ]
    return {"schema": 1, "items": items, "total": len(items), "next": None}


def manifest_entry(path: str, data: bytes = b"lamp") -> dict[str, Any]:
    return {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def manifest_digest(manifest: list[dict[str, Any]]) -> str:
    return manifest_sha256([ManifestEntry.from_json(m) for m in manifest])


def entry(manifest: list[dict[str, Any]], signature: dict[str, str] | None = None) -> dict[str, Any]:
    package: dict[str, Any] = {
        "file": f"{BASE}/v1/files/f_lamp",
        "format": "zip",
        "size": len(FILE),
        "sha256": FILE_SHA256,
        "manifest": manifest,
        "manifest_sha256": manifest_digest(manifest),
    }
    doc: dict[str, Any] = {
        "schema": 1,
        "id": "org.example.paperlamp",
        "platform": "switch",
        "kind": "app",
        "name": "Paper Lamp",
        "author": "Ines",
        "version": "0.9.2",
        "build": 902,
        "package": package,
    }
    if signature is not None:
        doc["signature"] = signature
    return doc


def hostile_entry(scenario: str) -> dict[str, Any]:
    if scenario == "manifest-dotdot":
        return entry([manifest_entry("/switch/org.example.paperlamp/../../atmosphere/contents/x/exefs.nsp")])
    if scenario == "manifest-relative":
        return entry([manifest_entry("switch/paperlamp.nro"), manifest_entry("/C:\\paperlamp.nro")])
    if scenario == "manifest-outside":
        return entry([manifest_entry("/bootloader/hekate_ipl.ini")])
    if scenario == "manifest-too-long":
        return entry([manifest_entry(f"/switch/org.example.paperlamp/f{i}.bin") for i in range(4097)])
    if scenario == "small-order-key":
        forged = base64.b64encode(bytes.fromhex(SMALL_ORDER) + bytes(32)).decode()
        key = base64.b64encode(bytes.fromhex(SMALL_ORDER)).decode()
        return entry(
            [manifest_entry("/switch/org.example.paperlamp/paperlamp.nro")],
            {"alg": "ed25519", "public_key": key, "value": forged},
        )
    return entry([manifest_entry("/switch/org.example.paperlamp/paperlamp.nro")])


def nested(depth: int) -> Any:
    out: Any = "frost"
    for _ in range(depth):
        out = [out]
    return out


class Handler(BaseHTTPRequestHandler):
    server: HostileHTTPServer
    protocol_version = "HTTP/1.1"

    date: str | None = None  # a Date of the scenario's, in place of the clock's

    def log_message(self, fmt: str, *args: Any) -> None:
        return None

    def date_time_string(self, timestamp: float | None = None) -> str:
        return self.date or super().date_time_string(timestamp)

    def do_GET(self) -> None:
        self.answer()

    def do_HEAD(self) -> None:
        self.answer()

    def do_PATCH(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 1 << 20))
        self.answer()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 1 << 20))
        self.answer()

    def send(self, status: int, body: bytes, ctype: str = "application/json", **headers: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", headers.pop("length", str(len(body))))
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def doc(self, doc: Any, status: int = 200) -> None:
        self.send(status, json.dumps(doc).encode())

    def problem(self, status: int, code: str, more: dict[str, Any] | None = None, /, **headers: str) -> None:
        doc = {"schema": 1, "type": "about:blank", "title": code, "status": status, "code": code, **(more or {})}
        self.send(status, json.dumps(doc).encode(), "application/problem+json", **headers)

    def answer(self) -> None:
        self.server.log(self)
        scenario, path = self.server.scenario, self.path.split("?")[0]
        schema = 2 if scenario == "newer-schema" else 1
        if scenario == "redirect":
            self.send(302, b"", Location="http://192.0.2.10/api/lantern/v1/apps")
            return
        if scenario in ("expired-challenge", "replayed-challenge") and self.headers.get("Signature"):
            code = "signature_expired" if scenario == "expired-challenge" else "signature_replayed"
            headers = {
                "WWW-Authenticate": 'Bearer realm="lantern", error="invalid_token"',
                "Accept-Signature": 'lantern=("@method" "@target-uri" "authorization");alg="ed25519"',
            }
            if code == "signature_expired":
                self.date = format_datetime(datetime.now(UTC) + timedelta(days=3650), usegmt=True)
            self.problem(401, code, **headers)
            return
        if path.startswith("/static/"):
            self.static(path[len("/static/") :])
        elif path in ("/.well-known/lantern", f"{BASE}/v1", f"{BASE}/v1/"):
            self.doc(hello(schema))
        elif path == f"{BASE}/v1/grants/sha256/{FILE_SHA256}":
            self.grant()
        elif path == f"{BASE}/v1/events":
            self.events()
        elif path.startswith("/source/"):
            self.source(path.rsplit("/", 1)[1])
        elif path == "/mirror/f_frost":
            self.send(200, bytes(len(FILE)), "application/octet-stream")
        elif path == f"{BASE}/v1/apps":
            self.apps(schema)
        elif path == f"{BASE}/v1/homebrew/org.example.paperlamp":
            self.doc({**hostile_entry(scenario), "schema": schema})
        elif path in (f"{BASE}/v1/files/f_frost", f"{BASE}/v1/files/f_lamp"):
            self.file()
        elif scenario == "upload-chunk-size" and self.upload():
            return
        elif scenario == "pickups-hostile" and path == f"{BASE}/v1/pickups":
            self.doc(pickups())
        elif scenario == "companions-hostile" and path == f"{BASE}/v1/companions":
            self.doc(companions())
        elif scenario == "companions-hostile" and path == f"{BASE}/v1/companions/{COMPANION_UID}/invitation":
            made = {"schema": 1, "uid": UID, "code": "R7WK-3NXD-V9QH-5TMB", "scopes": ["library"]}
            self.doc({**made, "expires": "2030-01-01T00:00:00Z"}, 201)
        elif scenario == "message-image" and path == f"{BASE}/v1/messages":
            self.doc(messages())
        elif scenario == "message-image" and path.startswith(f"{BASE}/v1/messages/images/"):
            self.message_image(path.rsplit("/", 1)[1])
        elif path.startswith("/elsewhere/"):
            self.send(200, message_picture(), "image/png")
        elif scenario == "pairing-state" and path == f"{BASE}/v1/pairing/p_hostile":
            self.server.polls += 1
            if self.server.polls > len(HOSTILE_STATES):
                self.problem(410, "gone", {"pairing": "approved"})
            else:
                self.send(202, HOSTILE_STATES[self.server.polls - 1])
        elif path == f"{BASE}/v1/pairing" and self.command == "POST":
            elsewhere = "https://192.0.2.10" if scenario == "pairing-elsewhere" else ""
            host = f"http://{self.headers.get('Host') or '127.0.0.1'}"
            interval = 1
            if scenario == "pairing-interval":
                interval = HOSTILE_INTERVALS[self.server.pairings % len(HOSTILE_INTERVALS)]
                self.server.pairings += 1
            self.doc(
                {
                    "schema": schema,
                    "code": "KQ4M-7TXD",
                    "verify": f"{host}/pair",
                    "verify_complete": f"{elsewhere or host}/pair?code=KQ4M-7TXD",
                    "poll": f"{elsewhere}{BASE}/v1/pairing/p_hostile",
                    "interval": interval,
                    "expires": 600,
                }
            )
        else:
            self.problem(404, "not_found")

    def message_image(self, name: str) -> None:
        picture = message_picture()
        if name == "m_redirect":
            self.send(302, b"", Location="/elsewhere/image")
        elif name == "m_bytes":
            self.send(200, picture[:-1] + bytes([picture[-1] ^ 1]), "image/png")
        elif name == "m_long":
            self.send(200, picture + bytes(1 << 20), "image/png")
        else:
            self.send(200, picture, "image/png")

    def upload(self) -> bool:
        """upload-chunk-size: the start of an upload (POST), its state (HEAD), and a chunk (PATCH, never to come)."""
        path = self.path.split("?")[0]
        host = self.headers.get("Host") or "127.0.0.1"
        if self.command == "POST" and path.startswith(f"{BASE}/v1/saves/") and path.endswith("/uploads"):
            self.doc(
                {
                    "schema": 1,
                    "upload": f"http://{host}{BASE}/v1/uploads/u_hostile",
                    "chunk_size": HOSTILE_CHUNK,
                    "offset": 0,
                    "expires": "2030-01-01T00:00:00Z",
                },
                201,
            )
            return True
        if path == f"{BASE}/v1/uploads/u_hostile":
            if self.command == "HEAD":
                self.send(
                    204,
                    b"",
                    Upload_Offset="0",
                    Upload_Length="10",
                    Lantern_Chunk_Size=str(HOSTILE_CHUNK),
                )
                return True
            if self.command == "PATCH":
                self.problem(500, "internal")
                return True
        return False

    def grant(self) -> None:
        from lantern.grants import make_grant

        scenario = self.server.scenario
        exp = int(datetime.now(UTC).timestamp()) + (-600 if scenario == "expired-grant" else 600)
        seed = FORGER_SEED if scenario == "forged-grant" else GRANT_SEED
        grant = make_grant(seed, UID, FILE_SHA256, len(FILE), exp)
        expires = datetime.fromtimestamp(exp, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = {"schema": 1, "sha256": FILE_SHA256, "size": len(FILE), "grant": grant, "expires": expires}
        if scenario == "sources-hostile":
            host = self.headers.get("Host") or "127.0.0.1"
            doc["sources"] = [
                {"url": f"http://192.0.2.10/blobs/sha256/{FILE_SHA256}"},
                {"url": f"https://{host}/source/spki", "spki": "4A" * 32},
                *({"url": f"http://{host}/source/{name}"} for name in ("moved", "half", "other")),
            ]
        self.doc(doc)

    def source(self, name: str) -> None:
        """A mirror of sources-hostile: a redirect, an answer cut half-way, or other bytes than the file's."""
        if name == "moved":
            self.send(302, b"", Location="/elsewhere/f_frost")
            return
        start, end = 0, len(FILE) - 1
        wanted = self.headers.get("Range") or ""
        if wanted.startswith("bytes="):
            first, _, last = wanted[6:].partition("-")
            start, end = int(first or 0), min(int(last or end), end)
        body = FILE[start : end + 1] if name == "half" else bytes(end - start + 1)
        headers = {"Content_Range": f"bytes {start}-{end}/{len(FILE)}"} if wanted else {}
        status = 206 if wanted else 200
        if name == "half":
            half = body[: len(body) // 2]
            self.send(status, half, "application/octet-stream", length=str(len(body)), **headers)
            self.close_connection = True
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            return
        self.send(status, body, "application/octet-stream", **headers)

    def events(self) -> None:
        """A stream: retry, ready, then (oversized-event) one event of 64 KiB of data, then the end."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(b'retry: 1000\n\nid: e_1\nevent: ready\ndata: {"schema":1}\n\n')
        if self.server.scenario == "oversized-event":
            note = "x" * (64 << 10)
            self.wfile.write(f'id: e_2\nevent: library\ndata: {{"schema":1,"x-hostile":"{note}"}}\n\n'.encode())
        self.wfile.flush()

    def static(self, rel: str) -> None:
        """A static library of schema 2 (static-newer-schema), read whatever its Content-Type."""
        schema = 2 if self.server.scenario == "static-newer-schema" else 1
        if rel == "lantern.json":
            doc = hello(schema)
            doc.update(base=".", account={"state": "anonymous", "scopes": ["library"]})
            doc["features"] = {"library": 1}
            doc["static"] = {"generated": "2026-10-30T18:00:00Z", "page_size": 100}
            doc.pop("peers")
            self.send(200, json.dumps(doc).encode(), "text/plain")
        elif rel == "v1/apps/switch/pages/1.json":
            page = {"schema": schema, "items": [app(file="v1/blobs/sha256/" + FILE_SHA256)], "total": 1, "next": None}
            self.send(200, json.dumps(page).encode(), "application/octet-stream")
        else:
            self.problem(404, "not_found")

    def apps(self, schema: int) -> None:
        scenario = self.server.scenario
        if scenario == "oversized-document":
            padding = (JSON_LIMIT + (1 << 20)) // 1024
            note = "x" * 1000
            items = [app(f"Frostline Tales {i}", x_hostile=note) for i in range(padding)]
            body = json.dumps({"schema": 1, "items": items, "total": len(items), "next": None}).encode()
            self.send(200, body)
            return
        items = [app()]
        if scenario == "mirror-wrong-bytes":
            host = self.headers.get("Host") or "127.0.0.1"
            items = [app(mirrors=[{"url": f"http://{host}/mirror/f_frost"}])]
        if scenario == "mirror-url-injection":
            host = self.headers.get("Host") or "127.0.0.1"
            items = [
                app(
                    mirrors=[
                        {"url": f"http://{host}/mirror/f_frost\r\nX-Injected: yes"},
                        {"url": f"http://{host}/mirror/f frost"},
                        {"url": f"http://{host}/mirror/f_frost\x00"},
                    ]
                )
            ]
        if scenario == "file-url-injection":
            good = f"{BASE}/v1/files/f_frost"
            items = [
                app(f"Frostline Tales {i}", id=f"a_{i}", file=file)
                for i, file in enumerate(
                    [f"{good}\r\nX-Injected: yes", f"{good} x", f"{good}\x00", f"{good}\x7f", f"{good}\n"]
                )
            ]
        if scenario == "long-string":
            items = [app("Frostline " * 60)]
        elif scenario == "page-too-long":
            items = [app(f"Frostline Tales {i}", id=f"a_{i}") for i in range(1001)]
        doc: dict[str, Any] = {"schema": schema, "items": items, "total": len(items), "next": None}
        if scenario == "deep-document":
            doc["x-hostile"] = nested(40)
        self.doc(doc)

    def file(self) -> None:
        scenario = self.server.scenario
        if scenario == "later-for-ever":
            self.send(429, b"", Retry_After="999999999", Lantern_Pace="limited;for=60" + ";a=1" * 72)
            return
        if scenario == "maintenance-hostile":
            said = {
                "active": True,
                "start": "2026-12-28T21:00:00Z",
                "end": "2001-01-01T00:00:00Z",
                "text": "x" * 3000,
                "open": ["library", *(f"family_{i}" for i in range(32))],
                "retry": 0,
            }
            self.problem(503, "maintenance", {"maintenance": said}, Retry_After="0")
            return
        if scenario == "queue-hostile":
            place = {"state": "waiting", "position": -1, "wait": "6 minutes", "retry": 0, "keep": 1, "priority": "yes"}
            self.problem(503, "queued", {"queue": {**place, "passes": 100000}}, Retry_After="soon")
            return
        digest = "sha-256=:" + base64.b64encode(hashlib.sha256(FILE).digest()).decode() + ":"
        data = FILE
        if scenario == "bad-digest":
            digest = "sha-256=:" + base64.b64encode(hashlib.sha256(b"another file").digest()).decode() + ":"
        elif scenario == "wrong-bytes":
            data = bytes(len(FILE))
        elif scenario == "extra-bytes":
            data = FILE + b"and more"
        start = 0
        wanted = self.headers.get("Range")
        if wanted and wanted.startswith("bytes=") and wanted.endswith("-"):
            start = int(wanted[6:-1] or 0)
        if start:
            shown = start + 1 if scenario == "wrong-content-range" else start
            self.send(
                206,
                data[start:],
                "application/octet-stream",
                Content_Range=f"bytes {shown}-{len(FILE) - 1}/{len(FILE)}",
                Repr_Digest=digest,
            )
            return
        if scenario == "truncated":
            self.send(
                200, data[: len(data) // 2], "application/octet-stream", length=str(len(data)), Repr_Digest=digest
            )
            self.close_connection = True
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)  # a FIN after the half: the client reads it, then the end
            return
        self.send(200, data, "application/octet-stream", Repr_Digest=digest)


class HostileHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, scenario: str, port: int, contexts: list[ssl.SSLContext], rotate_after: int) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.scenario, self.contexts, self.rotate_after = scenario, contexts, rotate_after
        self.connections = 0
        self.polls = 0  # the polls answered, to take the next body of pairing-state
        self.pairings = 0  # the pairing codes given, to take the next interval of pairing-interval
        self.requests: list[dict[str, Any]] = []
        self.on_request: Callable[[dict[str, Any]], None] | None = None
        self._lock = threading.Lock()

    def get_request(self) -> tuple[socket.socket, Any]:
        sock, address = self.socket.accept()
        if not self.contexts:
            return sock, address
        with self._lock:
            index = 0 if self.connections < self.rotate_after else min(1, len(self.contexts) - 1)
            self.connections += 1
        return self.contexts[index].wrap_socket(sock, server_side=True, do_handshake_on_connect=False), address

    def log(self, handler: Handler) -> None:
        entry = {
            "method": handler.command,
            "path": handler.path,
            "authorization": handler.headers.get("Authorization"),
            "injected": handler.headers.get("X-Injected") is not None,
            "grant": handler.headers.get("Lantern-Grant"),
        }
        with self._lock:
            self.requests.append(entry)
        if self.on_request is not None:
            self.on_request(entry)

    def handle_error(self, request: Any, client_address: Any) -> None:
        return None  # a client that hangs up on a key it refuses is the point


class HostileServer:
    """A scenario served on loopback, in a thread.

        with HostileServer("bad-digest") as server:
            client = LanternClient(server.url, token=server.token)
            ...
            assert server.requests  # what the client sent

    A TLS scenario (`tls=True`, or one that needs it) makes two certificates:
    `pin` is the first one's key, which the client pins; spki-wrong serves
    the second from the start, key-changed after `rotate_after` connections."""

    def __init__(self, scenario: str, *, port: int = 0, tls: bool | None = None, rotate_after: int = 1) -> None:
        if scenario not in SCENARIOS:
            raise ValueError(f"no scenario {scenario!r}: one of {', '.join(SCENARIOS)}")
        self.scenario = SCENARIOS[scenario]
        use_tls = self.scenario.tls if tls is None else tls
        contexts: list[ssl.SSLContext] = []
        self.pin: str | None = None
        if use_tls:
            first, second = make_certificate("Hostile shelf"), make_certificate("Hostile shelf")
            self.pin = spki_of(first[0])
            self.other_pin = spki_of(second[0])
            contexts = [server_context(*first), server_context(*second)]
            if scenario == "spki-wrong":
                contexts = [contexts[1]]
        after = rotate_after if scenario == "key-changed" else 1 << 62
        self.server = HostileHTTPServer(scenario, port, contexts, after)
        scheme = "https" if use_tls else "http"
        self.url = f"{scheme}://127.0.0.1:{self.server.server_address[1]}/"
        self.token = TOKEN
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def requests(self) -> list[dict[str, Any]]:
        return list(self.server.requests)

    def __enter__(self) -> HostileServer:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def describe(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario.name,
            "url": self.url,
            "token": self.token,
            "pin": self.pin,
            "expect": self.scenario.expect,
            "app": app(),
            "entry": "org.example.paperlamp",
            "code": "KQ4M-7TXD",
            "static": self.url + "static/",
            "grant_key": hello()["peers"]["key"],
        }


def scenarios(*, every: bool = False) -> Iterator[dict[str, Any]]:
    for s in SCENARIOS.values():
        if s.awaited and not every:
            continue
        yield {"name": s.name, "what": s.what, "expect": s.expect, "tls": s.tls}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("scenario", nargs="?", help="the scenario to serve")
    parser.add_argument("--list", action="store_true", help="list the scenarios, as JSON, and exit")
    parser.add_argument("--all", action="store_true", help="with --list, those some libraries do not have yet too")
    parser.add_argument("--port", type=int, default=0, help="TCP port on 127.0.0.1 (0: any)")
    parser.add_argument("--tls", action="store_true", help="serve over TLS (the TLS scenarios always do)")
    parser.add_argument("--rotate-after", type=int, default=1, help="key-changed: connections before the new key")
    args = parser.parse_args(argv)
    if args.list:
        print(json.dumps(list(scenarios(every=args.all)), indent=1))
        return 0
    if not args.scenario:
        parser.error("name a scenario, or --list")
    with HostileServer(
        args.scenario, port=args.port, tls=True if args.tls else None, rotate_after=args.rotate_after
    ) as server:
        server.server.on_request = lambda e: print(json.dumps(e), file=sys.stderr, flush=True)
        print(json.dumps(server.describe()), flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            server.thread.join()
    return 0


if __name__ == "__main__":
    sys.exit(main())
