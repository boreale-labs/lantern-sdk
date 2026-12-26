"""A minimal peer (SPEC.md § 19.4): a paired console's sharing, the files it
holds served to the other devices of its network, by their SHA-256, to the
holders of a grant of its server.

    python -m lantern.peer --folder DIR --server https://shelf.example.org/ \\
        [--token T --key-file FILE] [--pin SPKI] [--host 192.168.1.20] [--port 47116] \\
        [--slots 2] [--name NAME] [--mirror] [--discovery] [--dns-sd] [--tls-cert C --tls-key K] \\
        [--offline own|all|mirror --state FILE]

It reads its server's handshake (the server's uid, and `peers.key`, the key
its grants verify by) and its listings of apps and homebrew, as the client
it is, with its token and device key when the server is private. Of the
files of DIR it serves only those whose size and SHA-256 are an app's or a
homebrew package's of that server (L-19.4-2): never a save, a key or
anything named by a path. It answers:

    GET <base>/v1/blobs/sha256/<hex>     Lantern-Grant: <grant>

as a file (§ 6.6: ranges, a strong ETag, Repr-Digest), and HEAD alike; 403
without a grant that verifies by the key of a server it paired with, for
that very file, not expired by its clock (L-19.4-1); 404 for a file it does
not hold; 429 beyond `slots` downloads at once or a few requests a second
from one address (L-19.4-4); problems as § 12 says, without
WWW-Authenticate (L-19.4-5). It answers its own networks only (L-19.4-3):
loopback and § 19.2's private ones. With --discovery it answers the
discovery datagram that asks for peers (§ 19.5); with --dns-sd it
advertises `_lantern-peer._tcp` (the `dnssd` extra). With --mirror it is
instead a mirror its server names in its grants (§ 19.7): the same files,
to whoever holds a grant, on any network.

With --offline it also takes the permits that its server signed in advance, and so gives its files while that
server is away (SPEC.md § 27): `own`, a console that shares with the devices of its own account; `all`, with
those of the whole server; `mirror`, a mirror. It then answers besides:

    GET <base>/v1/blobs/sha256/<hex>       Lantern-Permit, Lantern-Proof, Lantern-Holder and a signature
    GET <base>/v1/chunks/sha256/<hex>      the file's chunk index, on a permit or on its grant
    GET <base>/v1/offline/cards/<uid>      a console's card: its server's word for its certificate

A permit never goes over plain HTTP: give --tls-cert and --tls-key (loopback apart, for tests). It asks its
server each minute what was withdrawn, and serves nobody on a permit once that server refuses it. --state keeps
what it learnt, so that it starts, and serves, while its server is away.

With --links it answers a link between two devices too (169.254.0.0/16,
§ 19.8), over HTTPS alone; without it, never.
Plain HTTP only on a loopback or private address (§ 19.4); give
--tls-cert and --tls-key elsewhere. It is off unless its user turns it on:
an app starts a Peer when its user asks (Annex B.11), and stops it.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import logging
import math
import re
import socket
import ssl
import sys
import threading
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

from lantern._base import SCHEMA, JSONObject, JSONValue, LanternError
from lantern._files import replace_file
from lantern._generated.models import ChunksRef
from lantern._net import LAN_PREFIX, UdpListeners
from lantern.chunks import INDEX_LIMIT
from lantern.digest import sha256_file, sha256_hex
from lantern.discovery import PEER_SERVICE, PORT, IPVersion, dnssd_addresses, open_zeroconf
from lantern.errors import PinMismatch, TransportError
from lantern.errors import ProblemError as ServerProblem
from lantern.grants import grant_key, is_link, is_private, read_grant
from lantern.homebrew import packages_of
from lantern.http import JSON, Headers
from lantern.limits import DATAGRAM, NAME, clip
from lantern.offline import ASK_TIMEOUT, Asked, Holder, awake_and_asleep, is_loopback
from lantern.server.files import FileRef, file_response
from lantern.server.http import ProblemError, ServerRequest, ServerResponse, problem_response
from lantern.server.pairing import Limiter
from lantern.signatures import NonceCacheFull, received_uri
from lantern.spki import SHA256_HEX, short, spki_sha256
from lantern.store import read_strict, save_document
from lantern.uid import check_uid, is_valid_uid, new_uid

if TYPE_CHECKING:
    from lantern.client import LanternClient

_LOG = logging.getLogger("lantern")
BASE = "/lantern"
PEER_PORT = 47116
SLOTS = 2
#: What a mirror may serve at once.
MIRROR_SLOTS = 256
#: Requests per address, per second (SPEC.md § 19.4: a few).
RATE = (10, 1.0)
_PATH = re.compile(r"/v1/(blobs|chunks)/sha256/([0-9a-f]{64})")
_CARD_PATH = re.compile(r"/v1/offline/cards/([0-9a-f-]{36})")
#: Seconds between two questions for a console's card, or half of what it is good for when that is less (§ 27.5).
CARD_EVERY = 86400.0
#: Seconds between two readings of the handshake, which says whether consoles may still give (L-27.5-9).
HANDSHAKE_EVERY = 600.0


class _Handler(BaseHTTPRequestHandler):
    server: Peer
    protocol_version = "HTTP/1.1"
    #: A client that sends nothing, or reads nothing, frees its thread after this many seconds.
    timeout = 30

    def version_string(self) -> str:
        return "LanternPythonPeer/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        if not self.server.quiet:
            super().log_message(fmt, *args)

    def date_time_string(self, timestamp: float | None = None) -> str:
        """The Date of an answer: the time that this holder goes by (SPEC.md § 27.4, L-27.4-3)."""
        holder = self.server.holder
        return super().date_time_string(holder.now() if holder is not None and timestamp is None else timestamp)

    def do_GET(self) -> None:
        self._serve()

    def do_HEAD(self) -> None:
        self._serve()

    def _request(self) -> ServerRequest:
        return ServerRequest(
            self.command,
            self.path.split("?", 1)[0],
            {},
            Headers(list(self.headers.items())),
            target=self.path,
            remote=self.client_address[0],
            scheme="https" if self.server.tls else "http",
        )

    def _send(self, response: ServerResponse) -> None:
        body = response.iter_body()
        try:
            self.send_response(response.status)
            for k, v in response.headers.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                for chunk in body:
                    self.wfile.write(chunk)
        except OSError:
            self.close_connection = True
        finally:
            body.close()
            if isinstance(response, _Releasing):
                response.release()  # a body never started has no `finally` to run: the slot is free again

    def _serve(self) -> None:
        request = self._request()
        try:
            self._send(self.server.answer(request))
        except ProblemError as e:
            response = problem_response(request, e)
            response.headers.pop("Vary", None)
            self._send(response)


class Peer(ThreadingHTTPServer):
    """A peer on `address`: the `files` it holds and checked ({sha256: FileRef}), and the grant keys of the
    servers it paired with (`keys`, {uid: 32 bytes}). `serve_forever()` in a thread; `shutdown()` stops it
    (the user turned sharing off)."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        files: Mapping[str, FileRef],
        keys: Mapping[str, bytes],
        *,
        slots: int = SLOTS,
        name: str = "Lantern peer",
        base: str = BASE,
        tls: ssl.SSLContext | None = None,
        spki: str | None = None,
        uid: str | None = None,
        quiet: bool = True,
        rate: tuple[int, float] = RATE,
        mirror: bool = False,
        links: bool = False,
        holder: Holder | None = None,
        card: Callable[[], str | None] | None = None,
        indexes: Mapping[str, bytes] | None = None,
    ) -> None:
        """`holder`: it takes permits too (SPEC.md § 27.4), which this Holder checks: ask the user first (L-27.5-5).
        `card()`: the card that its server gave this console, None without one. `indexes`: the chunk index of files,
        {the file's SHA-256: the very bytes that the server gives}.

        `mirror`: serve as a mirror its server names in its grants (SPEC.md § 19.7) instead of a peer of the LAN:
        whoever holds a grant is answered, on any network, and `slots` may be up to MIRROR_SLOTS. Behind a reverse
        proxy every request comes from one address: raise `rate` with it.

        `links`: its user opened or joined a link between two devices (SPEC.md § 19.8), whose addresses
        (169.254.0.0/16) are then among its networks, over HTTPS alone (L-19.8-1). Off unless the app says so
        (L-19.8-3): a peer answers no such address by itself, and never one over plain HTTP."""
        if tls is not None and (spki is None or not SHA256_HEX.match(spki)):
            raise ValueError(
                "a peer that speaks HTTPS gives `spki`, the SHA-256 of its certificate's key (SPEC.md § 19.5)"
            )
        if tls is None and spki is not None:
            raise ValueError("a peer that speaks plain HTTP gives no `spki`")
        host = address[0]
        if tls is None and (links or is_link(host)):
            raise ValueError("HTTPS only on a link between two devices (169.254.0.0/16): give a TLS context")
        if tls is None and host not in ("0.0.0.0", "::") and not is_private(host):  # noqa: S104 - its networks
            raise ValueError("plain HTTP only on a loopback or private address: give a TLS context")
        if not 1 <= slots <= (MIRROR_SLOTS if mirror else 8):
            raise ValueError(f"slots is 1 to 8 (SPEC.md § 19.5), to {MIRROR_SLOTS} for a mirror")
        self.mirror, self.links = mirror, links
        if ":" in host:
            self.address_family = socket.AF_INET6
        super().__init__(address, _Handler)
        if tls is not None:
            # SPEC.md § 2, L-2-10: never below TLS 1.2; a context that asks for TLS 1.3 keeps it
            only_tls13 = tls.minimum_version == ssl.TLSVersion.TLSv1_3
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            if only_tls13:
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
            self.socket = tls.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
        if holder is not None and holder.spki != spki:
            raise ValueError("a holder checks that a request is for the certificate it serves: give it the same `spki`")
        self.holder, self.card, self.indexes = holder, card, dict(indexes or {})
        self.files, self.keys = dict(files), dict(keys)
        self.slots, self.name, self.base, self.tls = slots, name, base.rstrip("/"), tls is not None
        #: The fingerprint of the certificate it serves (§ 19.6), announced in its reply and its TXT record.
        self.spki = spki
        self.uid, self.quiet = check_uid(uid) if uid is not None else new_uid(), quiet
        self.limiter = Limiter(*rate)
        self.active = 0
        self._lock = threading.Lock()
        #: Downloads served whole, to show the user (Annex B.11).
        self.served = 0

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def _near(self, address: str) -> bool:
        """An address of this device's networks: a private one, or one of a link between two devices that its
        user opened (`links`), which a peer answers over HTTPS alone (SPEC.md § 19.4, L-19.8-1)."""
        return is_private(address) or (self.links and self.tls and is_link(address))

    def answer(self, request: ServerRequest) -> ServerResponse:
        """The answer to a request; ProblemError for a refusal."""
        if not self.mirror and not self._near(request.remote):
            if is_link(request.remote) and not self.tls:  # L-19.8-1
                raise ProblemError(403, "forbidden", "A peer speaks HTTPS on a link between two devices.")
            raise ProblemError(403, "forbidden", "A peer answers its own networks only.")
        wait = self.limiter.hit(request.remote)
        if wait:
            raise ProblemError(
                429, "slow_down", "Too many requests from this address.", headers={"Retry-After": str(math.ceil(wait))}
            )
        if request.method not in ("GET", "HEAD"):
            raise ProblemError(405, "bad_request", "A peer serves GET and HEAD.", headers={"Allow": "GET, HEAD"})
        path = request.path[len(self.base) :] if request.path.startswith(self.base + "/") else ""
        if (named := _CARD_PATH.fullmatch(path)) is not None:
            return self._card(named.group(1))
        m = _PATH.fullmatch(path)
        if m is None:
            raise ProblemError(404, "not_found", "A peer serves <base>/v1/blobs/sha256/<hex> alone.")
        kind, sha = m.group(1), m.group(2)
        size = self._allowed(request, sha)
        if kind == "chunks":
            index = self.indexes.get(sha)
            if index is None:
                raise ProblemError(404, "not_found", "This peer has no chunk index of that file.")
            if request.method == "HEAD":
                return _document(index)
            self._slot()
            return _Releasing(_document(index), self._release)
        held = self.files.get(sha)
        if held is None or size not in (None, held.size):
            raise ProblemError(404, "not_found", "This peer does not hold that file.")
        self._slot()
        try:
            response = file_response(request, held)
        except BaseException:
            self._release()
            raise
        # The grant decides who reads it, what the address names never changes (SPEC.md § 14, L-14-5).
        response.headers["Cache-Control"] = "private, max-age=31536000, immutable"
        response.headers.pop("Vary", None)
        if request.method == "HEAD":
            self._release()
            return response
        if response.status == 200:
            self.served += 1
        return _Releasing(response, self._release)

    def _allowed(self, request: ServerRequest, sha: str) -> int | None:
        """The size of the file that the request's grant names, None for one on a permit, which names none. ProblemError
        for a request that has neither."""
        if self.holder is not None and request.header("Lantern-Permit") and not request.header("Lantern-Grant"):
            self._permitted(self.holder, request, sha)
            return None
        found = read_grant(request.header("Lantern-Grant") or "", self.keys)
        if found is None or found.sha256 != sha:
            raise ProblemError(
                403,
                "forbidden",
                "A grant of a server this peer paired with, for this file, not expired (SPEC.md § 19.4).",
            )
        return found.size

    def _permitted(self, holder: Holder, request: ServerRequest, sha: str) -> None:
        """Lets a request on a permit through (SPEC.md § 27.4), or refuses it without a word of why (L-27.4-8)."""
        why: str | None
        try:
            host = (request.header("Host") or "").strip()
            # The address it came from, and not the Host it names, says whether it stayed on this device (L-27.4-9)
            plain = not self.tls and not is_loopback(request.remote.removeprefix("::ffff:"))
            # A mirror's proxy, on this device, which holds the certificate for that name (L-27.4-11)
            proxied = not self.tls and host.lower() in holder.hosts
            uri = received_uri("https" if proxied else request.scheme, host, request.target)
            why = "plain" if plain else holder.why_not(request.method, uri, request.headers, sha)
        except NonceCacheFull:
            raise ProblemError(
                429, "slow_down", "Too many requests on this permit.", headers={"Retry-After": "60"}
            ) from None
        except ValueError:
            why = "signature"
        if why is not None:
            _LOG.debug("a permit is refused: %s", why)
            raise ProblemError(
                403,
                "forbidden",
                "A permit of this holder's server that lists this file, with its proof, signed by its device for this "
                "holder (SPEC.md § 27.4).",
            )

    def _card(self, uid: str) -> ServerResponse:
        """The card of this console, to whoever asks: it names nobody (SPEC.md § 27.5)."""
        card = self.card() if self.card is not None and self.holder is not None and self.holder.uid == uid else None
        if card is None:
            raise ProblemError(404, "not_found", "This peer has no card of that server.")
        return _document(json.dumps({"schema": SCHEMA, "card": card}, separators=(",", ":")).encode())

    def _slot(self) -> None:
        """Takes one of the downloads at once (L-19.4-4), a chunk index too."""
        with self._lock:
            if self.active >= self.slots:
                raise ProblemError(
                    429, "slow_down", f"{self.slots} downloads at once at most.", headers={"Retry-After": "5"}
                )
            self.active += 1

    def _release(self) -> None:
        with self._lock:
            self.active = max(0, self.active - 1)

    def reply(self, data: bytes, address: str, limiter: Limiter) -> bytes | None:
        """The reply to a discovery datagram (SPEC.md § 19.5): only to one that asks for peers, from this
        device's networks; None otherwise, and from a mirror, which its server names."""
        if self.mirror:
            return None
        if len(data) > DATAGRAM or not self._near(address):
            return None
        try:
            doc: JSONValue = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None
        if not isinstance(doc, dict) or doc.get("lantern") != "discover" or doc.get("peers") is not True:
            return None
        schema = doc.get("schema")
        if not isinstance(schema, int) or isinstance(schema, bool) or schema != SCHEMA or limiter.hit(address):
            return None
        reply = {
            "schema": SCHEMA,
            "lantern": "peer",
            "uid": self.uid,
            "name": clip(self.name, NAME),
            "port": self.port,
            "base": self.base,
            "tls": self.tls,
            "slots": self.slots,
            "servers": sorted(self.keys)[:16],
        }
        if self.spki is not None:
            reply["spki"] = self.spki
        raw = json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode()
        return raw if len(raw) <= DATAGRAM else None

    def discovery(self, port: int = PORT, host: str | None = None, *, prefix: int = LAN_PREFIX) -> UdpListeners:
        """Answers, on UDP `port`, the discovery datagrams that ask for peers; the listeners, to close. `host`
        None (the default) is the LAN interface, on its address and the broadcast ones, its network's and
        255.255.255.255 (`prefix`: the network's size); another value is bound as given ("0.0.0.0" hears every
        interface)."""
        limiter = Limiter(5, 1.0)

        def answer(data: bytes, source: tuple[str, int], sock: socket.socket) -> None:
            out = self.reply(data, source[0], limiter)
            if out is not None:
                with contextlib.suppress(OSError):
                    sock.sendto(out, source)

        listeners = UdpListeners(port, host, answer, size=DATAGRAM + 1, prefix=prefix, reuse_port=True)
        listeners.start()
        return listeners

    def advertise_dnssd(
        self, address: str | Sequence[str], *, interfaces: Any = None, ip_version: IPVersion = "all"
    ) -> Any:
        """Advertises the peer with DNS-SD as `_lantern-peer._tcp` (SPEC.md § 19.5), with the TXT keys
        uid, servers, path, v and tls (and spki over HTTPS); the
        zeroconf.Zeroconf to close(). `address` is one address or several, IPv4 and IPv6 alike. The `dnssd` extra."""
        try:
            from zeroconf import ServiceInfo
        except ImportError as e:  # pragma: no cover - the extra is missing
            raise ImportError("DNS-SD needs the dnssd extra: pip install 'lantern-protocol[dnssd]'") from e
        label = "".join(c if c.isalnum() or c in " -" else "-" for c in self.name)[:63].strip() or "Lantern peer"
        properties = {
            "uid": self.uid,
            "servers": ",".join(sorted(self.keys)),
            "path": self.base,
            "v": "1",
            "tls": "1" if self.tls else "0",
        }
        if self.spki is not None:
            properties["spki"] = self.spki
        info = ServiceInfo(
            PEER_SERVICE,
            f"{label}.{PEER_SERVICE}",
            addresses=dnssd_addresses(address),
            port=self.port,
            properties=properties,
        )
        zc = open_zeroconf(interfaces, ip_version)
        zc.register_service(info)
        return zc


def _document(raw: bytes) -> ServerResponse:
    headers = {"Content-Type": JSON, "Content-Length": str(len(raw)), "Cache-Control": "no-store"}
    return ServerResponse(200, Headers(headers), raw)


class _Releasing(ServerResponse):
    """A response whose download slot is freed once it was sent."""

    def __init__(self, response: ServerResponse, release: Callable[[], None]) -> None:
        super().__init__(response.status, response.headers, response.body)
        self._release = release
        self._freed = False

    def release(self) -> None:
        """Frees the slot, once."""
        if not self._freed:
            self._freed = True
            self._release()

    def iter_body(self) -> Generator[bytes]:
        try:
            yield from super().iter_body()
        finally:
            self.release()


def held_files(folder: str | Path, wanted: Iterable[tuple[str, int]]) -> dict[str, FileRef]:
    """{sha256: FileRef} of the files of `folder` whose (sha256, size) is among `wanted`: those the peer checked
    against its server's documents, and alone serves. Hidden files and folders are left out."""
    root = Path(folder)
    sizes = {size for _, size in wanted}
    want = set(wanted)
    out: dict[str, FileRef] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(p.startswith(".") for p in path.relative_to(root).parts):
            continue
        size = path.stat().st_size
        if size not in sizes:
            continue
        sha = sha256_file(path).hexdigest()
        if (sha, size) in want:
            out[sha] = FileRef(str(path), size, sha)
    return out


def _server_files(client: LanternClient) -> tuple[str, bytes, dict[tuple[str, int], ChunksRef | None]]:
    hello = client.handshake()
    key = grant_key(hello.peers.key) if hello.peers is not None else None
    if key is None:
        raise SystemExit("peer: the server gives no peers.key: it offers no grants (SPEC.md § 19.3)")
    wanted: dict[tuple[str, int], ChunksRef | None] = {}
    if client.offers("library"):
        wanted |= {(a.sha256, a.size): a.chunks for a in client.iter_apps(page_size=500)}
    if client.offers("homebrew"):
        for e in client.iter_homebrew(page_size=500):
            wanted |= {(p.sha256, p.size): p.chunks for p in packages_of(e)}
    return hello.uid, key, wanted


def server_files(client: LanternClient) -> tuple[str, bytes, set[tuple[str, int]]]:
    """(uid, grant key, {(sha256, size)} of every app and homebrew package) of a server, read with a
    LanternClient: what a peer may serve of it."""
    uid, key, wanted = _server_files(client)
    return uid, key, set(wanted)


class _State:
    """What `python -m lantern.peer --offline` keeps in its --state FILE, to start while its server is away
    (L-27.4-7): the server, its key and its files, this peer's own uid and card, and what its Holder learnt."""

    def __init__(self, path: str | None) -> None:
        self.path = Path(path) if path else None
        self.doc: JSONObject = (read_strict(self.path) if self.path is not None else None) or {}

    def save(self, more: Mapping[str, JSONValue] | None = None) -> None:
        self.doc.update(more or {})
        if self.path is not None:
            save_document(self.path, dict(self.doc))

    def server(self) -> tuple[str, bytes, dict[tuple[str, int], ChunksRef | None]] | None:
        """What it knew of its server; None when nothing usable was kept."""
        uid, key, files = self.doc.get("uid"), self.doc.get("key"), self.doc.get("files")
        raw = grant_key(key) if isinstance(key, str) else None
        if raw is None or not isinstance(uid, str) or not isinstance(files, list):
            return None
        wanted: dict[tuple[str, int], ChunksRef | None] = {}
        for f in files:
            if isinstance(f, list) and len(f) == 3 and isinstance(f[0], str) and isinstance(f[1], int):
                wanted[f[0], f[1]] = ChunksRef.from_json(f[2]) if isinstance(f[2], dict) else None
        return uid, raw, wanted

    def learnt(self, uid: str, key: bytes, wanted: Mapping[tuple[str, int], ChunksRef | None]) -> None:
        """What the server just said. Nothing is kept of another one, that was at this address before."""
        if self.doc.get("uid") != uid:
            self.doc = {}
        files: list[JSONValue] = [[sha, size, ref.to_json() if ref else None] for (sha, size), ref in wanted.items()]
        self.save({"uid": uid, "key": base64.b64encode(key).decode(), "files": files})


class OfflineLink:
    """What a holder keeps asking its server, through the LanternClient `client` (SPEC.md § 27): `ask()` is what a
    lantern.offline.Holder calls, `card()` what a Peer gives. With a `peer` and its `spki`, it is a console, whose
    card is asked for once a day, and which reads in the handshake every 10 minutes whether consoles may still give;
    without a card it serves nobody on a permit (L-27.5-9). `card`: the one kept."""

    def __init__(
        self,
        client: LanternClient,
        *,
        peer: str | None = None,
        spki: str | None = None,
        card: str | None = None,
        elapsed: Callable[[], float] = awake_and_asleep,
    ) -> None:
        self.client, self.peer, self.spki, self._card, self._elapsed = client, peer, spki, card, elapsed
        self._due = self._read = float("-inf")

    def card(self) -> str | None:
        return self._card

    def ask(self) -> Asked:
        if self.peer is not None and self.spki is not None and self._elapsed() >= min(self._due, self._read):
            try:
                offline = self.client.handshake().offline
                if offline is None or offline.peers is not True:
                    self._card, self._due = None, float("-inf")
                    return 403, None, None
                self._read = self._elapsed() + HANDSHAKE_EVERY
                if self._elapsed() >= self._due:
                    self._card = self.client.share_card(self.peer, self.spki)
                    self._due = self._elapsed() + self._lasts()
            except ServerProblem as e:
                if e.status < 500 and e.status not in (408, 429):  # its owner, or its server, no longer wants it
                    self._card = None
                    return e.status, None, None
                return None, None, None
            except LanternError:
                return None, None, None  # away: the same question once is enough
        return self.client.ask_withdrawn()

    def _lasts(self) -> float:
        hello = self.client.hello
        offline = hello.offline if hello is not None else None
        return min(CARD_EVERY, offline.lifetime / 2) if offline is not None else CARD_EVERY


def held_indexes(
    client: LanternClient | None, held: Iterable[str], refs: Mapping[str, ChunksRef], folder: Path | None
) -> dict[str, bytes]:
    """{sha256: bytes} of the chunk index of each file `held` that has one (SPEC.md § 27.4): those kept in `folder`,
    the others read from the server, unless it is away (`client` None), and kept there. Each is checked by its
    SHA-256; those of files no longer held go."""
    out: dict[str, bytes] = {}
    for sha in held:
        ref = refs.get(sha)
        if ref is None:
            continue
        kept = folder / f"{sha}.json" if folder is not None else None
        if kept is not None and kept.is_file() and kept.stat().st_size == ref.size:
            raw = kept.read_bytes()
            if sha256_hex(raw) == ref.sha256:
                out[sha] = raw
                continue
        if client is None or not 0 < ref.size <= INDEX_LIMIT:
            continue
        with contextlib.suppress(LanternError, ValueError):  # the file is shared without it
            out[sha] = client.fetch(ref.url, sha256=ref.sha256, size=ref.size)
            if kept is not None:
                replace_file(kept, out[sha])
    if folder is not None and folder.is_dir():
        for old in folder.glob("*.json"):
            if SHA256_HEX.match(old.stem) and old.stem not in out:
                old.unlink(missing_ok=True)
    return out


def main(argv: list[str] | None = None) -> int:
    from lantern.client import LanternClient
    from lantern.signatures import DeviceKey

    p = argparse.ArgumentParser(prog="python -m lantern.peer", description="A Lantern peer (SPEC.md § 19.4).")
    p.add_argument("--folder", required=True, help="the files this console holds")
    p.add_argument("--server", required=True, help="its server, e.g. https://shelf.example.org/")
    p.add_argument("--token", help="the device's token, when the server is private")
    p.add_argument("--key-file", help="the file of the device's key (its 32-byte seed, base64)")
    p.add_argument("--pin", help="the SHA-256 of the server's key, pinned at pairing (SPEC.md § 5.3)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=PEER_PORT)
    p.add_argument("--slots", type=int, default=SLOTS, help="downloads at once, 1 to 8 (256 with --mirror)")
    p.add_argument("--name", default=(socket.gethostname()[:64] or "Lantern peer"))
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument(
        "--mirror",
        action="store_true",
        help="serve any network, as a mirror the server names in its grants (SPEC.md § 19.7)",
    )
    p.add_argument(
        "--links",
        action="store_true",
        help="answer a link between two devices too (169.254.0.0/16, SPEC.md § 19.8): with --tls-cert and --tls-key",
    )
    p.add_argument("--discovery", action="store_true", help="answer discovery datagrams that ask for peers")
    p.add_argument("--discovery-port", type=int, default=PORT)
    p.add_argument(
        "--discovery-host",
        default=None,
        help="where discovery listens: the LAN interface by default, 0.0.0.0 for every interface",
    )
    p.add_argument("--dns-sd", action="store_true", help="advertise _lantern-peer._tcp (the dnssd extra)")
    p.add_argument(
        "--offline",
        choices=("own", "all", "mirror"),
        help="serve on the permits of a server that is away (SPEC.md § 27): a console, to the devices of its own "
        "account or to all those of the server; or a mirror",
    )
    p.add_argument("--state", help="with --offline, the file that keeps what this peer learnt of its server")
    p.add_argument(
        "--proxied-host",
        action="append",
        default=[],
        help="with --offline mirror, the name (north.example.org) whose certificate a proxy on this device holds",
    )
    p.add_argument("--quiet", action="store_true")
    args = p.parse_args(argv)
    if not 1 <= args.slots <= (MIRROR_SLOTS if args.mirror else 8):
        p.error(f"--slots is 1 to 8, to {MIRROR_SLOTS} with --mirror")
    if args.mirror and (args.discovery or args.dns_sd):
        p.error("a mirror is named by its server, not found on the network: no --discovery nor --dns-sd")
    if args.links and not args.tls_cert:
        p.error("--links needs --tls-cert and --tls-key: a peer speaks HTTPS on a link between two devices")
    if args.offline and not (args.tls_cert or is_loopback(args.host)):
        p.error("--offline needs --tls-cert and --tls-key: a permit never goes over plain HTTP (SPEC.md § 27.4)")
    if (args.offline == "mirror") != args.mirror and args.offline:
        p.error("--offline mirror goes with --mirror, and own or all without it")
    if args.offline and not args.key_file:
        p.error("--offline needs --key-file: what was withdrawn is told to a device whose token is bound to its key")
    if (args.state or args.proxied_host) and not args.offline:
        p.error("--state and --proxied-host go with --offline")
    key = DeviceKey.from_b64(Path(args.key_file).read_text(encoding="ascii").strip()) if args.key_file else None
    client = LanternClient(
        args.server, user_agent="LanternPythonPeer/1.0", token=args.token, key=key, pin=args.pin, timeout=30.0
    )
    state = _State(args.state)
    away = False
    try:
        uid, grant, listed = _server_files(client)
        state.learnt(uid, grant, listed)
    except LanternError as e:
        known = state.server() if args.offline else None
        gone = isinstance(e, TransportError) and not isinstance(e, PinMismatch)
        if known is None or not (gone or (isinstance(e, ServerProblem) and e.status >= 500)):
            raise
        away, (uid, grant, listed) = True, known
        print("peer: its server is away, it starts with what it kept", file=sys.stderr, flush=True)
    files = held_files(args.folder, listed)
    refs = {sha: ref for (sha, _), ref in listed.items() if ref is not None}
    folder = state.path.with_name(state.path.name + ".indexes") if state.path is not None else None
    indexes = held_indexes(None if away else client, files, refs, folder) if args.offline else {}
    tls = None
    spki = None
    if args.tls_cert:
        found = re.search(
            r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
            Path(args.tls_cert).read_text(encoding="ascii"),
            re.S,
        )
        if found is None:
            p.error("--tls-cert holds no PEM certificate")
        spki = spki_sha256(found.group(0))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2  # SPEC.md § 2, L-2-10
        tls.load_cert_chain(args.tls_cert, args.tls_key)
    link = holder = None
    own_uid = new_uid()
    if args.offline:
        if state.doc.get("base") is not None:
            client.core.base = str(state.doc["base"])
        client.timeout = ASK_TIMEOUT
        account = None
        if args.offline == "own":  # the value of its own account, from its own permit (L-27.5-6)
            if not away:
                mine = client.permit()
                state.doc["account"] = mine.account if mine is not None else None
            value = state.doc.get("account")
            account = value if isinstance(value, str) else None
            if account is None:
                p.error("--offline own takes its account from its own permit, and its server gave none")
        kept_uid, kept_card = state.doc.get("peer"), state.doc.get("card")
        own_uid = kept_uid if isinstance(kept_uid, str) and is_valid_uid(kept_uid) else own_uid
        console = args.offline != "mirror"
        link = OfflineLink(
            client,
            peer=own_uid if console and spki else None,
            spki=spki if console else None,
            card=kept_card if console and isinstance(kept_card, str) else None,
        )

        def save(learnt: JSONObject) -> None:
            assert link is not None
            state.save({**learnt, "peer": own_uid, "card": link.card(), "base": client.core.base})

        holder = Holder(
            uid, grant, link.ask, kept=state.doc, save=save, account=account, spki=spki, hosts=args.proxied_host
        )
        holder.follow()
    try:
        peer = Peer(
            (args.host, args.port),
            files,
            {uid: grant},
            slots=args.slots,
            name=args.name,
            tls=tls,
            spki=spki,
            quiet=args.quiet,
            mirror=args.mirror,
            links=args.links,
            uid=own_uid,
            holder=holder,
            card=link.card if link is not None else None,
            indexes=indexes,
        )
    except ValueError as e:
        p.error(str(e))
    if args.discovery:
        peer.discovery(args.discovery_port, args.discovery_host)
    zc = peer.advertise_dnssd(args.host) if args.dns_sd else None
    print(
        f"peer: {len(files)} file(s) of {uid} shared, on {'https' if tls else 'http'}://{args.host}:{peer.port}"
        f"{peer.base}/v1/blobs/sha256/",
        file=sys.stderr,
        flush=True,
    )
    if spki is not None:  # L-19.6-8: for the user to compare with the one a client shows
        print(f"peer: certificate fingerprint {short(spki)}", file=sys.stderr, flush=True)
    stop = threading.Event()
    if holder is not None:
        holder.watch(stop)
        said = "serves" if holder.serves else "does not serve, until its server answers,"
        print(f"peer: {said} on the permits of its server", file=sys.stderr, flush=True)
    try:
        peer.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if zc is not None:
            zc.close()
        peer.server_close()
        client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
