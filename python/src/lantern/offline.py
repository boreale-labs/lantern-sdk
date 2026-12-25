"""Permits, for when the server is away (SPEC.md § 27): what a server signs in advance, what a holder (a mirror, a
console that shares) checks before it gives a file on one, and what a client keeps and decides.

A **permit** is the server's word, for some days, that one device may read the files of a list; it carries the root of a
Merkle tree over that list, and the device proves with a few hashes that a file is in it. A **card** is its word that a
certificate is one of its consoles'. What it takes back it says in a signed list, the **withdrawn**. All three are
signed by its grant key (`peers.key` in its handshake), each with a `purpose` of its own.

    holder = Holder(uid, key, ask, kept=read_state(), save=write_state, spki=fingerprint)       # a holder
    why = holder.why_not("GET", uri, headers, sha256)       # None: it serves; else 403, the same whatever the reason

    kept = client.permit()                                  # a client, once a day at most
    client.download_without_server(app, "game.nsp", kept)   # its server first, then the holders

Nothing here reads or writes a network or a file: `Holder` calls the functions it is given. Test vectors:
`vectors/offline.json`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import threading
import time
from bisect import bisect_left
from collections import OrderedDict
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Literal, NamedTuple
from urllib.parse import urlsplit

from lantern import ed25519, signatures
from lantern._base import SCHEMA, JSONObject, JSONValue
from lantern.canonical import canonical
from lantern.errors import ProblemError
from lantern.grants import grant_key, mirror_ok
from lantern.signatures import DeviceKey, NonceCache
from lantern.uid import is_valid_uid
from lantern.vocabulary import SHA256

PERMIT, CARD, WITHDRAWN = "lantern-permit-1", "lantern-card-1", "lantern-withdrawn-1"
#: `offline.lifetime` in seconds: its bounds, and a good default (SPEC.md § 27).
LIFETIME_RANGE = (3600, 30 * 86400)
LIFETIME = 7 * 86400
#: SPEC.md § 13: the files of a permit, the entries of each list of what was withdrawn, a statement or a proof in bytes.
FILES_LIMIT = 100_000
WITHDRAWN_LIMIT = 50_000
STATEMENT_LIMIT = 1024
#: The mirrors a permit's answer names at most (§ 27.1).
MIRRORS_LIMIT = 8
#: A holder asks its server for what was withdrawn within these seconds (§ 27.4, L-27.4-5), and waits for it that long.
ASK_EVERY = 60.0
ASK_TIMEOUT = 10.0
#: A request on a permit is signed within these seconds of the holder's time (L-27.4-3).
SKEW = 300
#: What a request on a permit carries, and its signature covers after the method and the address (§ 27.4).
HEADERS = ("Lantern-Permit", "Lantern-Proof", "Lantern-Holder")
NAMED = tuple(h.lower() for h in HEADERS)

_STATEMENT = re.compile(r"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{86})")
_PROOF = re.compile(r"(0|[1-9][0-9]{0,5});path=:([A-Za-z0-9+/]*={0,2}):")
_ACCOUNT = re.compile(r"[A-Za-z0-9_-]{8,64}")
_KEYID = re.compile(r"[A-Za-z0-9_-]{43}")
_TIME_LIMIT = 1 << 53
_LOG = logging.getLogger("lantern")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _number(value: object) -> int | None:
    """A time in Unix seconds, or a count; None for anything else."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < _TIME_LIMIT else None


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


# The list of a permit, and the tree over it (SPEC.md § 27.2, RFC 9162 § 2.1).


def _leaf(sha256: str) -> bytes:
    return hashlib.sha256(b"\0" + bytes.fromhex(sha256)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\1" + left + right).digest()


def _above(row: Sequence[bytes]) -> list[bytes]:
    """The level above `row`: a last hash without a neighbour goes up as it is, which makes RFC 9162's tree."""
    return [_node(row[i], row[i + 1]) if i + 1 < len(row) else row[i] for i in range(0, len(row), 2)]


def files_root(files: Sequence[str]) -> str:
    """The root of the tree over a permit's list: the SHA-256 of its files, each once, in ascending order."""
    row = [_leaf(f) for f in files]
    while len(row) > 1:
        row = _above(row)
    return (row[0] if row else hashlib.sha256(b"").digest()).hex()


def file_proof(files: Sequence[str], sha256: str) -> str:
    """`Lantern-Proof` for a file of the list (§ 27.4): its place, and the hashes that lead from it to the root.
    ValueError for a file that the list does not have."""
    place = bisect_left(files, sha256)
    if place == len(files) or files[place] != sha256:
        raise ValueError("the permit does not list this file")
    row, at, path = [_leaf(f) for f in files], place, b""
    while len(row) > 1:
        if at ^ 1 < len(row):
            path += row[at ^ 1]
        row, at = _above(row), at >> 1
    return f"{place};path=:{base64.b64encode(path).decode()}:"


def read_proof(text: str | None) -> tuple[int, list[bytes]] | None:
    """(the place, the hashes) of a `Lantern-Proof`; None when it is not one."""
    m = _PROOF.fullmatch(text.strip()) if isinstance(text, str) and len(text) <= STATEMENT_LIMIT else None
    if m is None:
        return None
    try:
        raw = base64.b64decode(m.group(2), validate=True)
    except (binascii.Error, ValueError):
        return None
    return (int(m.group(1)), [raw[i : i + 32] for i in range(0, len(raw), 32)]) if len(raw) % 32 == 0 else None


def proof_leads(sha256: str, place: int, count: int, path: Sequence[bytes], root: str) -> bool:
    """Whether `path` leads from this file, at `place` of `count`, to `root` (RFC 9162 § 2.1.3.2)."""
    if not 0 <= place < count:
        return False
    f, s, r = place, count - 1, _leaf(sha256)
    for p in path:
        if s == 0:
            return False
        if f & 1 or f == s:
            r = _node(p, r)
            while f and not f & 1:
                f, s = f >> 1, s >> 1
        else:
            r = _node(r, p)
        f, s = f >> 1, s >> 1
    return s == 0 and hmac.compare_digest(r.hex(), root)


# Statements (SPEC.md § 27.1, § 27.5): <payload>.<signature>, as a grant is written.


@dataclass(frozen=True)
class PermitPayload:
    """What a permit states: whose key may read which list, of which server, from when until when. `account` is the
    same for the devices of one account, and says nothing else."""

    account: str
    count: int
    exp: int
    iat: int
    key: bytes
    root: str
    uid: str


@dataclass(frozen=True)
class CardPayload:
    """What a card states: that the peer `peer` of the server `uid` has the certificate `spki`."""

    exp: int
    iat: int
    peer: str
    spki: str
    uid: str


def _make(seed: bytes, doc: JSONObject) -> str:
    payload = canonical(doc)
    return _b64url(payload) + "." + _b64url(ed25519.sign(seed, payload))


def make_permit(seed: bytes, permit: PermitPayload) -> str:
    """A permit signed by the server's grant key (its 32-byte Ed25519 seed)."""
    if not (_ACCOUNT.fullmatch(permit.account) and _is_sha256(permit.root) and len(permit.key) == 32):
        raise ValueError("a permit names an account by 8 to 64 characters of base64url, a key of 32 bytes and a root")
    return _make(
        seed,
        {
            "account": permit.account,
            "count": permit.count,
            "exp": permit.exp,
            "iat": permit.iat,
            "key": base64.b64encode(permit.key).decode(),
            "purpose": PERMIT,
            "root": permit.root,
            "uid": permit.uid,
        },
    )


def make_card(seed: bytes, card: CardPayload) -> str:
    """A card signed by the server's grant key."""
    if not is_valid_uid(card.peer) or not _is_sha256(card.spki):
        raise ValueError("a card names a peer by its uid, and its certificate by a SHA-256 in lower-case hex")
    return _make(
        seed,
        {
            "exp": card.exp,
            "iat": card.iat,
            "peer": card.peer,
            "purpose": CARD,
            "spki": card.spki,
            "uid": card.uid,
        },
    )


def _read(text: object, purpose: str, names: Collection[str], uid: str, key: bytes) -> JSONObject | None:
    """The payload of a statement of this purpose that the server `uid` signed, by its very bytes; None otherwise."""
    m = _STATEMENT.fullmatch(text) if isinstance(text, str) and len(text) <= STATEMENT_LIMIT else None
    if m is None:
        return None
    try:
        payload, signature = _unb64url(m.group(1)), _unb64url(m.group(2))
        doc = json.loads(payload.decode("ascii"))
        if not isinstance(doc, dict) or doc.keys() != set(names) or payload != canonical(doc):
            return None
    except (ValueError, TypeError, RecursionError):
        return None
    if doc["purpose"] != purpose or doc["uid"] != uid or _number(doc["exp"]) is None or _number(doc["iat"]) is None:
        return None
    return doc if ed25519.verify(key, payload, signature) else None


_PERMIT_KEYS = ("account", "count", "exp", "iat", "key", "purpose", "root", "uid")
_CARD_KEYS = ("exp", "iat", "peer", "purpose", "spki", "uid")


def read_permit(text: object, uid: str, key: bytes) -> PermitPayload | None:
    """What a permit states, when the server `uid` signed it with its grant key `key`; None otherwise. Its end is the
    caller's to check, by its own time."""
    doc = _read(text, PERMIT, _PERMIT_KEYS, uid, key)
    if doc is None:
        return None
    account, root, bound = doc["account"], doc["root"], grant_key(str(doc["key"]))
    count, exp, iat = _number(doc["count"]), _number(doc["exp"]), _number(doc["iat"])
    if not (isinstance(account, str) and _ACCOUNT.fullmatch(account) and isinstance(root, str) and _is_sha256(root)):
        return None
    if bound is None or doc["key"] != base64.b64encode(bound).decode() or None in (count, exp, iat):
        return None
    return PermitPayload(account, count or 0, exp or 0, iat or 0, bound, root, uid)


def read_card(text: object, uid: str, key: bytes) -> CardPayload | None:
    """What a card states, when the server `uid` signed it with its grant key `key`; None otherwise."""
    doc = _read(text, CARD, _CARD_KEYS, uid, key)
    peer, spki = (doc["peer"], doc["spki"]) if doc is not None else (None, None)
    if doc is None or not isinstance(peer, str) or not isinstance(spki, str) or not _is_sha256(spki):
        return None
    return CardPayload(_number(doc["exp"]) or 0, _number(doc["iat"]) or 0, peer, spki, uid)


# What was withdrawn (SPEC.md § 27.3).


@dataclass(frozen=True)
class Withdrawn:
    """What a server took back: `keys` {a device's keyid: time} and `files` {a file's SHA-256: time}. A permit made at
    that time or before opens nothing (of that device), or not that file. `iat`: when the list last changed."""

    iat: int
    keys: Mapping[str, int] = field(default_factory=dict)
    files: Mapping[str, int] = field(default_factory=dict)

    def ends(self, permit: PermitPayload, sha256: str) -> bool:
        """Whether `permit` no longer opens the file `sha256`."""
        return self.keys.get(signatures.keyid(permit.key), -1) >= permit.iat or self.files.get(sha256, -1) >= permit.iat


def make_withdrawn(seed: bytes, uid: str, withdrawn: Withdrawn) -> JSONObject:
    """The document of GET <base>/v1/offline/withdrawn, signed by the server's grant key."""
    doc: JSONObject = {
        "schema": SCHEMA,
        "purpose": WITHDRAWN,
        "uid": uid,
        "iat": withdrawn.iat,
        "keys": [[k, at] for k, at in sorted(withdrawn.keys.items())],
        "files": [[f, at] for f, at in sorted(withdrawn.files.items())],
    }
    return {**doc, "signature": base64.b64encode(ed25519.sign(seed, canonical(doc))).decode()}


def _entries(value: JSONValue, ok: Callable[[str], object]) -> dict[str, int] | None:
    """{name: time} of a list of pairs, each `ok`, each once, in ascending order; None for anything else."""
    if not isinstance(value, list) or len(value) > WITHDRAWN_LIMIT:
        return None
    out: dict[str, int] = {}
    last = ""
    for entry in value:
        if not isinstance(entry, list) or len(entry) != 2:
            return None
        name, at = entry[0], _number(entry[1])
        if not isinstance(name, str) or not ok(name) or at is None or name <= last:
            return None
        out[name], last = at, name
    return out


def read_withdrawn(doc: object, uid: str, key: bytes) -> Withdrawn | None:
    """What the server `uid` withdrew, when it signed `doc` with its grant key `key`; None otherwise (L-27.4-6). A
    `schema` newer than this library's is read as none."""
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or isinstance(doc.get("schema"), bool):
        return None
    iat = _number(doc.get("iat"))
    if doc.get("purpose") != WITHDRAWN or doc.get("uid") != uid or iat is None:
        return None
    text = doc.get("signature")
    try:
        signature = base64.b64decode(text, validate=True) if isinstance(text, str) else b""
        body = canonical({k: v for k, v in doc.items() if k != "signature"})
    except (ValueError, TypeError, RecursionError):
        return None
    if len(signature) != 64 or not ed25519.verify(key, body, signature):
        return None
    keys, files = _entries(doc.get("keys"), _KEYID.fullmatch), _entries(doc.get("files"), SHA256.fullmatch)
    return Withdrawn(iat, keys, files) if keys is not None and files is not None else None


# What a holder does (SPEC.md § 27.4).

#: The server's answer to a holder: its status (None: it did not answer within 10 seconds), its document, and the time
#: of its `Date` (None: it gave none).
Asked = tuple[int | None, JSONValue, float | None]
#: Why a holder does not serve, for its own log: its answer is the same whatever the reason (L-27.4-8).
Why = Literal["server", "plain", "permit", "account", "holder", "signature", "proof", "withdrawn"]


def awake_and_asleep() -> float:
    """Seconds since the device started, those it slept included where the system counts them: a console that wakes up
    asked its server long ago, which `time.monotonic()` may not say."""
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return time.monotonic() if clock is None else time.clock_gettime(clock)


def is_loopback(host: str | None) -> bool:
    """Whether a permit may go over plain HTTP to this host: on the device itself, for tests (L-27.4-9)."""
    return host is not None and re.fullmatch(r"localhost|::1|127(\.[0-9]{1,3}){3}", host) is not None


class Holder:
    """What a mirror, or a console that shares, checks of a request on a permit before it serves (SPEC.md § 27.4).

    `uid` and `key` are its server's, read over a connection it authenticated (L-27.4-1). `ask()` asks that server for
    what was withdrawn (GET <base>/v1/offline/withdrawn) and gives an `Asked`, None as its status when nothing came for
    10 seconds. `kept` is what `keep()` gave before a restart, and `save(kept)` keeps it each time it changes: without
    them, a holder that starts while its server is away serves nobody (L-27.4-7). `account`: the value of its own
    account, the only one served (§ 27.5); None for all those of the server. `spki`: the fingerprint of the certificate
    it shows, None over plain HTTP, which it takes on loopback alone. `hosts`: the names of a mirror whose certificate
    another program holds, enough without the fingerprint (`north.example.org`, with its port unless it is 443).

    It asks at most once a minute, from the thread of a request: at the first one, and when nothing was asked for a
    minute, that request waits for the answer; under a steady load the question goes in the background, so that a server
    that is down never slows a file. `watch()` asks each minute whatever the load, so that no request waits.
    """

    def __init__(
        self,
        uid: str,
        key: bytes,
        ask: Callable[[], Asked],
        *,
        kept: Mapping[str, JSONValue] | None = None,
        save: Callable[[JSONObject], object] | None = None,
        account: str | None = None,
        spki: str | None = None,
        hosts: Collection[str] = (),
        nonces: NonceCache | None = None,
        clock: Callable[[], float] = time.time,
        elapsed: Callable[[], float] = awake_and_asleep,
    ) -> None:
        if account is not None and not _ACCOUNT.fullmatch(account):
            raise ValueError("account is a permit's: 8 to 64 characters of base64url")
        if spki is not None and not _is_sha256(spki):
            raise ValueError("spki is the SHA-256 of the certificate's key, in lower-case hex")
        self.uid, self.key, self.account, self.spki = uid, key, account, spki
        self.hosts = frozenset(h.lower() for h in hosts)
        self._ask, self._save, self._clock, self._elapsed = ask, save, clock, elapsed
        self._nonces = nonces or NonceCache(2 * SKEW, clock=elapsed)
        self._lock = threading.Lock()  # what it knows
        self._asking = threading.Lock()  # one question at a time
        self._read: OrderedDict[str, PermitPayload] = OrderedDict()
        kept = kept or {}
        self._document = kept.get("withdrawn")
        self._withdrawn = read_withdrawn(self._document, uid, key)
        self._refused = kept.get("refused") is True
        self._time = max(_number(kept.get("time")) or 0, self._withdrawn.iat if self._withdrawn else 0)
        self._began: float | None = None
        self._ended: float | None = None

    def keep(self) -> JSONObject:
        """What outlives a restart (L-27.4-7), with `uid` and `key`, which are its owner's to keep."""
        with self._lock:
            return {"time": self._time, "refused": self._refused, "withdrawn": self._document}

    def now(self) -> int:
        """The time it goes by, which the `Date` of its answers gives (L-27.4-3): its clock, never before the last time
        its server gave (L-27.4-2)."""
        return max(int(self._clock()), self._time)

    @property
    def serves(self) -> bool:
        """Whether it has a list to go by, and its server did not refuse it one."""
        with self._lock:
            return self._withdrawn is not None and not self._refused

    # The questions to its server (L-27.4-5).

    def _learn(self, answer: Asked) -> None:
        status, doc, date = answer
        said = int(date) if date is not None and 0 <= date < _TIME_LIMIT else 0
        with self._lock:
            self._time = max(self._time, said)  # of any answer (L-27.4-2)
            if status == 200:
                new = read_withdrawn(doc, self.uid, self.key)
                self._refused = new is None  # it no longer signs with the key this holder knows
                if new is not None:
                    if self._withdrawn is None or new.iat >= self._withdrawn.iat:  # never an older one (L-27.4-6)
                        self._withdrawn, self._document = new, doc
                    self._time = max(self._time, new.iat)
            elif status is not None and status < 500 and status not in (408, 429):
                self._refused = True

    def _question(self, *, wait: bool) -> bool:
        """Asks the server, unless it was asked meanwhile or, when it may not `wait`, is being asked. Whether it did."""
        if not self._asking.acquire(blocking=wait):
            return False
        try:
            if not self._due(self._began):
                return False
            self._began = self._elapsed()
            try:
                answer = self._ask()
            except Exception:  # noqa: BLE001 - whatever failed, the server gave no answer
                answer = (None, None, None)
            self._learn(answer)
            self._ended = self._elapsed()
        finally:
            self._asking.release()
        if self._save is not None:
            try:
                self._save(self.keep())
            except Exception:  # noqa: BLE001 - a full disk is no reason to refuse what this holder may serve now
                _LOG.exception("what a holder learnt of its server could not be kept")
        return True

    def _due(self, since: float | None) -> bool:
        return since is None or not 0 <= self._elapsed() - since < ASK_EVERY

    def follow(self) -> bool:
        """Asks the server again when it is time, and says whether this holder may serve on permits."""
        if self._due(self._ended):
            self._question(wait=True)
        elif self._due(self._began):
            threading.Thread(target=self._question, kwargs={"wait": False}, name="lantern-holder", daemon=True).start()
        return self.serves

    def watch(self, stop: threading.Event) -> threading.Thread:
        """Asks each minute, in a thread, until `stop` is set, so that no request waits for the answer."""

        def run() -> None:
            while True:
                self._question(wait=True)
                left = ASK_EVERY - (self._elapsed() - self._began) if self._began is not None else 0.0
                if stop.wait(max(left, 0.1)):
                    return

        thread = threading.Thread(target=run, name="lantern-holder-watch", daemon=True)
        thread.start()
        return thread

    # A request.

    def _permit(self, text: str | None) -> PermitPayload | None:
        """A permit of this holder's server. Those that verified are remembered: each chunk of a file brings its own."""
        if text is None or len(text) > STATEMENT_LIMIT:
            return None
        with self._lock:
            found = self._read.get(text)
        if found is None:
            found = read_permit(text, self.uid, self.key)
            if found is not None:
                with self._lock:
                    self._read[text] = found
                    while len(self._read) > 256:
                        self._read.popitem(last=False)
        return found

    def why_not(self, method: str, uri: str, headers: Mapping[str, str], sha256: str) -> Why | None:
        """None when this request may have the file `sha256`, that of its path; else why not, for the holder's own log
        alone. To every reason the answer is the same `403` `forbidden`, without `WWW-Authenticate`, whether the holder
        has the file or not (L-27.4-8); `404` is for a request that passed. `uri` is the request's @target-uri
        (signatures.received_uri()), its scheme the one the request really came by.

        Raises signatures.NonceCacheFull when this device asked for too much: `429`."""
        if not self.follow():
            return "server"
        parts = urlsplit(uri)
        if parts.scheme != "https" and not is_loopback(parts.hostname):  # never in clear (L-27.4-9)
            return "plain"
        now = self.now()
        permit = self._permit(headers.get(HEADERS[0]))
        if permit is None or permit.exp < now:
            return "permit"
        if self.account is not None and permit.account != self.account:
            return "account"
        # "none" says nothing of a certificate: enough in clear alone, on this device
        presented = self.spki or ("none" if parts.scheme != "https" else None)
        if (presented is None or headers.get(HEADERS[2]) != presented) and parts.netloc.lower() not in self.hosts:
            return "holder"  # made for another holder, which sent it on (L-27.4-11)
        proof = read_proof(headers.get(HEADERS[1]))
        if proof is None or not proof_leads(sha256, proof[0], permit.count, proof[1], permit.root):
            return "proof"
        with self._lock:
            withdrawn = self._withdrawn
        if withdrawn is None or withdrawn.ends(permit, sha256):
            return "withdrawn"
        # Last: a nonce is remembered for a request that may be served alone, so that others do not fill the memory
        try:
            signatures.verify_request(
                method,
                uri,
                headers,
                permit.key,
                with_token=False,
                with_body=False,
                nonces=self._nonces,
                skew=SKEW,
                now=now,
                named=NAMED,
            )
        except signatures.Refused:
            return "signature"
        return None


# What a client keeps and decides (SPEC.md § 27.6).

WithoutServer = Literal["server", "permit", "erase"]
AfterHolder = Literal["keep", "sign", "next"]


class OfflineSource(NamedTuple):
    """A mirror that takes permits: its base, and the fingerprint of its certificate when no CA vouches for it."""

    url: str
    spki: str | None = None


def permit_problem(
    text: object, files: object, *, uid: str, key: bytes, device_key: bytes, lifetime: int, now: float
) -> str | None:
    """What is wrong with the permit `text` and its list `files` (L-27.2-2), for the device whose public key is
    `device_key`; None when a client keeps them. `uid`, `key` and `lifetime` are the server's, from its handshake."""
    permit = read_permit(text, uid, key)
    if permit is None:
        return "the permit is not one that this server signed"
    if permit.key != device_key:
        return "the permit is bound to another key"
    if not now < permit.exp <= permit.iat + lifetime:
        return "the permit is past its end, or longer than offline.lifetime"
    if not isinstance(files, list) or len(files) > FILES_LIMIT or not all(_is_sha256(f) for f in files):
        return "the list is not of SHA-256, each once, in order"
    if any(a >= b for a, b in pairwise(files)):
        return "the list is not of SHA-256, each once, in order"
    if len(files) != permit.count or files_root(files) != permit.root:
        return "the list is not the permit's"
    return None


def vouched_for(card: object, *, uid: str, key: bytes, peer: str | None, presented: str | None, now: float) -> bool:
    """Whether a client sends its permit to the peer `peer` (L-27.5-7): `card` is what that peer gave for the server
    `uid`, whose grant key is `key`; `presented`, the fingerprint of the certificate of the connection the client then
    uses, None over plain HTTP."""
    found = read_card(card, uid, key) if peer and presented else None
    return found is not None and found.exp >= now and found.peer == peer and found.spki == presented


def without_server(status: int | None, code: str | None = None) -> WithoutServer:
    """What a client does of its server's answer, `status` None when none came for 10 seconds: go on with the "server",
    use the "permit" (L-27.6-1), or "erase" it with its list (L-27.6-2)."""
    if status == 401 or (status == 403 and code == "account_frozen"):
        return "erase"
    return "permit" if status is None or (status >= 500 and code != "queued") else "server"


def erases(error: Exception) -> bool:
    """Whether what a server answered has its permit and its list erased (L-27.6-2)."""
    return isinstance(error, ProblemError) and without_server(error.status, error.code) == "erase"


def after_holder(status: int | None, signed_at: float, date: float | None, again: bool = False) -> AfterHolder:
    """What a client does of a holder's answer (L-27.6-5): "keep" what it checks, "sign" once more with the holder's
    time, or go on with the "next". `signed_at`: the `created` it signed with; `date`: the answer's `Date`; `again`: it
    signed twice already."""
    if status in (200, 206):
        return "keep"
    return "sign" if status == 403 and not again and date is not None and abs(date - signed_at) > SKEW else "next"


@dataclass(frozen=True)
class KeptPermit:
    """What a client keeps of a server for when it is away (§ 27.6), for each profile of the console, with the
    catalogue: the permit, its list and the mirrors that came with it, and the server's `uid` and grant key, read over
    the connection it trusts. `asked`: when it was given, by the server's time.

    Keep `to_json()` where the token is kept, and written with the catalogue so that a power cut leaves the old ones or
    the new ones. Erase it when its user signs out or removes the server, and when `without_server()` says "erase"."""

    uid: str
    key: bytes
    permit: str
    files: tuple[str, ...]
    exp: int
    iat: int
    root: str
    account: str
    mirrors: tuple[OfflineSource, ...] = ()
    #: Whether the server lets consoles give files on a permit (`offline.peers`).
    peers: bool = False
    asked: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "_proofs", {})

    def lists(self, sha256: str) -> bool:
        """Whether the permit lists this file. That is not to be shown as "available": it may be that nobody nearby
        holds it (L-27.6-6)."""
        place = bisect_left(self.files, sha256)
        return place < len(self.files) and self.files[place] == sha256

    def good(self, now: float) -> bool:
        return now < self.exp

    def proof(self, sha256: str) -> str:
        """`Lantern-Proof` for a file of the list; ValueError for another."""
        proofs: dict[str, str] = self._proofs  # type: ignore[attr-defined]
        if sha256 not in proofs:
            proofs[sha256] = file_proof(self.files, sha256)
        return proofs[sha256]

    def headers(
        self,
        device: DeviceKey,
        sha256: str,
        method: str,
        uri: str,
        presented: str | None,
        *,
        created: int | None = None,
        nonce: str | None = None,
    ) -> dict[str, str]:
        """All a request for the file `sha256` carries of its device (§ 27.4), signed for `uri` and for the holder whose
        certificate, on this very connection, has the fingerprint `presented` (L-27.6-8); None over plain HTTP, on
        loopback. A new signature for each request: a holder takes a nonce once."""
        headers = dict(zip(HEADERS, (self.permit, self.proof(sha256), presented or "none"), strict=True))
        signatures.sign_request(device, method, uri, headers, None, created=created, nonce=nonce, named=NAMED)
        return headers

    def to_json(self) -> JSONObject:
        return {
            "schema": SCHEMA,
            "uid": self.uid,
            "key": base64.b64encode(self.key).decode(),
            "permit": self.permit,
            "files": [*self.files],
            "mirrors": [{"url": m.url, **({"spki": m.spki} if m.spki is not None else {})} for m in self.mirrors],
            "peers": self.peers,
            "asked": self.asked,
        }

    @classmethod
    def from_json(cls, doc: object) -> KeptPermit | None:
        """What to_json() gave, checked again whole; None for anything else, a newer `schema` included."""
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or isinstance(doc.get("schema"), bool):
            return None
        uid, key, files, asked = doc.get("uid"), doc.get("key"), doc.get("files"), doc.get("asked")
        raw = grant_key(key) if isinstance(key, str) else None
        if raw is None or not isinstance(uid, str) or not isinstance(files, list):
            return None
        permit = read_permit(doc.get("permit"), uid, raw)
        if permit is None or len(files) != permit.count or not all(_is_sha256(f) for f in files):
            return None
        if files_root(files) != permit.root:
            return None
        return cls.of(
            str(doc["permit"]),
            permit,
            raw,
            files,
            read_mirrors(doc.get("mirrors")),
            peers=doc.get("peers") is True,
            asked=_number(asked) or 0,
        )

    @classmethod
    def of(
        cls,
        text: str,
        permit: PermitPayload,
        key: bytes,
        files: Iterable[str],
        mirrors: Iterable[OfflineSource],
        *,
        peers: bool,
        asked: int,
    ) -> KeptPermit:
        """A permit that permit_problem() found right, with what goes with it."""
        return cls(
            uid=permit.uid,
            key=key,
            permit=text,
            files=tuple(files),
            exp=permit.exp,
            iat=permit.iat,
            root=permit.root,
            account=permit.account,
            mirrors=tuple(mirrors),
            peers=peers,
            asked=asked,
        )


def read_mirrors(value: JSONValue) -> list[OfflineSource]:
    """The mirrors of a permit's answer that a client may ask (§ 27.1): HTTPS alone, 8 at most, one with a wrong `spki`
    skipped, never read as one without."""
    out: list[OfflineSource] = []
    for m in value[:MIRRORS_LIMIT] if isinstance(value, list) else []:
        url, spki = (m.get("url"), m.get("spki")) if isinstance(m, dict) else (None, None)
        if not isinstance(m, dict) or not isinstance(url, str) or not url.startswith("https://") or not mirror_ok(url):
            continue
        parts = urlsplit(url)
        if parts.query or parts.fragment:
            continue
        if "spki" in m and not (isinstance(spki, str) and _is_sha256(spki)):
            continue
        out.append(OfflineSource(url.rstrip("/"), spki if isinstance(spki, str) else None))
    return out


__all__ = [
    "ASK_EVERY",
    "ASK_TIMEOUT",
    "CARD",
    "FILES_LIMIT",
    "HEADERS",
    "LIFETIME",
    "LIFETIME_RANGE",
    "MIRRORS_LIMIT",
    "NAMED",
    "PERMIT",
    "SKEW",
    "STATEMENT_LIMIT",
    "WITHDRAWN",
    "WITHDRAWN_LIMIT",
    "AfterHolder",
    "Asked",
    "CardPayload",
    "Holder",
    "KeptPermit",
    "OfflineSource",
    "PermitPayload",
    "Why",
    "Withdrawn",
    "WithoutServer",
    "after_holder",
    "awake_and_asleep",
    "erases",
    "file_proof",
    "files_root",
    "is_loopback",
    "make_card",
    "make_permit",
    "make_withdrawn",
    "permit_problem",
    "proof_leads",
    "read_card",
    "read_mirrors",
    "read_permit",
    "read_proof",
    "read_withdrawn",
    "vouched_for",
    "without_server",
]
