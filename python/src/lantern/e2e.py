"""End-to-end encrypted backups: of saves (SPEC.md § 9.4), scheme
`lantern-save-e2e-1`, and of an app's own data (§ 9.5), scheme
`lantern-app-e2e-1`. A backup is encrypted on the device with a key its
user's devices alone hold, so that the server keeps bytes it cannot read.

    from lantern.e2e import SaveKey, encrypt_file, decrypt_file

    key = SaveKey.generate()            # once per user; keep it where the system keeps keys
    show(key.phrase())                  # only when the user asks (L-9.4-8): 14 groups of 4 symbols
    header = encrypt_file(key, "save.zip", "save.lne")
    decrypt_file(key, "save.lne", "back.zip")   # refuses a backup changed in any way (L-9.4-1)

- The save key's **id** and **wrapping key** come from it by HKDF-SHA-256
  (RFC 5869); only the id leaves the device (L-9.4-2).
- A backup is an 88-byte header (`LTNE2E01`, the key id, the wrap's nonce,
  a random file key sealed by the wrapping key), then the archive in chunks
  of 64 KiB, each sealed by the file key with XChaCha20-Poly1305: its index
  and whether it is the last in its nonce, the header as additional data
  (age's STREAM). A chunk cut, moved, dropped or added never opens.
- The key travels as a **recovery phrase** in the pairing alphabet (56
  symbols with a 24-bit check, `7KQ2-MZ4P-…`) or a **QR code**'s text
  (`LANTERN-SAVE-KEY-1:` and the 56 symbols).
- An **app's own backup** is the same construction under the same key and
  phrase, but for its first bytes (`LTNAPP01`) and a wrapping key of each
  homebrew's own: give `homebrew`, its id, to the functions below. One made
  for a homebrew opens neither for another nor as a save's.

        sealed = encrypt(key, content, homebrew="org.example.frostline")
        content = decrypt(key, sealed, homebrew="org.example.frostline")

**Saves between consoles** (§ 9.6): a backup says what it was made from
(`parents`, in clear) and, sealed under the same key, whose it is and what it
holds (scheme `lantern-save-seal-1`).

    block = SaveBlock(sha256, parents, person, "Lea", content_sha256(files), copy, [base_copy])
    sealed = seal_block(key, "switch", title_id, block)   # sha256: of the bytes sent
    block = read_block(key, entry)                        # None: ignore it
    found = conclude(entries, base)                       # "same", "newer" or "ask"

`copy` names the copy itself, `copy_parents` those it was made from, the
newest first: 32 lower-case hex digits each (`secrets.token_hex(16)` when the
copy is made), kept wherever the copy goes (L-9.6-11).

Nothing is written into a console unless its user asks (L-9.6-8). After a
choice, the next backup names every head shown in `parents`, the newest first,
8 at most: `parents=list(found.heads[:8])` (L-9.6-10).

The AEAD is RFC 8439's ChaCha20-Poly1305 of the `cryptography` package (the
`crypto` extra), after HChaCha20 (draft-irtf-cfrg-xchacha-03 § 2.2), which is
written here: 20 rounds of additions, rotations and exclusive ors of 32-bit
words, with neither table nor branch on the key, run twice per backup (the
wrap, and the chunks' subkey, whose 16 first nonce bytes are always zero).
HKDF, the key id, the phrases and the QR text need nothing but the standard
library; sealing and opening need the extra, and say so when it is missing.

Every function is checked byte for byte against the specification's
vectors (vectors/encrypted-saves.json, vectors/app-backups.json,
vectors/save-lineage.json).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

from lantern._base import JSONObject, LanternError
from lantern._generated.models import Save
from lantern.vocabulary import HOMEBREW_ID

SCHEME = "lantern-save-e2e-1"
MAGIC = b"LTNE2E01"
#: An app's own backups (SPEC.md § 9.5): their scheme and their first 8 bytes.
APP_SCHEME = "lantern-app-e2e-1"
APP_MAGIC = b"LTNAPP01"
#: What a save backup says of itself between consoles (SPEC.md § 9.6): the scheme, its first 8 bytes, and the
#: bytes a block holds at most.
SEAL_SCHEME = "lantern-save-seal-1"
SEAL_MAGIC = b"LTNSEAL1"
BLOCK_LIMIT = 1024
#: The header: magic 8, key id 8, wrap nonce 24, the wrapped file key 32 + its tag 16.
HEADER = 88
CHUNK = 65536
TAG = 16
KEY = 32
NONCE = 24
#: The pairing alphabet (SPEC.md § 5.2): 5 bits a symbol, no 0, O, 1 or I.
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
QR_PREFIX = "LANTERN-SAVE-KEY-1:"
SYMBOLS = 56
_INFO_ID = b"lantern-save-e2e-1 key id"
_INFO_WRAP = b"lantern-save-e2e-1 wrap"
_INFO_WRAP_APP = b"lantern-app-e2e-1 wrap "
_CHECK = b"lantern-save-key"


class RefusedBackup(LanternError):
    """An encrypted backup a reader must refuse (L-9.4-1): of another key, a header or a chunk that does not
    open, a last chunk not marked last, or bytes after it. Restore nothing of it."""


class ArchiveChanged(LanternError):
    """The archive of a backup is not what it was when a chunk was first sealed (L-9.4-10): sealing it again
    would put two plaintexts under one key and one nonce. Stop the upload and start another backup."""


class BadPhrase(ValueError):
    """A recovery phrase or a QR code that is not a save key's: symbols outside the alphabet, too few or too
    many, or a check that does not match (L-9.4-7). Say so before anything else."""


# HKDF-SHA-256 (RFC 5869).


def hkdf_sha256(ikm: bytes, info: bytes, length: int = 32, salt: bytes = b"") -> bytes:
    """HKDF-SHA-256: an empty salt is HashLen zero bytes (RFC 5869 § 2.2)."""
    if not 0 < length <= 255 * 32:
        raise ValueError("HKDF-SHA-256 gives 1 to 8160 bytes")
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    out, block = b"", b""
    for i in range(1, -(-length // 32) + 1):
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
    return out[:length]


# HChaCha20 (draft-irtf-cfrg-xchacha-03 § 2.2).

_MASK = 0xFFFFFFFF
_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _quarter(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & _MASK
    x[d] ^= x[a]
    x[d] = ((x[d] << 16) | (x[d] >> 16)) & _MASK
    x[c] = (x[c] + x[d]) & _MASK
    x[b] ^= x[c]
    x[b] = ((x[b] << 12) | (x[b] >> 20)) & _MASK
    x[a] = (x[a] + x[b]) & _MASK
    x[d] ^= x[a]
    x[d] = ((x[d] << 8) | (x[d] >> 24)) & _MASK
    x[c] = (x[c] + x[d]) & _MASK
    x[b] ^= x[c]
    x[b] = ((x[b] << 7) | (x[b] >> 25)) & _MASK


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """HChaCha20: a 32-byte subkey from a 32-byte key and 16 bytes of nonce."""
    if len(key) != KEY or len(nonce16) != 16:
        raise ValueError("HChaCha20 takes a 32-byte key and a 16-byte nonce")
    x = [*_SIGMA, *struct.unpack("<8I", key), *struct.unpack("<4I", nonce16)]
    for _ in range(10):
        _quarter(x, 0, 4, 8, 12)
        _quarter(x, 1, 5, 9, 13)
        _quarter(x, 2, 6, 10, 14)
        _quarter(x, 3, 7, 11, 15)
        _quarter(x, 0, 5, 10, 15)
        _quarter(x, 1, 6, 11, 12)
        _quarter(x, 2, 7, 8, 13)
        _quarter(x, 3, 4, 9, 14)
    return struct.pack("<8I", *x[0:4], *x[12:16])


# XChaCha20-Poly1305, over the `cryptography` package's ChaCha20-Poly1305.

Seal = Callable[[bytes, bytes, bytes], bytes]


class _Aead:
    """XChaCha20-Poly1305 under one key: HChaCha20 once per distinct first half of the nonce."""

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY:
            raise ValueError("XChaCha20-Poly1305 takes a 32-byte key")
        try:
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        except ImportError as e:  # pragma: no cover - the extra is missing
            raise ImportError("encrypted saves need the crypto extra: pip install 'lantern-protocol[crypto]'") from e
        self._cls = ChaCha20Poly1305
        self._key = key
        self._subkeys: dict[bytes, object] = {}

    def _cipher(self, nonce: bytes) -> object:
        head = nonce[:16]
        found = self._subkeys.get(head)
        if found is None:
            found = self._subkeys[head] = self._cls(hchacha20(self._key, head))
        return found

    def seal(self, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        if len(nonce) != NONCE:
            raise ValueError("XChaCha20-Poly1305 takes a 24-byte nonce")
        cipher = self._cipher(nonce)
        sealed: bytes = cipher.encrypt(bytes(4) + nonce[16:], plaintext, aad)  # type: ignore[attr-defined]
        return sealed

    def open(self, nonce: bytes, sealed: bytes, aad: bytes) -> bytes | None:
        from cryptography.exceptions import InvalidTag

        if len(nonce) != NONCE or len(sealed) < TAG:
            return None
        cipher = self._cipher(nonce)
        try:
            opened: bytes = cipher.decrypt(bytes(4) + nonce[16:], sealed, aad)  # type: ignore[attr-defined]
        except InvalidTag:
            return None
        return opened


def xchacha20poly1305_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """The ciphertext, then its 16-byte tag (the `crypto` extra)."""
    return _Aead(key).seal(nonce, plaintext, aad)


def xchacha20poly1305_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes | None:
    """The plaintext; None when the tag does not match (the `crypto` extra)."""
    return _Aead(key).open(nonce, sealed, aad)


def available() -> bool:
    """Whether this Python can seal and open backups (the `crypto` extra is installed)."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: F401
    except ImportError:  # pragma: no cover - the extra is missing
        return False
    return True


# The save key and how it travels.


def _check(raw: bytes) -> bytes:
    return hashlib.sha256(_CHECK + raw).digest()[:3]


class SaveKey:
    """A user's save key: 32 random bytes, made once by their first device that encrypts, carried to the
    others by its phrase or QR code, never sent to a server or a peer (L-9.4-2)."""

    __slots__ = ("_raw",)

    def __init__(self, raw: bytes) -> None:
        if len(raw) != KEY:
            raise ValueError("a save key is 32 bytes")
        self._raw = bytes(raw)

    @classmethod
    def generate(cls) -> SaveKey:
        """A new key, from the system's secure random source."""
        return cls(secrets.token_bytes(KEY))

    @property
    def raw(self) -> bytes:
        """The key's 32 bytes: for the system's key store, never for a server."""
        return self._raw

    @property
    def key_id(self) -> str:
        """Which key a backup needs, in clear: the first 8 bytes of HKDF(info `lantern-save-e2e-1 key id`),
        16 lower-case hex digits."""
        return hkdf_sha256(self._raw, _INFO_ID, 8).hex()

    @property
    def wrapping_key(self) -> bytes:
        """What wraps the file keys of the backups of saves."""
        return hkdf_sha256(self._raw, _INFO_WRAP)

    def app_wrapping_key(self, homebrew: str) -> bytes:
        """What wraps the file keys of the own backups of the homebrew of that id (SPEC.md § 9.5)."""
        if not HOMEBREW_ID.match(homebrew):
            raise ValueError(f"{homebrew[:80]!r} is not a homebrew id")
        return hkdf_sha256(self._raw, _INFO_WRAP_APP + homebrew.encode("ascii"))

    def phrase(self) -> str:
        """The recovery phrase: the key and 3 bytes of check, 56 symbols in 14 groups of 4. Show it only
        when the user asks, on the device's own screen (L-9.4-8)."""
        n = int.from_bytes(self._raw + _check(self._raw), "big")
        symbols = "".join(ALPHABET[(n >> (5 * (SYMBOLS - 1 - i))) & 31] for i in range(SYMBOLS))
        return "-".join(symbols[i : i + 4] for i in range(0, SYMBOLS, 4))

    def qr(self) -> str:
        """The QR code's text, which its alphanumeric mode holds as it is."""
        return QR_PREFIX + self.phrase().replace("-", "")

    @classmethod
    def from_phrase(cls, text: str) -> SaveKey:
        """The key a phrase gives, case, spaces and dashes ignored; BadPhrase when it is not 56 symbols of the
        alphabet or its check does not match (L-9.4-7)."""
        symbols = "".join(c for c in text.upper() if c not in " -\t\r\n")
        if len(symbols) != SYMBOLS or any(c not in ALPHABET for c in symbols):
            raise BadPhrase(f"a recovery phrase is {SYMBOLS} symbols of {ALPHABET}")
        n = 0
        for c in symbols:
            n = n << 5 | ALPHABET.index(c)
        raw = n.to_bytes(35, "big")
        if not hmac.compare_digest(raw[32:], _check(raw[:32])):
            raise BadPhrase("the phrase's check does not match: a symbol is mistyped")
        return cls(raw[:32])

    @classmethod
    def from_qr(cls, text: str) -> SaveKey:
        if not text.startswith(QR_PREFIX):
            raise BadPhrase(f"a save key's QR code begins with {QR_PREFIX}")
        return cls.from_phrase(text[len(QR_PREFIX) :])

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SaveKey) and hmac.compare_digest(self._raw, other._raw)

    def __hash__(self) -> int:
        return hash(self.key_id)

    def __repr__(self) -> str:
        return f"SaveKey(id={self.key_id})"


# A backup.


def encrypted_size(size: int) -> int:
    """The bytes of the encrypted backup of an archive of `size` bytes: 88 + size + 16 per chunk."""
    if size < 0:
        raise ValueError("a negative size")
    return HEADER + size + TAG * max(1, -(-size // CHUNK))


def chunk_nonce(index: int, last: bool) -> bytes:
    """Chunk `index`'s nonce: 16 zero bytes, the index on 7 bytes big-endian, then 01 for the last chunk."""
    return bytes(16) + index.to_bytes(7, "big") + (b"\x01" if last else b"\x00")


def _wrapping(key: SaveKey, homebrew: str | None) -> _Aead:
    return _Aead(key.wrapping_key if homebrew is None else key.app_wrapping_key(homebrew))


def make_header(
    key: SaveKey, file_key: bytes | None = None, wrap_nonce: bytes | None = None, *, homebrew: str | None = None
) -> bytes:
    """A new backup's header: a new file key and wrap nonce from the secure random source for each backup
    (L-9.4-3); given here only by the vectors' tests. `homebrew`: the id of the homebrew whose own backup it is
    (SPEC.md § 9.5); None for a save's."""
    file_key = file_key if file_key is not None else secrets.token_bytes(KEY)
    wrap_nonce = wrap_nonce if wrap_nonce is not None else secrets.token_bytes(NONCE)
    if len(file_key) != KEY or len(wrap_nonce) != NONCE:
        raise ValueError("a file key is 32 bytes, a wrap nonce 24")
    start = (MAGIC if homebrew is None else APP_MAGIC) + bytes.fromhex(key.key_id)
    return start + wrap_nonce + _wrapping(key, homebrew).seal(wrap_nonce, file_key, start)


def app_chunk_count(size: int) -> int:
    """The chunks of an app's encrypted backup of `size` bytes; RefusedBackup when no backup has that size."""
    body = size - HEADER
    count = -(-body // (CHUNK + TAG))
    if body < TAG or body - (count - 1) * (CHUNK + TAG) < TAG:
        raise RefusedBackup(f"no backup is {size} bytes long")
    return count


def app_chunk_range(size: int, index: int) -> tuple[int, int]:
    """The first and last byte of chunk `index` of a backup of `size` bytes, as a Range asks for them
    (SPEC.md § 9.5)."""
    if not 0 <= index < app_chunk_count(size):
        raise ValueError(f"no chunk {index} in a backup of {size} bytes")
    start = HEADER + index * (CHUNK + TAG)
    return start, min(size, start + CHUNK + TAG) - 1


class AppBackupChunks:
    """An app's backup opened in part (SPEC.md § 9.5): made of its header, its entry's `size` and its last chunk,
    which opens as the one marked last, so that a backup cut short, or longer than it was, is refused like a whole
    one (L-9.5-24). Once a chunk did not open, nothing more is given. A part is restored only once it is known to
    be whole, by a digest read from inside the backup (L-9.5-25): that is the app's format."""

    def __init__(self, key: SaveKey, header: bytes, size: int, last: bytes, *, homebrew: str) -> None:
        self.size = size
        self.count = app_chunk_count(size)
        #: The bytes the backup holds, decrypted.
        self.content_size = size - HEADER - self.count * TAG
        self._head = bytes(header[:HEADER])
        self._aead = _Aead(open_header(key, self._head, homebrew=homebrew))
        self._refused = False
        #: The last chunk, opened.
        self.last = self.chunk(self.count - 1, last)

    def check_still_opens(self) -> None:
        """RefusedBackup once a chunk did not open."""
        if self._refused:
            raise RefusedBackup("a chunk of this backup did not open: nothing of it is restored")

    def chunk(self, index: int, sealed: bytes) -> bytes:
        """Chunk `index`, from 0, opened; RefusedBackup when it is not of its size or does not open, and from
        then on."""
        self.check_still_opens()
        start, end = app_chunk_range(self.size, index)
        piece = None
        if len(sealed) == end - start + 1:
            piece = self._aead.open(chunk_nonce(index, index == self.count - 1), sealed, self._head)
        if piece is None:
            self._refused = True
            raise RefusedBackup(f"chunk {index} does not open: cut, changed, moved, or of another backup")
        return piece


def key_id_of(header: bytes, *, app: bool = False) -> str:
    """The key id a backup names; RefusedBackup when its bytes do not begin as one's: a save's, or with `app` an
    app's own."""
    scheme, magic = (APP_SCHEME, APP_MAGIC) if app else (SCHEME, MAGIC)
    if len(header) < 16 or header[:8] != magic:
        raise RefusedBackup(f"not a {scheme} backup: no {magic.decode()} header")
    return header[8:16].hex()


def open_header(key: SaveKey, header: bytes, *, homebrew: str | None = None) -> bytes:
    """The file key a header wraps; RefusedBackup for another key's backup, another homebrew's or a header
    changed."""
    if len(header) < HEADER:
        raise RefusedBackup("the header is cut")
    found = key_id_of(header, app=homebrew is not None)
    if found != key.key_id:
        raise RefusedBackup(f"a backup of the key {found}, not of {key.key_id}")
    file_key = _wrapping(key, homebrew).open(header[16:40], header[40:HEADER], header[:16])
    if file_key is None:
        raise RefusedBackup("the file key does not open: another key, another homebrew's backup, or a header changed")
    return file_key


def _read_full(source: BinaryIO, size: int) -> bytes:
    out = bytearray()
    while len(out) < size:
        piece = source.read(size - len(out))
        if not piece:
            break
        out += piece
    return bytes(out)


def encrypt_stream(
    key: SaveKey,
    source: BinaryIO,
    write: Callable[[bytes], object],
    *,
    header: bytes | None = None,
    homebrew: str | None = None,
) -> bytes:
    """Encrypts what `source` holds, chunk by chunk, into `write`; the header it made (or `header`, a header
    made before, to encrypt again to the same bytes: a resumed upload, SPEC.md § 9.4). `homebrew`: the id of
    the homebrew whose own backup it is (§ 9.5); None for a save's."""
    head = header if header is not None else make_header(key, homebrew=homebrew)
    aead = _Aead(open_header(key, head, homebrew=homebrew))
    write(head)
    index = 0
    piece = _read_full(source, CHUNK)
    while True:
        following = _read_full(source, CHUNK) if len(piece) == CHUNK else b""
        last = not following
        write(aead.seal(chunk_nonce(index, last), piece, head))
        if last:
            return head
        piece, index = following, index + 1


def encrypt(key: SaveKey, archive: bytes, *, header: bytes | None = None, homebrew: str | None = None) -> bytes:
    """The encrypted backup of `archive`, in memory; with `homebrew`, that homebrew's own (SPEC.md § 9.5)."""
    import io

    out = bytearray()
    encrypt_stream(key, io.BytesIO(archive), out.extend, header=header, homebrew=homebrew)
    return bytes(out)


def encrypt_file(key: SaveKey, archive: str | Path, dest: str | Path, *, header: bytes | None = None) -> bytes:
    """Encrypts the file `archive` into `dest`; the header (keep it to resume an upload)."""
    with Path(archive).open("rb") as src, Path(dest).open("wb") as out:
        return encrypt_stream(key, src, out.write, header=header)


def iter_encrypted(
    key: SaveKey, archive: str | Path, header: bytes, start: int = 0, tags: dict[int, bytes] | None = None
) -> Iterator[bytes]:
    """The encrypted backup of the file `archive` from byte `start`, made again from the archive and its
    header without keeping the encrypted file: where an upload resumes (SPEC.md § 9.4, L-9.4-3).

    A chunk's nonce is its index alone, so the archive must not change between two passes (L-9.4-10). Give the
    same `tags` dict to every pass of one backup: it keeps each chunk's 16-byte tag the first time it is sealed
    and raises ArchiveChanged when a chunk sealed again gives another (L-9.4-11)."""
    path = Path(archive)
    size = path.stat().st_size
    total = encrypted_size(size)
    if not 0 <= start <= total:
        raise ValueError(f"offset {start} outside the {total} bytes of the backup")
    aead = _Aead(open_header(key, header))
    if start < HEADER:
        yield header[start:HEADER]
        start = HEADER
    chunks = max(1, -(-size // CHUNK))
    index, skip = divmod(start - HEADER, CHUNK + TAG)
    with path.open("rb") as f:
        f.seek(index * CHUNK)
        while index < chunks:
            piece = _read_full(f, CHUNK)
            sealed = aead.seal(chunk_nonce(index, index == chunks - 1), piece, header)
            if tags is not None and tags.setdefault(index, sealed[-TAG:]) != sealed[-TAG:]:
                raise ArchiveChanged(f"the archive changed since chunk {index} was first sealed")
            yield sealed[skip:]
            skip, index = 0, index + 1


def decrypt_stream(
    key: SaveKey, source: BinaryIO, write: Callable[[bytes], object], *, homebrew: str | None = None
) -> int:
    """Decrypts an encrypted backup from `source` into `write`, chunk by chunk; the archive's size. `homebrew`: the
    id of the homebrew whose own backup it must be (SPEC.md § 9.5); None for a save's.
    RefusedBackup for anything § 9.4 refuses: what was written is then not the archive, and the caller
    restores nothing of it (decrypt_file() writes through a part file for that)."""
    head = _read_full(source, HEADER)
    if len(head) < HEADER:
        key_id_of(head, app=homebrew is not None)
        raise RefusedBackup("the header is cut")
    aead = _Aead(open_header(key, head, homebrew=homebrew))
    index, total = 0, 0
    sealed = _read_full(source, CHUNK + TAG)
    while True:
        if len(sealed) < TAG:
            raise RefusedBackup(f"chunk {index} is cut, or missing: no last chunk")
        following = _read_full(source, CHUNK + TAG) if len(sealed) == CHUNK + TAG else b""
        last = not following
        piece = aead.open(chunk_nonce(index, last), sealed, head)
        if piece is None:
            if aead.open(chunk_nonce(index, not last), sealed, head) is not None:
                if last:
                    raise RefusedBackup(f"chunk {index} ends the backup but is not marked last: chunks were dropped")
                raise RefusedBackup(f"chunk {index} is marked last, but more follows")
            raise RefusedBackup(f"chunk {index} does not open: changed, moved, or of another backup")
        write(piece)
        total += len(piece)
        if last:
            return total
        sealed, index = following, index + 1


def decrypt(key: SaveKey, data: bytes, *, homebrew: str | None = None) -> bytes:
    """What an encrypted backup held in memory holds; RefusedBackup as decrypt_stream() says."""
    import io

    out = bytearray()
    decrypt_stream(key, io.BytesIO(data), out.extend, homebrew=homebrew)
    return bytes(out)


def decrypt_file(key: SaveKey, backup: str | Path, dest: str | Path) -> Path:
    """Decrypts the file `backup` into `dest`, through `dest` + ".part", renamed only once every chunk
    opened: a backup refused leaves nothing (L-9.4-1). The archive is the user's plaintext: its file is
    created readable by its owner alone, and a part file already there (a link, say) is replaced, never
    followed."""
    target = Path(dest)
    part = target.with_name(target.name + ".part")
    part.unlink(missing_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        with Path(backup).open("rb") as src, os.fdopen(os.open(part, flags, 0o600), "wb") as out:
            decrypt_stream(key, src, out.write)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    part.replace(target)
    return target


# Saves between consoles (SPEC.md § 9.6).


def new_person_id() -> str:
    """A new `person`: 32 lower-case hex digits from the secure random source, drawn once for each person and
    used on every console where they play; never made from an account or hardware identifier (L-9.6-6)."""
    return secrets.token_hex(16)


@dataclass(frozen=True)
class SaveBlock:
    """What an encrypted backup says of itself, which the server cannot read: the `sha256` of the backup's
    bytes as sent and its `parents` (both the entry's; None, no line, is not the empty list, a line of its
    own), the `person` of a save of kind `account` (new_person_id()), the profile's `name`, and the
    `content_sha256` of what the save holds.

    `copy` names the copy itself: 32 lower-case hex digits drawn at random when it is made
    (`secrets.token_hex(16)`), kept wherever it goes and given to no other (L-9.6-11). `copy_parents` are the
    copies it was made from, the newest first; after a copy is written into a console, the next one made of
    that save names it (L-9.6-14). seal_block() keeps the 8 newest."""

    sha256: str
    parents: list[str] | None = None
    person: str | None = None
    name: str | None = None
    content_sha256: str | None = None
    copy: str | None = None
    copy_parents: list[str] | None = None

    def to_json(self) -> JSONObject:
        out: JSONObject = {"schema": 1, "sha256": self.sha256}
        if self.parents is not None:
            out["parents"] = [*self.parents]
        for key, value in (
            ("person", self.person),
            ("name", self.name),
            ("content_sha256", self.content_sha256),
            ("copy", self.copy),
        ):
            if value is not None:
                out[key] = value
        if self.copy_parents is not None:
            out["copy_parents"] = [*self.copy_parents]
        return out


def _is_copy_id(value: object) -> bool:
    return isinstance(value, str) and len(value) == 32 and set(value) <= set("0123456789abcdef")


def _document(block: SaveBlock) -> bytes:
    """The block's JSON as sealed: the 8 newest `copy_parents`, the oldest dropped first, then the field,
    rather than pass 1,024 bytes (L-9.6-12)."""
    if block.copy is not None and not _is_copy_id(block.copy):
        raise ValueError("a copy is 32 lower-case hex digits")
    doc = block.to_json()
    line: list[str] | None = None
    if block.copy_parents is not None:
        if not all(_is_copy_id(v) for v in block.copy_parents):
            raise ValueError("copy_parents are 32 lower-case hex digits each")
        line = [*block.copy_parents[:8]]
    while True:
        if line is not None:
            doc["copy_parents"] = [*line]
        data = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(data) <= BLOCK_LIMIT or "copy_parents" not in doc:
            return data
        if line is not None and len(line) > 1:
            line.pop()
        else:
            line = None
            del doc["copy_parents"]


def _seal_wrapping(key: SaveKey, platform: str, title_id: str) -> _Aead:
    return _Aead(hkdf_sha256(key.raw, f"{SEAL_SCHEME} wrap {platform} {title_id}".encode("ascii")))


def seal_block(
    key: SaveKey,
    platform: str,
    title_id: str,
    block: SaveBlock,
    *,
    file_key: bytes | None = None,
    wrap_nonce: bytes | None = None,
) -> str:
    """A backup's `sealed`, in Base64: `block` under the save key, for one platform's title. A new file key and
    wrap nonce from the secure random source for each block; given here only by the vectors' tests. ValueError
    for a `copy` or `copy_parents` of another form, or a block of more than 1,024 bytes of JSON once
    `copy_parents` is dropped."""
    data = _document(block)
    if len(data) > BLOCK_LIMIT:
        raise ValueError(f"a sealed block holds {BLOCK_LIMIT} bytes at most, this one {len(data)}")
    file_key = file_key if file_key is not None else secrets.token_bytes(KEY)
    wrap_nonce = wrap_nonce if wrap_nonce is not None else secrets.token_bytes(NONCE)
    if len(file_key) != KEY or len(wrap_nonce) != NONCE:
        raise ValueError("a file key is 32 bytes, a wrap nonce 24")
    start = SEAL_MAGIC + bytes.fromhex(key.key_id)
    head = start + wrap_nonce + _seal_wrapping(key, platform, title_id).seal(wrap_nonce, file_key, start)
    return base64.b64encode(head + _Aead(file_key).seal(chunk_nonce(0, True), data, head)).decode("ascii")


def _unseal(key: SaveKey, platform: str, title_id: str, data: bytes) -> bytes | None:
    if not HEADER + TAG <= len(data) <= HEADER + BLOCK_LIMIT + TAG:
        return None
    if data[:8] != SEAL_MAGIC or data[8:16].hex() != key.key_id:
        return None
    head = data[:HEADER]
    file_key = _seal_wrapping(key, platform, title_id).open(data[16:40], data[40:HEADER], head[:16])
    return None if file_key is None else _Aead(file_key).open(chunk_nonce(0, True), data[HEADER:], head)


def read_block(key: SaveKey, entry: Save) -> SaveBlock | None:
    """What a listed backup's sealed block says; None when there is none or a reader ignores it (L-9.6-7): it
    does not open with this key for this platform and title, is of another schema, its sha256 or parents are
    not the entry's, or it is malformed. It never raises for what a server sends, so that a listing goes on."""
    if entry.sealed is None:
        return None
    try:
        data = _unseal(key, entry.platform, entry.title_id, base64.b64decode(entry.sealed, validate=True))
        doc = None if data is None else json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict) or type(doc.get("schema")) is not int or doc["schema"] != 1:
        return None
    if doc.get("sha256") != entry.sha256 or doc.get("parents") != entry.parents:
        return None
    person, name, content = doc.get("person"), doc.get("name"), doc.get("content_sha256")
    if not all(v is None or isinstance(v, str) for v in (person, name, content)):
        return None
    # A field of another form is absent, the rest of the block read (L-9.6-13).
    copy, line = doc.get("copy"), doc.get("copy_parents")
    if not (isinstance(line, list) and len(line) <= 8 and all(_is_copy_id(v) for v in line)):
        line = None
    return SaveBlock(entry.sha256, entry.parents, person, name, content, copy if _is_copy_id(copy) else None, line)


def content_sha256(files: Iterable[tuple[str, int, str]]) -> str:
    """The digest of what a save holds, the same on every console whatever the zip or the encryption. `files`:
    (path from the save's root, names joined by '/'; size in bytes; SHA-256 in hex) of each file, in any order,
    so that large files are hashed as they are read; folders are not given. ValueError for a path given twice or
    a size or digest of another form."""
    out = hashlib.sha256()
    previous: bytes | None = None
    for path, size, digest in sorted((p.encode("utf-8"), s, d) for p, s, d in files):
        raw = bytes.fromhex(digest)
        if path == previous or size < 0 or len(raw) != 32:
            raise ValueError(f"not one file of a save: {path[:80]!r}")
        previous = path
        out.update(path + b"\0" + str(size).encode("ascii") + b"\0" + raw)
    return out.hexdigest()


@dataclass(frozen=True)
class Conclusion:
    """What conclude() says: `verdict` "same" (nothing newer: `save_id` is the base), "newer" (`save_id` was
    made from the base and may be offered) or "ask" (the person chooses among `heads`, newest first, and the
    console's own save). `heads` holds the one head of the two first."""

    verdict: Literal["same", "newer", "ask"]
    heads: tuple[str, ...]
    save_id: str | None = None


def conclude(entries: Sequence[Save], base: str | None) -> Conclusion:
    """What a client concludes of one person's backups of one title, `kind` and `slot`, newest first as a server
    lists them, given `base`: the save_id of the backup last sent from the console's save or written into it,
    None when there is none. Every backup no other names is a head here, one without `parents` too.

    It writes nothing: a backup goes into a console only when its user asks (L-9.6-8). The backup sent after a
    choice names in `parents` every head shown, the newest first, 8 at most (`list(found.heads[:8])`), so that
    the choice is not asked again (L-9.6-10)."""
    by_id = {e.save_id: e for e in entries}
    named = {p for e in entries for p in e.parents or ()}
    heads = tuple(e.save_id for e in entries if e.save_id not in named)
    if len(heads) == 1 and base is not None:
        if heads[0] == base:
            return Conclusion("same", heads, base)
        seen: set[str] = set()
        todo = [heads[0]]
        while todo:
            entry = by_id.get(todo.pop())
            for parent in (entry.parents if entry is not None else None) or ():
                if parent == base:
                    return Conclusion("newer", heads, heads[0])
                if parent not in seen:
                    seen.add(parent)
                    todo.append(parent)
    return Conclusion("ask", heads)


def encryption_header(key_id: str, *, app: bool = False) -> str:
    """`Lantern-Save-Encryption` of a backup sent in one request (SPEC.md § 9.4), or with `app` of an app's own
    (§ 9.5)."""
    return f"{APP_SCHEME if app else SCHEME}; key_id={key_id}"


__all__ = [
    "ALPHABET",
    "APP_MAGIC",
    "APP_SCHEME",
    "BLOCK_LIMIT",
    "CHUNK",
    "HEADER",
    "MAGIC",
    "QR_PREFIX",
    "SCHEME",
    "SEAL_MAGIC",
    "SEAL_SCHEME",
    "TAG",
    "AppBackupChunks",
    "BadPhrase",
    "Conclusion",
    "RefusedBackup",
    "SaveBlock",
    "SaveKey",
    "app_chunk_count",
    "app_chunk_range",
    "available",
    "chunk_nonce",
    "conclude",
    "content_sha256",
    "decrypt",
    "decrypt_file",
    "decrypt_stream",
    "encrypt",
    "encrypt_file",
    "encrypt_stream",
    "encrypted_size",
    "encryption_header",
    "hchacha20",
    "hkdf_sha256",
    "iter_encrypted",
    "key_id_of",
    "make_header",
    "new_person_id",
    "open_header",
    "read_block",
    "seal_block",
    "xchacha20poly1305_open",
    "xchacha20poly1305_seal",
]
