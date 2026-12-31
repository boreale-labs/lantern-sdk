"""One account's devices together (SPEC.md § 28): what a device seals for the others, and what it concludes from
what it reads.

A server is a letterbox that reads nothing. Each device seals its documents with the group key, made from the save
key of § 9.4, sends what changed with `LanternClient.group_exchange()`, and takes the others'. What to do with them
is the app's: these helpers hold the rules that every app shares. Vectors: vectors/groups.json.

    key = GroupKey.from_save_key(save_key, "org.example.frostline")
    seq = next_seq(last, int(time.time()))
    sent = key.seal(device_id, "presence", seq, presence(member, every=60))
    answer = client.group_exchange(key.homebrew, [sent], since=since)
    for device in answer.devices[1:]:
        for entry in device.documents:
            plain = key.open_entry(device.device_id, entry)   # lantern.e2e.RefusedBackup: drop it (L-28-18)

The library keeps nothing: the highest `seq` taken of each member and name (L-28-22), the device under which a member
was first taken (L-28-28) and the largest count of a period (L-28-31) are the app's to keep across restarts."""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
from collections.abc import Collection, Mapping
from dataclasses import dataclass

from lantern import e2e
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern.limits import load_json
from lantern.vocabulary import HOMEBREW_ID

#: The first bytes of a sealed document, lantern-group-e2e-1.
MAGIC = b"LTNGRP01"
#: The largest sealed document, and the most names a device keeps for one homebrew (L-28-10).
SEALED_LIMIT = 16384
NAMES_LIMIT = 16
#: The smallest sealed document: the first bytes, the key id, the nonce and the tag (L-28-9).
SEALED_LEAST = 56
#: Seconds between two exchanges while what is shared is in use, otherwise, and at the least (L-28-35, L-28-36).
IN_USE, AT_REST, LEAST_INTERVAL = 60, 300, 30
#: The largest `seq`.
SEQ_LIMIT = 2**53 - 1

_INFO = b"lantern-group-e2e-1 wrap "
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}\Z")
_MEMBER = re.compile(r"^[0-9a-z_-]{1,32}\Z")


def is_name(name: str) -> bool:
    """Whether `name` names a document of a group."""
    return _NAME.match(name) is not None


@dataclass(frozen=True, slots=True)
class SealedDocument:
    """A document as it is sent: its name, its turn and its sealed bytes."""

    name: str
    seq: int
    sealed: bytes

    def to_json(self) -> JSONObject:
        return {"name": self.name, "seq": self.seq, "sealed": base64.b64encode(self.sealed).decode()}


class GroupKey:
    """The key of one homebrew's group, and its key id (§ 9.4's). A process that only exchanges is given these two
    and never the save key nor its phrase (L-28-15): `GroupKey(homebrew, key, key_id)`. Never send it anywhere
    (L-28-14)."""

    __slots__ = ("homebrew", "key", "key_id")

    def __init__(self, homebrew: str, key: bytes, key_id: str) -> None:
        if not HOMEBREW_ID.match(homebrew):
            raise ValueError(f"{homebrew[:80]!r} is not a homebrew id")
        if len(key) != 32 or not re.fullmatch("[0-9a-f]{16}", key_id):
            raise ValueError("a group key is 32 bytes and its key id 16 lower-case hex digits")
        self.homebrew, self.key, self.key_id = homebrew, bytes(key), key_id

    @classmethod
    def from_save_key(cls, save_key: e2e.SaveKey, homebrew: str) -> GroupKey:
        """HKDF-SHA-256 of the save key, info `lantern-group-e2e-1 wrap <homebrew>`."""
        if not HOMEBREW_ID.match(homebrew):
            raise ValueError(f"{homebrew[:80]!r} is not a homebrew id")
        key = e2e.hkdf_sha256(save_key.raw, _INFO + homebrew.encode("ascii"))
        return cls(homebrew, key, save_key.key_id)

    def __repr__(self) -> str:
        return f"GroupKey({self.homebrew!r}, key_id={self.key_id!r})"

    def _aad(self, head: bytes, device_id: str, name: str, seq: int) -> bytes:
        return head + "\n".join((self.homebrew, device_id, name, str(seq))).encode("utf-8")

    def seal(
        self, device_id: str, name: str, seq: int, plaintext: bytes, *, nonce: bytes | None = None
    ) -> SealedDocument:
        """Seals `plaintext` as this device's document `name` of turn `seq`. `nonce`: the vectors' tests alone; a new
        one is drawn each time (L-28-16)."""
        if not is_name(name):
            raise ValueError(f"{name[:40]!r} is not a document's name")
        if not 1 <= seq <= SEQ_LIMIT:
            raise ValueError("seq is 1 to 2^53-1")
        if len(plaintext) > SEALED_LIMIT - SEALED_LEAST:
            raise ValueError(f"a sealed document is {SEALED_LIMIT} bytes at most")
        nonce = secrets.token_bytes(24) if nonce is None else nonce
        head = MAGIC + bytes.fromhex(self.key_id) + nonce
        body = e2e.xchacha20poly1305_seal(self.key, nonce, plaintext, self._aad(head, device_id, name, seq))
        return SealedDocument(name, seq, head + body)

    def open(self, device_id: str, name: str, seq: int, sealed: bytes) -> bytes:
        """Its plaintext. e2e.RefusedBackup for another key, another device, name, homebrew or turn, or a changed
        byte: take nothing of it (L-28-18). `key_id_of()` says which key it needs (L-28-19)."""
        if len(sealed) < SEALED_LEAST or len(sealed) > SEALED_LIMIT or sealed[:8] != MAGIC:
            raise e2e.RefusedBackup("not a group's document")
        if sealed[8:16].hex() != self.key_id:
            raise e2e.RefusedBackup("sealed with another key")
        out = e2e.xchacha20poly1305_open(
            self.key, sealed[16:40], sealed[40:], self._aad(sealed[:40], device_id, name, seq)
        )
        if out is None:
            raise e2e.RefusedBackup("it does not open")
        return out

    def open_text(self, device_id: str, name: str, seq: int, sealed: str) -> bytes:
        """open() of the base64 that an answer gives."""
        try:
            raw = base64.b64decode(sealed, validate=True)
        except (binascii.Error, ValueError):
            raise e2e.RefusedBackup("not a group's document") from None
        return self.open(device_id, name, seq, raw)


def key_id_of(sealed: bytes) -> str | None:
    """The key id of a sealed document, in clear; None for anything else."""
    return sealed[8:16].hex() if len(sealed) >= SEALED_LEAST and sealed[:8] == MAGIC else None


@dataclass(frozen=True, slots=True)
class Plaintext:
    """What a document says once open: `member`, the app's name for the device; `every`, of the document `presence`
    alone, the seconds until its next exchange; `doc`, of any other, the app's document, None once withdrawn."""

    member: str
    every: int | None = None
    doc: JSONObject | None = None


def _json(value: JSONObject) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def presence(member: str, every: int) -> bytes:
    """The plaintext of the document `presence`, sent anew at each exchange (L-28-23)."""
    if not _MEMBER.match(member) or not 30 <= every <= 900:
        raise ValueError("member is 1 to 32 of [0-9a-z_-] and every is 30 to 900")
    return _json({"schema": SCHEMA, "member": member, "every": every})


def document(member: str, doc: JSONObject | None) -> bytes:
    """The plaintext of any other document; `doc` carries its own `schema`, or is None once the app withdraws it.
    Put no password, PIN, token or key in it (L-28-17)."""
    if not _MEMBER.match(member):
        raise ValueError("member is 1 to 32 of [0-9a-z_-]")
    return _json({"schema": SCHEMA, "member": member, "doc": doc})


def read_plaintext(name: str, plaintext: bytes) -> Plaintext | None:
    """What an open document says; None, as absent and without an error, for a newer schema or another form
    (L-28-20). Read `doc["schema"]` the same way: it is the app's."""
    try:
        said: JSONValue = load_json(plaintext, where="a group's document")
    except DocumentError:
        return None
    if not isinstance(said, dict) or said.get("schema") != SCHEMA or isinstance(said.get("schema"), bool):
        return None
    member = said.get("member")
    if not isinstance(member, str) or not _MEMBER.match(member):
        return None
    if name == "presence":
        every = said.get("every")
        if not isinstance(every, int) or isinstance(every, bool) or not 30 <= every <= 900:
            return None
        return Plaintext(member, every=every)
    doc = said.get("doc")
    if "doc" not in said or (doc is not None and not isinstance(doc, dict)):
        return None
    return Plaintext(member, doc=doc)


def next_seq(last: int | None, now: int) -> int:
    """The `seq` to send for a name: above every one sent before, and no less than the clock's Unix time (L-28-21).
    `last`: the highest sent, or the one the server says it keeps when higher."""
    return max(now, (last or 0) + 1)


def takes(highest: int | None, seq: int) -> bool:
    """Whether a document of turn `seq` is taken, `highest` being the highest taken for its member and name
    (L-28-22)."""
    return highest is None or seq > highest


def is_away(every: int, quiet: float | None) -> bool:
    """Whether a member is away (L-28-24). `quiet`: the seconds, by this device's own clock, since its `presence`
    last took a higher `seq` than an earlier exchange gave since this process started; None when it never did: what a
    first exchange gives says nothing."""
    return quiet is None or quiet >= max(3 * every, 180)


def to_resend(sent: Mapping[str, int], listed: Mapping[str, int]) -> list[str]:
    """The names to send again, with a higher `seq`: those an answer does not list at the `seq` last sent
    (L-28-40)."""
    return [name for name, seq in sent.items() if listed.get(name) != seq]


def read_answer(status: int | None, code: str | None, *, took_part: bool, offered: int | None = None) -> str:
    """What an exchange's answer is to a client: `ok`, `unreachable` or `withdrawn` (L-28-33, L-28-34).

    `status` is None when the server was not reached; `took_part`, whether this device kept something there before;
    `offered`, `features.groups` of a handshake taken with that token, None when none was. Once withdrawn, stop
    applying what came by this channel alone, and say so."""
    if offered == 0 or (status == 401 and code == "unauthorized") or (status == 403 and code == "account_frozen"):
        return "withdrawn"
    if status == 403 and code == "forbidden":
        return "withdrawn" if took_part else "ok"  # limits.groups_new, for a device that never took part
    return "ok" if status is not None and 200 <= status < 300 else "unreachable"


def judge_member(confirmed: Collection[str], devices: Mapping[str, str], own: str, member: str, device_id: str) -> str:
    """What to do with a member's document (L-28-26 to L-28-28): `take` it, `ask` its user to confirm the member,
    say that its device `changed` (and take nothing until confirmed again), or `ignore` it (this device's own
    member). `devices` maps a confirmed member to the `device_id` it was first taken under."""
    if member == own:
        return "ignore"
    if member not in confirmed:
        return "ask"
    return "changed" if devices.get(member, device_id) != device_id else "take"


def day_count(taken: int | None, *told: int | None) -> int | None:
    """A count that only grows within a period, such as the minutes played in a day: the largest taken, over every
    channel, never their sum (L-28-30, L-28-31)."""
    return max((v for v in (taken, *told) if v is not None), default=None)


__all__ = [
    "AT_REST",
    "IN_USE",
    "LEAST_INTERVAL",
    "MAGIC",
    "NAMES_LIMIT",
    "SEALED_LEAST",
    "SEALED_LIMIT",
    "SEQ_LIMIT",
    "GroupKey",
    "Plaintext",
    "SealedDocument",
    "day_count",
    "document",
    "is_away",
    "is_name",
    "judge_member",
    "key_id_of",
    "next_seq",
    "presence",
    "read_answer",
    "read_plaintext",
    "takes",
    "to_resend",
]
