"""One account's devices together (SPEC.md § 28): the routes `LanternApp` mounts for them."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Sequence

from lantern._base import SCHEMA, JSONObject, JSONValue
from lantern.groups import MAGIC, NAMES_LIMIT, SEALED_LEAST, SEALED_LIMIT, SEQ_LIMIT, is_name
from lantern.server.accounts import utc
from lantern.server.app_base import AppBase
from lantern.server.app_common import _no_content
from lantern.server.groups import HOMEBREWS_LIMIT, StoredGroupDocument
from lantern.server.http import ProblemError, ServerRequest, ServerResponse, bad_request, json_response, read_document
from lantern.server.library import Account
from lantern.vocabulary import HOMEBREW_ID

#: One request: 16 documents in base64, and room.
_BODY = 512 * 1024
_SEALED_TEXT = (SEALED_LIMIT + 2) // 3 * 4


def _bad() -> ProblemError:
    return bad_request("documents is 0 to 16 of {name, seq, sealed}, each name once (SPEC.md § 28).")


def _too_large(detail: str) -> ProblemError:
    return ProblemError(413, "too_large", detail)


def _homebrew(args: Sequence[str]) -> str:
    if not HOMEBREW_ID.match(args[0]):
        raise bad_request("Not a homebrew's id (SPEC.md § 8.1).")
    return args[0]


def _sent(value: JSONValue) -> tuple[str, int, str]:
    """(name, seq, sealed) of one document sent. What is not sealed is refused, and never kept (L-28-9)."""
    if not isinstance(value, dict):
        raise _bad()
    name, seq, sealed = value.get("name"), value.get("seq"), value.get("sealed")
    if not (isinstance(name, str) and is_name(name) and isinstance(seq, int) and not isinstance(seq, bool)):
        raise _bad()
    if not (1 <= seq <= SEQ_LIMIT and isinstance(sealed, str)):
        raise _bad()
    if len(sealed) > _SEALED_TEXT:
        raise _too_large(f"A sealed document is {SEALED_LIMIT} bytes at most (SPEC.md § 28).")
    try:
        raw = base64.b64decode(sealed, validate=True)
    except (binascii.Error, ValueError):
        raise _bad() from None
    if len(raw) > SEALED_LIMIT:
        raise _too_large(f"A sealed document is {SEALED_LIMIT} bytes at most (SPEC.md § 28).")
    if len(raw) < SEALED_LEAST or not raw.startswith(MAGIC):
        raise bad_request("A group's document begins with LTNGRP01 (SPEC.md § 28).")
    return name, seq, sealed


class GroupRoutes(AppBase):
    """The routes of one account's groups (SPEC.md § 28): the caller's account's and no other's, administrators
    included (L-28-8). Nothing here is in the account's activity, and no event tells of it."""

    def h_group_exchange(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        homebrew = _homebrew(args)
        body = read_document(request, limit=_BODY, caps={"sealed": _BODY})
        since, documents = body.get("since"), body.get("documents")
        if since is not None and not isinstance(since, str):
            raise bad_request("since is a string (SPEC.md § 28).")
        if not isinstance(documents, list) or len(documents) > NAMES_LIMIT:
            raise _bad()
        sent = [_sent(d) for d in documents]
        if len({name for name, _, _ in sent}) != len(sent):
            raise _bad()
        assert self.groups is not None
        assert account.name is not None
        assert account.device is not None
        self._sweep_groups(account.name)  # a token revoked or expired elsewhere (L-28-12)
        return json_response(request, self._exchange(account.name, account.device, homebrew, since, sent))

    def _exchange(
        self, user: str, device: str, homebrew: str, since: str | None, sent: Sequence[tuple[str, int, str]]
    ) -> JSONObject:
        assert self.groups is not None
        store = self.groups
        with self._groups_lock:
            count = store.change()
            after = since[2:] if since is not None and since.startswith("g_") else ""
            # A `since` this server no longer knows gives everything, and no error.
            seen_up_to = int(after) if after.isdecimal() and len(after) < 20 and int(after) <= count else 0
            kept = store.documents(user)
            mine = {d.name: d for d in kept if d.homebrew == homebrew and d.device == device}
            if sent:
                if not mine and not self.groups_new:  # L-28-5
                    raise ProblemError(403, "forbidden", "This server takes no new device in a group (SPEC.md § 28).")
                if len({d.homebrew for d in kept if d.device == device} - {homebrew}) >= HOMEBREWS_LIMIT:
                    raise _too_large(f"A device takes part in {HOMEBREWS_LIMIT} homebrews' groups at most.")
                if len(set(mine) | {name for name, _, _ in sent}) > NAMES_LIMIT:
                    raise _too_large(f"A device keeps {NAMES_LIMIT} names for one homebrew at most.")
            # One sent again, or older, is ignored, not refused (L-28-7).
            newer = [
                StoredGroupDocument(user, homebrew, device, name, seq, sealed)
                for name, seq, sealed in sent
                if name not in mine or seq > mine[name].seq
            ]
            if newer:
                store.keep(newer)
                kept = store.documents(user)
            group = [d for d in kept if d.homebrew == homebrew]
            mine = {d.name: d for d in group if d.device == device}
            now = utc()[:17] + "00Z"
            if mine and store.seen(device) != now:
                store.saw(device, now)
            listed: list[JSONValue] = [
                {
                    "device_id": device,
                    "current": True,
                    "documents": [{"name": n, "seq": mine[n].seq} for n in sorted(mine)],
                }
            ]
            for other in sorted({d.device for d in group} - {device}):
                entry: JSONObject = {"device_id": other, "current": False}
                if (at := store.seen(other)) is not None:
                    entry["seen"] = at
                entry["documents"] = [
                    {"name": d.name, "seq": d.seq, "sealed": d.sealed}
                    for d in sorted((d for d in group if d.device == other), key=lambda d: d.name)
                    if d.change > seen_up_to
                ]
                listed.append(entry)
            return {"schema": SCHEMA, "since": f"g_{store.change()}", "devices": listed}

    def h_group_leave(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        homebrew = _homebrew(args)
        assert self.groups is not None
        assert account.name is not None
        with self._groups_lock:
            self.groups.erase(account.name, homebrew, account.device)
        return _no_content(request)

    def h_group_erase(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        homebrew = _homebrew(args)
        assert self.groups is not None
        assert account.name is not None
        with self._groups_lock:
            self.groups.erase(account.name, homebrew)
        return _no_content(request)
