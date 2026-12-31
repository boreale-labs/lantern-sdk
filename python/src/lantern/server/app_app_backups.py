"""The apps' own backups (SPEC.md § 9.5): the routes `LanternApp` mounts for them."""

from __future__ import annotations

import re
from collections.abc import Sequence

from lantern import e2e
from lantern._base import SCHEMA, JSONValue
from lantern._generated.models import AppBackup, AppEncryption
from lantern.digest import sha256_hex
from lantern.server.accounts import utc
from lantern.server.app_backups import AppBackupStore, StoredAppBackup, new_backup_id
from lantern.server.app_base import AppBase
from lantern.server.app_common import KEY_ID, _no_content, announced_digest, encryption_field
from lantern.server.files import file_response
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    platform_of,
)
from lantern.server.library import Account
from lantern.vocabulary import HOMEBREW_ID

APP_PART_ID = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
APP_VERSION = re.compile(r"[!-~](?:[ -~]{0,62}[!-~])?\Z")
#: The least an app's backup may be: a header, and the tag of an empty chunk.
LEAST = e2e.HEADER + e2e.TAG


def _told(request: ServerRequest) -> tuple[list[str] | None, str | None]:
    """`Lantern-App-Backup-Parts` and `Lantern-App-Version`, both or neither; 400 otherwise (L-9.5-37)."""
    parts, version = request.header("Lantern-App-Backup-Parts"), request.header("Lantern-App-Version")
    if parts is None and version is None:
        return None, None
    ids = [p.strip(" \t") for p in (parts or "").split(",")]
    if (
        version is None
        or not APP_VERSION.match(version)
        or not 1 <= len(ids) <= 32
        or len(set(ids)) != len(ids)
        or not all(APP_PART_ID.match(p) for p in ids)
    ):
        raise bad_request(
            "Lantern-App-Backup-Parts is 1 to 32 ids, each once, and goes with Lantern-App-Version, "
            "1 to 64 printable characters (SPEC.md § 9.5)."
        )
    return ids, version


def _homebrew(homebrew: str) -> str:
    if not HOMEBREW_ID.match(homebrew):
        raise bad_request("Not a homebrew's id (SPEC.md § 8.1).")
    return homebrew


class AppBackupRoutes(AppBase):
    """The routes of the apps' own backups (SPEC.md § 9.5): the caller's account's, and nobody else's (L-9.5-4)."""

    def _app_backup_store(self) -> AppBackupStore:
        assert self.app_backups is not None
        return self.app_backups

    def _app_backups_of(self, account: Account, homebrew: str | None, platform: str | None) -> list[StoredAppBackup]:
        """The account's, the oldest first. Called under the lock of the apps' backups."""
        return [
            b
            for b in self._app_backup_store().backups(self.owner(account))
            if homebrew in (None, b.entry.homebrew) and platform in (None, b.entry.platform)
        ]

    def h_app_backups(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform, homebrew = platform_of(request), request.query.get("homebrew")
        if homebrew is not None:
            _homebrew(homebrew)
        with self._app_backups_lock:
            found = self._app_backups_of(account, homebrew, platform)
        page = self.cursors.page(
            found,
            lambda b: (-b.seq,),
            size=self._size(request),
            cursor=request.query.get("cursor"),
            scope=self.cursors.scope("app-backups", self.owner(account), homebrew, platform),
        )
        items: list[JSONValue] = [b.entry.to_json() for b in page.items]
        return json_response(request, {"schema": SCHEMA, "items": items, "total": page.total, "next": page.next})

    def h_app_backup_post(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """Keeps a backup as sent (L-9.5-8), once it says it is encrypted and begins so: what an app sends in clear
        by mistake is not kept, nor said back (L-9.5-5)."""
        homebrew = _homebrew(args[0])
        if self.app_backups_mode != "open":  # L-9.5-22
            raise ProblemError(
                403, "forbidden", "This server takes no new backup of an app; those it has can be read and erased."
            )
        platform = platform_of(request, required=True)
        assert platform is not None
        assert account.device is not None
        announced = announced_digest(request, "§ 9.5")
        scheme, key_id = encryption_field(request.header("Lantern-Save-Encryption") or "")
        if scheme != e2e.APP_SCHEME or not KEY_ID.match(key_id):
            raise bad_request(
                f"An app's backup is encrypted on the device: Lantern-Save-Encryption is {e2e.APP_SCHEME}; "
                "key_id=<16 hex digits> (SPEC.md § 9.5)."
            )
        parts, version = None, None
        if self.app_backup_parts is not None:  # otherwise ignored (L-9.5-35)
            parts, version = _told(request)
            if parts is None and self.app_backup_parts == "required":  # L-9.5-33
                raise ProblemError(
                    403,
                    "forbidden",
                    "This server keeps a backup of an app only when it is told what kinds of data it holds: "
                    "allow it in the app, or update the app.",
                )
        data, limits = request.body, self.app_backup_limits
        if len(data) > limits.size:
            raise ProblemError(413, "too_large", f"An app's backup is {limits.size} bytes at most here.")
        if sha256_hex(data) != announced:
            raise ProblemError(
                422, "digest_mismatch", "The body does not match its Content-Digest.", title="Digest mismatch"
            )
        if len(data) < LEAST or data[:16] != e2e.APP_MAGIC + bytes.fromhex(key_id):
            raise bad_request("An app's backup begins with LTNAPP01 and its key id; this one was not kept.")
        store, owner = self._app_backup_store(), self.owner(account)
        with self._app_backups_lock:
            every = store.backups(owner)
            same = [
                b.entry
                for b in every
                if (b.entry.homebrew, b.entry.platform, b.entry.device_id) == (homebrew, platform, account.device)
            ]
            again = next((e for e in same if e.sha256 == announced), None)
            if again is not None:  # the client did not get the answer (L-9.5-9)
                return json_response(request, {"schema": SCHEMA, **again.to_json()})
            going = {e.backup_id for e in same[: max(0, len(same) + 1 - limits.kept)]}  # L-9.5-10
            held = sum(b.entry.size for b in every if b.entry.backup_id not in going)
            if held + len(data) > limits.total:
                raise ProblemError(
                    413, "too_large", f"An account keeps {limits.total} bytes of apps' backups here: erase some."
                )
            entry = AppBackup(
                platform=platform,
                homebrew=homebrew,
                backup_id=new_backup_id(),
                created=utc(),
                size=len(data),
                sha256=announced,
                device=account.device_name or account.device,
                device_id=account.device,
                encryption=AppEncryption(scheme=e2e.APP_SCHEME, key_id=key_id),
                parts=parts,
                app_version=version,
            )
            store.keep(owner, entry, data)
            if going:
                store.drop(owner, going)
        return json_response(request, {"schema": SCHEMA, **entry.to_json()}, 201)

    def h_app_backups_erase(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """Every one of a homebrew's, from every device: 204 even when there was none."""
        homebrew, platform = _homebrew(args[0]), platform_of(request)
        with self._app_backups_lock:
            gone = {b.entry.backup_id for b in self._app_backups_of(account, homebrew, platform)}
            if gone:
                self._app_backup_store().drop(self.owner(account), gone)
        return _no_content(request)

    def h_app_backup_one(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        homebrew, backup_id = _homebrew(args[0]), args[1]
        platform, store, owner = platform_of(request), self._app_backup_store(), self.owner(account)
        with self._app_backups_lock:
            if not any(b.entry.backup_id == backup_id for b in self._app_backups_of(account, homebrew, platform)):
                raise not_found("No such backup.")
            if request.method == "DELETE":
                store.drop(owner, {backup_id})
                return _no_content(request)
            file = store.archive(owner, backup_id)
        if file is None:
            raise not_found("No such backup.")
        return file_response(request, file)
