"""Accounts, devices and invitations (SPEC.md § 5.1, § 5.5, § 5.7): what a
server keeps so that LanternApp can issue tokens by pairing, check them and
their signatures, and answer the administration API.

`Accounts` is the interface a server implements over its own store (a
database, a file…); `MemoryAccounts` is a complete one, held in memory, for
tests, demos and as a reference to read, and `SqliteAccounts` (sqlite_accounts.py)
the same in a file, for a server that must remember its pairings. A server that keeps its own tokens
can skip all this and give LanternApp an `authenticate` hook instead.

What is kept follows SPEC.md § 5: a token's hash only (never the token), the
device's public key when it paired with one, the scopes approved (never more
than its account's), its rating cap, and the invitation it came by.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Protocol

from lantern._generated.models import ClientApp, RatingCap

#: The pairing alphabet (SPEC.md § 5.2): no 0, O, 1 or I.
CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
#: An account's name (SPEC.md § 5.7).
ACCOUNT_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
#: The scopes, in the order the handshake lists them (SPEC.md § 4.2).
SCOPES = (
    "library",
    "saves",
    "cheats",
    "cheats.write",
    "requests",
    "admin",
    "sync.read",
    "sync.write",
    "account",
    "messages",
    "app_backups",
    "pickups",
    "groups",
)
INVITATION_SYMBOLS = 16  # 80 bits (SPEC.md § 5.5)


def utc(when: datetime | None = None) -> str:
    """An RFC 3339 time, in UTC, to the second."""
    return (when or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text: str | None) -> datetime | None:
    if not text:
        return None
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo is not None else None


def token_hash(token: str) -> str:
    """What a server keeps of a token (SPEC.md § 5.1): its SHA-256, hex."""
    return hashlib.sha256(token.encode()).hexdigest()


def new_device_id() -> str:
    """A device's id (SPEC.md § 5.7): `d_` and 16 hex digits, its key in the sync collection installed (§ 20.2)."""
    return "d_" + secrets.token_hex(8)


def new_token() -> str:
    """A new token: `et_` and 256 random bits."""
    return "et_" + secrets.token_urlsafe(32)


def new_code(symbols: int) -> str:
    """A code of the pairing alphabet, `symbols` long, in groups of 4 joined by `-` (SPEC.md § 5.2)."""
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(symbols))
    return "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))


_UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def typed_code(text: str) -> str:
    """A code as a user typed it, compared without case, spaces or dashes. Only ASCII letters change case: the
    alphabet is ASCII, and `str.upper` would turn the long s (U+017F) into an "S"."""
    return re.sub(r"[\s-]", "", text).translate(_UPPER)


def same_code(a: str, b: str) -> bool:
    """Whether two typed codes are the same, in constant time (bytes: `compare_digest` refuses non-ASCII text)."""
    return hmac.compare_digest(
        typed_code(a).encode("utf-8", "surrogatepass"), typed_code(b).encode("utf-8", "surrogatepass")
    )


def ordered_scopes(scopes: Iterable[str]) -> tuple[str, ...]:
    """The scopes this text knows among `scopes`, in their order, each once."""
    wanted = set(scopes)
    return tuple(s for s in SCOPES if s in wanted)


class _Unset:
    """The type of `UNSET`."""

    def __repr__(self) -> str:
        return "UNSET"


#: "Leave it as it is", for a value None already means "none" for: `update_user(..., rating_cap=UNSET)` keeps
#: the cap, `rating_cap=None` removes it.
UNSET = _Unset()


@dataclass(frozen=True)
class Suspension:
    """Why an access is suspended and until when (SPEC.md § 5.11), as its account or its device keeps it.
    `reason` is what the person who runs the server wrote for the one suspended to read, in `language`: never a
    private note. `messages` False closes their messages, which a suspension keeps open otherwise. `of` says what is
    suspended, `account` or `device`: the server sets it when it answers, and no store keeps it."""

    reason: str | None = None
    language: str | None = None
    until: str | None = None
    messages: bool = True
    of: str = "account"

    def over(self, now: datetime | None = None) -> bool:
        """Whether its `until` has passed: the suspension is lifted then (L-5.11-4)."""
        until = parse_time(self.until)
        return until is not None and until <= (now or datetime.now(UTC))


def _lasting(suspended: bool, suspension: Suspension | None) -> bool:
    return suspended and (suspension is None or not suspension.over())


@dataclass(frozen=True)
class User:
    """An account (SPEC.md § 5.7): its name, state and scopes. No password: a
    server's own means may give it one, outside this. Its `rating_cap` holds for every device of the account,
    whatever the cap a device carries: the stricter of the two applies (`ratings.stricter`)."""

    name: str
    scopes: tuple[str, ...]
    state: str = "active"
    created: str = field(default_factory=utc)
    rating_cap: RatingCap | None = None
    #: Why, with `state` `frozen` (SPEC.md § 5.11).
    suspension: Suspension | None = None

    @property
    def frozen(self) -> bool:
        """Whether the account is suspended now: `state` `frozen`, and its suspension not over."""
        return _lasting(self.state == "frozen", self.suspension)


@dataclass(frozen=True)
class Device:
    """A paired device and its token (SPEC.md § 5.1, § 5.7), as kept: the token's hash, never the token."""

    id: str
    token_hash: str
    user: str
    device: str
    scopes: tuple[str, ...]
    created: str
    key: bytes | None = None
    rating_cap: RatingCap | None = None
    invitation: str | None = None
    expires: str | None = None
    #: When a request last came with its token, to the minute (SPEC.md § 5.8, L-5.8-4).
    last_used: str | None = None
    #: The client's name and version, as it says them (SPEC.md § 5.2).
    app: ClientApp | None = None
    #: Held back by the server's owner: the device stays paired, and is answered as a frozen account until it is
    #: lifted. Not in the specification; the wire shows it as `frozen` (SPEC.md § 5.1, § 5.7).
    suspended: bool = False
    #: Why, with `suspended` (SPEC.md § 5.11).
    suspension: Suspension | None = None

    @property
    def frozen(self) -> bool:
        """Whether this device is suspended now: `suspended`, and its suspension not over."""
        return _lasting(self.suspended, self.suspension)

    @property
    def bound(self) -> bool:
        return self.key is not None

    def live(self, now: datetime | None = None) -> bool:
        if self.expires is None:
            return True
        until = parse_time(self.expires)
        return until is not None and until > (now or datetime.now(UTC))


@dataclass(frozen=True)
class Invitation:
    """An invitation (SPEC.md § 5.5)."""

    id: str
    code: str
    user: str
    scopes: tuple[str, ...]
    expires: str
    devices: int
    used: int = 0
    rating_cap: RatingCap | None = None
    note: str | None = None
    created: str = field(default_factory=utc)

    def redeemable(self, now: datetime | None = None) -> bool:
        until = parse_time(self.expires)
        return until is not None and until > (now or datetime.now(UTC)) and self.used < self.devices


@dataclass(frozen=True)
class Hold:
    """The device key of a suspended device that signed out (SPEC.md § 5.11): no key held is paired again, until
    the hold is released or its account deleted. `id` is the device's former id."""

    id: str
    user: str
    device: str
    key: bytes
    created: str = field(default_factory=utc)
    #: When the suspension it keeps ends by itself; None: when it is released (SPEC.md § 5.11).
    until: str | None = None

    def over(self) -> bool:
        return Suspension(until=self.until).over()


def key_suspended(accounts: Accounts, key: bytes) -> bool:
    """Whether `key` is that of a suspended device, signed out or not (L-5.11-11). A store of an app's own without
    `key_suspended()` answers from its live devices alone."""
    ask = getattr(accounts, "key_suspended", None)
    if ask is not None:
        return bool(ask(key))
    return any(d.frozen and d.key == key for d in accounts.devices())


def suspended_user(user: User, state: str | None, suspension: Suspension | None | _Unset) -> User:
    """`user` after `update_user(state=…, suspension=…)`, for a store to keep."""
    if state is not None:
        user = replace(user, state=state, suspension=None)
    if not isinstance(suspension, _Unset):
        user = replace(user, suspension=suspension)
    return user if user.state == "frozen" else replace(user, suspension=None)


def suspended_device(device: Device, suspended: bool | None, suspension: Suspension | None | _Unset) -> Device:
    """`device` after `update_device(suspended=…, suspension=…)`, for a store to keep."""
    if suspended is not None:
        device = replace(device, suspended=suspended, suspension=None)
    if not isinstance(suspension, _Unset):
        device = replace(device, suspension=suspension)
    return device if device.suspended else replace(device, suspension=None)


class AccountError(Exception):
    """A change the store refuses: `status` (404, 409…) and why."""

    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


class Accounts(Protocol):
    """Where a server keeps its accounts, devices and invitations. Every
    method is called per request; each must be safe from several threads."""

    def user(self, name: str) -> User | None: ...

    def users(self) -> Sequence[User]: ...

    def create_user(self, name: str, scopes: Sequence[str], state: str = "active") -> User:
        """A new account; AccountError 409 `conflict` when the name is taken."""
        ...

    def update_user(
        self,
        name: str,
        *,
        state: str | None = None,
        scopes: Sequence[str] | None = None,
        rating_cap: RatingCap | None | _Unset = UNSET,
        suspension: Suspension | None | _Unset = UNSET,
    ) -> User:
        """An account changed; AccountError 404 when there is none. Its devices' scopes are cut back with its own.
        `rating_cap` None removes the account's cap, `UNSET` leaves it. `state` given replaces its suspension with
        `suspension` (none when `UNSET`); an active account keeps none, its reason erased (L-5.11-13). LanternApp
        passes `suspension` only when an administrator gave one, so that a store written without it still serves."""
        ...

    def delete_user(self, name: str) -> None:
        """Deletes an account and its devices and invitations, at once (SPEC.md § 5.7): its tokens give 401
        from their next request, its invitations 410. AccountError 404 for an unknown one, 409 for one the
        store will not delete (its configuration defines it)."""
        ...

    def device_of(self, token: str) -> Device | None:
        """The live device whose token is `token`, or None (unknown, revoked or expired)."""
        ...

    def issue(
        self,
        user: str,
        device: str,
        scopes: Sequence[str],
        *,
        key: bytes | None = None,
        rating_cap: RatingCap | None = None,
        invitation: str | None = None,
        lifetime: float | None = None,
        app: ClientApp | None = None,
    ) -> tuple[str, Device]:
        """A new token for a device, and the device as kept (its hash only)."""
        ...

    def devices(self, user: str | None = None) -> Sequence[Device]: ...

    def update_device(
        self,
        device_id: str,
        *,
        device: str | None = None,
        scopes: Sequence[str] | None = None,
        rating_cap: RatingCap | None | _Unset = UNSET,
        suspended: bool | None = None,
        app: ClientApp | None = None,
        suspension: Suspension | None | _Unset = UNSET,
    ) -> Device:
        """A device changed, at once, token and key kept; AccountError 404 when there is none. `device` is its
        name, `scopes` the ones it keeps (never more than it has: the others are ignored), `rating_cap` None
        removes its own cap (its account's still holds), `suspended` holds it back or lifts that, `app` is its
        client's name and version."""
        ...

    def used(self, device_id: str, when: str) -> None:
        """A request came with the device's token at `when`, to the minute: its `last_used`. Called once a minute per
        device at most; nothing for a device that is not there."""
        ...

    def revoke(self, device_id: str) -> bool:
        """Revokes a device's token, at once; False when there is none."""
        ...

    def create_invitation(
        self,
        user: str,
        scopes: Sequence[str],
        expires: str,
        devices: int,
        *,
        rating_cap: RatingCap | None = None,
        note: str | None = None,
    ) -> Invitation: ...

    # Holds (SPEC.md § 5.11). A store of an app's own may leave them out: a suspended device that signs out is
    # then forgotten, and pairs again as any other.
    #
    #     def hold(self, device: Device) -> None          keeps the key of a suspended device that signs out
    #     def holds(self) -> Sequence[Hold]
    #     def release_hold(self, hold_id: str) -> bool    False when there is none
    #     def key_suspended(self, key: bytes) -> bool     a suspended device's (expired ones too), or a held one

    def invitations(self) -> Sequence[Invitation]:
        """The invitations that can still be redeemed."""
        ...

    def revoke_invitation(self, invitation_id: str) -> bool: ...

    def redeem(self, code: str) -> Invitation | None:
        """The invitation of `code` (as typed), its use counted at once, so that
        devices redeeming it together never pass `devices`; None when it is
        unknown, expired, revoked or used up."""
        ...


class MemoryAccounts:
    """Accounts, devices and invitations held in memory."""

    def __init__(self, users: Iterable[User] = ()) -> None:
        self._lock = threading.RLock()
        self._holds: dict[str, Hold] = {}
        self._users: dict[str, User] = {u.name: u for u in users}
        self._devices: dict[str, Device] = {}  # by token hash
        self._invitations: dict[str, Invitation] = {}

    # Accounts.

    def user(self, name: str) -> User | None:
        with self._lock:
            return self._users.get(name)

    def users(self) -> list[User]:
        with self._lock:
            return sorted(self._users.values(), key=lambda u: u.name)

    def create_user(self, name: str, scopes: Sequence[str], state: str = "active") -> User:
        if not ACCOUNT_NAME.match(name):
            raise AccountError(400, "bad_request", "name is 1 to 64 letters, digits, '.', '_' and '-'.")
        with self._lock:
            if name in self._users:
                raise AccountError(409, "conflict", f"An account named {name} exists.")
            user = User(name, ordered_scopes(scopes), state)
            self._users[name] = user
            return user

    def update_user(
        self,
        name: str,
        *,
        state: str | None = None,
        scopes: Sequence[str] | None = None,
        rating_cap: RatingCap | None | _Unset = UNSET,
        suspension: Suspension | None | _Unset = UNSET,
    ) -> User:
        with self._lock:
            user = self._users.get(name)
            if user is None:
                raise AccountError(404, "not_found", "No such account.")
            user = suspended_user(user, state, suspension)
            if not isinstance(rating_cap, _Unset):
                user = replace(user, rating_cap=rating_cap)
            if scopes is not None:
                user = replace(user, scopes=ordered_scopes(scopes))
                for h, d in list(self._devices.items()):
                    if d.user == name:
                        self._devices[h] = replace(d, scopes=tuple(s for s in d.scopes if s in user.scopes))
            self._users[name] = user
            return user

    def delete_user(self, name: str) -> None:
        with self._lock:
            if name not in self._users:
                raise AccountError(404, "not_found", "No such account.")
            del self._users[name]
            for h in [h for h, d in self._devices.items() if d.user == name]:
                del self._devices[h]
            for i in [i for i, inv in self._invitations.items() if inv.user == name]:
                del self._invitations[i]
            for hold in [k for k, held in self._holds.items() if held.user == name]:
                del self._holds[hold]

    # Devices.

    def device_of(self, token: str) -> Device | None:
        with self._lock:
            found = self._devices.get(token_hash(token))
        return found if found is not None and found.live() else None

    def issue(
        self,
        user: str,
        device: str,
        scopes: Sequence[str],
        *,
        key: bytes | None = None,
        rating_cap: RatingCap | None = None,
        invitation: str | None = None,
        lifetime: float | None = None,
        app: ClientApp | None = None,
    ) -> tuple[str, Device]:
        token = new_token()
        digest = token_hash(token)
        expires = utc(datetime.now(UTC) + timedelta(seconds=lifetime)) if lifetime else None
        record = Device(
            id=new_device_id(),
            token_hash=digest,
            user=user,
            device=device,
            scopes=ordered_scopes(scopes),
            created=utc(),
            key=key,
            rating_cap=rating_cap,
            invitation=invitation,
            expires=expires,
            app=app,
        )
        with self._lock:
            self._devices[digest] = record
        return token, record

    def add_token(
        self,
        token: str,
        user: str,
        device: str,
        scopes: Sequence[str],
        *,
        key: bytes | None = None,
        rating_cap: RatingCap | None = None,
    ) -> Device:
        """Keeps a token the server did not issue here (a demo's, or one moved from another store): its hash."""
        record = Device(
            id=new_device_id(),
            token_hash=token_hash(token),
            user=user,
            device=device,
            scopes=ordered_scopes(scopes),
            created=utc(),
            key=key,
            rating_cap=rating_cap,
        )
        with self._lock:
            self._devices[record.token_hash] = record
        return record

    def devices(self, user: str | None = None) -> list[Device]:
        with self._lock:
            found = [d for d in self._devices.values() if d.live() and (user is None or d.user == user)]
        return sorted(found, key=lambda d: (d.user, d.created, d.id))

    def update_device(
        self,
        device_id: str,
        *,
        device: str | None = None,
        scopes: Sequence[str] | None = None,
        rating_cap: RatingCap | None | _Unset = UNSET,
        suspended: bool | None = None,
        app: ClientApp | None = None,
        suspension: Suspension | None | _Unset = UNSET,
    ) -> Device:
        with self._lock:
            found = next(((h, d) for h, d in self._devices.items() if d.id == device_id), None)
            if found is None:
                raise AccountError(404, "not_found", "No such device.")
            digest, record = found
            if device is not None:
                record = replace(record, device=device)
            if scopes is not None:
                record = replace(record, scopes=tuple(s for s in record.scopes if s in scopes))
            if not isinstance(rating_cap, _Unset):
                record = replace(record, rating_cap=rating_cap)
            record = suspended_device(record, suspended, suspension)
            if app is not None:
                record = replace(record, app=app)
            self._devices[digest] = record
            return record

    def used(self, device_id: str, when: str) -> None:
        with self._lock:
            for digest, record in self._devices.items():
                if record.id == device_id:
                    self._devices[digest] = replace(record, last_used=when)
                    return

    def revoke(self, device_id: str) -> bool:
        with self._lock:
            found = [h for h, d in self._devices.items() if d.id == device_id]
            for h in found:
                del self._devices[h]
            return bool(found)

    # Holds.

    def hold(self, device: Device) -> None:
        if device.key is None:
            return
        with self._lock:
            until = device.suspension.until if device.suspension else None
            self._holds[device.id] = Hold(device.id, device.user, device.device, device.key, until=until)

    def holds(self) -> list[Hold]:
        with self._lock:
            return sorted(self._holds.values(), key=lambda h: (h.created, h.id))

    def release_hold(self, hold_id: str) -> bool:
        with self._lock:
            return self._holds.pop(hold_id, None) is not None

    def key_suspended(self, key: bytes) -> bool:
        with self._lock:
            return any(h.key == key and not h.over() for h in self._holds.values()) or any(
                d.frozen and d.key == key for d in self._devices.values()
            )

    # Invitations.

    def create_invitation(
        self,
        user: str,
        scopes: Sequence[str],
        expires: str,
        devices: int,
        *,
        rating_cap: RatingCap | None = None,
        note: str | None = None,
    ) -> Invitation:
        with self._lock:
            codes = {typed_code(i.code) for i in self._invitations.values()}
            while typed_code(code := new_code(INVITATION_SYMBOLS)) in codes:
                pass
            inv = Invitation(
                id="i_" + secrets.token_urlsafe(9),
                code=code,
                user=user,
                scopes=ordered_scopes(scopes),
                expires=expires,
                devices=devices,
                rating_cap=rating_cap,
                note=note,
            )
            self._invitations[inv.id] = inv
            return inv

    def invitations(self) -> list[Invitation]:
        with self._lock:
            return sorted((i for i in self._invitations.values() if i.redeemable()), key=lambda i: (i.created, i.id))

    def revoke_invitation(self, invitation_id: str) -> bool:
        with self._lock:
            return self._invitations.pop(invitation_id, None) is not None

    def redeem(self, code: str) -> Invitation | None:
        typed = typed_code(code)
        with self._lock:
            for inv in self._invitations.values():
                if same_code(inv.code, typed):
                    if not inv.redeemable():
                        return None
                    used = replace(inv, used=inv.used + 1)
                    self._invitations[inv.id] = used
                    return used
        return None
