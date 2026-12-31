"""Pairing (SPEC.md § 5.2), on the server's side: the codes waiting for the
user, their poll addresses, their approval on the server's own page or
through the administration API (§ 5.7), and the token given once. Held in
memory: a code lives 10 minutes at most.

    entry = desk.by_code(typed)                # on the server's approval page
    desk.approve(entry, "lea", scopes=None)    # the scopes asked for that the account has
"""

from __future__ import annotations

import html
import math
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from lantern._base import JSONObject
from lantern._generated.models import ClientApp, RatingCap
from lantern.server.accounts import (
    Accounts,
    Device,
    key_suspended,
    new_code,
    ordered_scopes,
    same_code,
    typed_code,
    utc,
)
from lantern.server.http import ProblemError

CODE_SYMBOLS = 8  # 40 bits (SPEC.md § 5.2)
PENDING_LIMIT = 1000


def slow_down(wait: float, detail: str) -> ProblemError:
    return ProblemError(
        429, "slow_down", detail, title="Slow down", headers={"Retry-After": str(max(1, int(wait + 0.999)))}
    )


class Limiter:
    """At most `count` events per `window` seconds per key (an address). The table is bounded: `keys` keys
    at most, the expired ones swept at most once per `window / 2`, and past `keys` the least recently seen
    forgotten (a flood of addresses can only make the limiter forget others, never grow it)."""

    def __init__(
        self, count: int, window: float, clock: Callable[[], float] = time.monotonic, keys: int = 10_000
    ) -> None:
        self.count, self.window, self.clock, self.keys = count, window, clock, max(1, keys)
        self._hits: dict[str, list[float]] = {}
        self._swept = clock()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._hits)

    def _sweep(self, now: float) -> None:
        """Drops the keys with no recent hit (once per half window) and, past `keys`, the least recently seen.
        Called under the lock."""
        if now - self._swept >= self.window / 2:
            self._swept = now
            self._hits = {k: v for k, v in self._hits.items() if v and v[-1] > now - self.window}
        while len(self._hits) > self.keys:
            del self._hits[next(iter(self._hits))]  # insertion order: the key seen least recently

    def wait(self, key: str) -> float:
        """Seconds to wait before the next event of `key`; 0 when it may happen now."""
        now = self.clock()
        with self._lock:
            hits = [t for t in self._hits.pop(key, []) if t > now - self.window]
            if hits:
                self._hits[key] = hits  # seen now: last in the order
            self._sweep(now)
            return 0.0 if len(hits) < self.count else hits[0] + self.window - now

    def record(self, key: str) -> None:
        with self._lock:
            now = self.clock()
            hits = self._hits.pop(key, [])
            hits.append(now)
            self._hits[key] = hits  # last in the order
            self._sweep(now)

    def hit(self, key: str) -> float:
        """wait(), and the event recorded when it may happen."""
        wait = self.wait(key)
        if not wait:
            self.record(key)
        return wait


@dataclass
class Pending:
    """A pairing waiting for the user. `poll` is its secret address's last
    part; `id` names it in the administration API, and is not a secret."""

    poll: str
    id: str
    code: str
    device: str
    scopes: tuple[str, ...]
    key: bytes | None
    until: float
    created: str
    expires: str
    interval: int
    state: str = "pending"  # approved, refused
    polled: float | None = None
    token: str | None = None
    granted: tuple[str, ...] = ()
    rating_cap: RatingCap | None = None
    lifetime: float | None = None
    user: str | None = None
    #: The client's name and version, as it says them (SPEC.md § 5.2): shown to who approves, trusted for nothing.
    app: ClientApp | None = None
    #: The choices the server requires that the device's user agreed to (SPEC.md § 5.10): shown to who approves.
    agreed: tuple[str, ...] = ()
    #: The required services that the device's user agreed to (SPEC.md § 5.12): shown to who approves.
    agreed_services: tuple[str, ...] = ()
    #: Whether someone gave its code on the server's side, and decides: the state `seen` of its polls (L-5.2-19).
    seen: bool = False


class SuspendedKey(ValueError):
    """An approval of a device whose key is suspended (SPEC.md § 5.11): nothing is issued."""


class PairingDesk:
    """The pairings waiting, and their approval. `accounts` issues the tokens."""

    def __init__(
        self,
        accounts: Accounts,
        *,
        interval: int = 5,
        expires: int = 600,
        lifetime: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        announce: Callable[[Pending], object] | None = None,
        paired: Callable[[Device], object] | None = None,
    ) -> None:
        if not 1 <= expires <= 600:
            raise ValueError("a code expires within 10 minutes (SPEC.md § 5.2)")
        self.accounts, self.interval, self.expires, self.lifetime = accounts, interval, expires, lifetime
        self.clock = clock
        #: Told of each pairing that waits for its user (the event `pairing`, SPEC.md § 18.2).
        self.announce = announce
        #: Told of each device paired (the activity `signed_in`, SPEC.md § 5.8).
        self.paired = paired
        self._pending: dict[str, Pending] = {}
        #: Poll address: how the pairing ended, and until when that is remembered, for its 410 (L-5.2-20).
        self._ended: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def _purge(self) -> None:
        now = self.clock()
        for poll in [p for p, e in self._pending.items() if e.until <= now]:
            entry = self._pending.pop(poll)
            if entry.state != "approved":  # a token never collected says nothing
                self._end(poll, "refused" if entry.state == "refused" else "expired")
        for poll in [p for p, (_, until) in self._ended.items() if until <= now]:
            del self._ended[poll]

    def _end(self, poll: str, how: str) -> None:
        """Remembers for a code's life how a pairing ended; never one that was collected."""
        if len(self._ended) < PENDING_LIMIT:
            self._ended[poll] = (how, self.clock() + self.expires)

    def start(
        self,
        device: str,
        scopes: Sequence[str],
        key: bytes | None,
        *,
        waiting: bool = True,
        app: ClientApp | None = None,
        agreed: Sequence[str] = (),
        agreed_services: Sequence[str] = (),
    ) -> Pending:
        """A pairing waiting for its user; `waiting` False for one an invitation approves at once. `agreed`: what
        the device's user agreed to of what the server requires (SPEC.md § 5.10); `agreed_services`, the required
        services they agreed to (§ 5.12)."""
        entry = self._start(device, scopes, key, app, agreed=tuple(agreed), agreed_services=tuple(agreed_services))
        if waiting and self.announce is not None:
            self.announce(entry)
        return entry

    def _start(
        self,
        device: str,
        scopes: Sequence[str],
        key: bytes | None,
        app: ClientApp | None,
        *,
        agreed: tuple[str, ...],
        agreed_services: tuple[str, ...],
    ) -> Pending:
        with self._lock:
            self._purge()
            if len(self._pending) >= PENDING_LIMIT:
                raise slow_down(self.interval, "Too many pairings are waiting; try again later.")
            codes = {typed_code(e.code) for e in self._pending.values()}
            while typed_code(code := _code()) in codes:
                pass
            entry = Pending(
                poll="p_" + secrets.token_urlsafe(24),  # 192 bits: whoever has it collects the token
                id="pr_" + secrets.token_urlsafe(9),
                code=code,
                device=device,
                scopes=ordered_scopes(scopes),
                key=key,
                until=self.clock() + self.expires,
                created=utc(),
                expires=utc_in(self.expires),
                interval=self.interval,
                app=app,
                agreed=agreed,
                agreed_services=agreed_services,
            )
            self._pending[entry.poll] = entry
            return entry

    def by_code(self, typed: str) -> Pending | None:
        """The pairing waiting with this code, as the user typed it."""
        code = typed_code(typed)
        with self._lock:
            self._purge()
            return next(
                (e for e in self._pending.values() if e.state == "pending" and same_code(e.code, code)),
                None,
            )

    def saw(self, entry: Pending) -> None:
        """Someone gave this pairing's code on the server's side, and decides: its polls say `seen` from now, and
        nothing of who they are nor from where (L-5.2-19). Call it where the approval page shows the pairing to a
        signed-in user."""
        with self._lock:
            entry.seen = True

    def left(self, entry: Pending) -> int:
        """The seconds left to the pairing's code, for a server's page to show the same time as the device."""
        return max(0, min(int(self.expires), math.ceil(entry.until - self.clock())))

    def by_id(self, pairing_id: str) -> Pending | None:
        with self._lock:
            self._purge()
            return next((e for e in self._pending.values() if e.state == "pending" and e.id == pairing_id), None)

    def peek(self, poll: str) -> Pending | None:
        with self._lock:
            self._purge()
            return self._pending.get(poll)

    def waiting(self) -> list[Pending]:
        with self._lock:
            self._purge()
            return sorted((e for e in self._pending.values() if e.state == "pending"), key=lambda e: e.created)

    def approve(
        self,
        entry: Pending,
        user: str,
        scopes: Sequence[str] | None = None,
        rating_cap: RatingCap | None = None,
        invitation: str | None = None,
    ) -> tuple[str, ...]:
        """Approves `entry` for the account `user`: the scopes it asked for (or
        those of `scopes` among them) that the account holds (SPEC.md § 5.2,
        § 5.7). Gives the scopes granted; the token waits for the next poll."""
        account = self.accounts.user(user)
        if account is None:
            raise ValueError(f"no account named {user}")
        if entry.key is not None and key_suspended(self.accounts, entry.key):
            raise SuspendedKey("This device is suspended.")
        wanted = entry.scopes if scopes is None else tuple(s for s in entry.scopes if s in scopes)
        granted = tuple(s for s in wanted if s in account.scopes)
        token, device = self.accounts.issue(
            user,
            entry.device,
            granted,
            key=entry.key,
            rating_cap=rating_cap,
            invitation=invitation,
            lifetime=self.lifetime,
            app=entry.app,
        )
        with self._lock:
            entry.state, entry.token, entry.granted, entry.rating_cap = "approved", token, granted, rating_cap
            entry.lifetime, entry.user = self.lifetime, user
        if self.paired is not None:
            self.paired(device)
        return granted

    def forget_user(self, user: str) -> None:
        """An account deleted (SPEC.md § 5.7): the tokens approved for it and not yet collected are dropped."""
        with self._lock:
            for poll in [p for p, e in self._pending.items() if e.user == user]:
                del self._pending[poll]

    def refuse(self, entry: Pending) -> None:
        with self._lock:
            entry.state = "refused"

    def poll(self, poll: str) -> JSONObject | None:
        """The token's document once approved (given once), None while waiting;
        a ProblemError 410 when refused, expired, collected or unknown, 429 when
        polled faster than `interval`. `answer()` also says where a waiting one stands."""
        doc = self.answer(poll)
        return doc if "token" in doc else None

    def answer(self, poll: str) -> JSONObject:
        """One poll's answer: the token's document once approved (given once, `200`), and while it waits (`202`)
        where the pairing stands, `{schema, state, expires}`: `waiting`, then `seen` once someone gave the code
        (`saw()`), and the seconds left to the code (L-5.2-19). The same errors as `poll()`; the 410 of a pairing
        that was refused or that expired says which in `pairing`, for as long as a code lives (L-5.2-20)."""
        with self._lock:
            self._purge()
            entry = self._pending.get(poll)
            if entry is None:
                how = self._ended.get(poll)
                raise ProblemError(
                    410,
                    "gone",
                    "Refused, expired, already collected or unknown.",
                    title="Gone",
                    members={"pairing": how[0]} if how else None,
                )
            now = self.clock()
            if entry.polled is not None and now - entry.polled < entry.interval * 0.8:
                # `interval` counts from the last poll answered, never from one refused (L-5.2-15), and
                # Retry-After says what is left of it: a client that waits so long always gets its token.
                left = entry.interval * 0.8 - (now - entry.polled)
                raise slow_down(left, f"Poll every {entry.interval} seconds.")
            entry.polled = now
            if entry.state == "refused":
                del self._pending[poll]
                self._end(poll, "refused")
                raise ProblemError(
                    410, "gone", "The user refused this device.", title="Gone", members={"pairing": "refused"}
                )
            if entry.state != "approved" or entry.token is None:
                left = max(0, min(int(self.expires), math.ceil(entry.until - now)))
                return {"schema": 1, "state": "seen" if entry.seen else "waiting", "expires": left}
            del self._pending[poll]
        doc: JSONObject = {
            "schema": 1,
            "token": entry.token,
            "scopes": list(entry.granted),
            "bound": entry.key is not None,
        }
        if entry.lifetime:
            doc["expires"] = int(entry.lifetime)
        if entry.rating_cap is not None:
            doc["rating_cap"] = entry.rating_cap.to_json()
        return doc


def _code() -> str:
    return new_code(CODE_SYMBOLS)


def utc_in(seconds: float) -> str:
    return utc(datetime.now(UTC) + timedelta(seconds=seconds))


def approval_page(*, fingerprint: str | None, code: str = "", message: str | None = None, action: str = "") -> str:
    """A minimal page for a server's own approval step (SPEC.md § 5.2, § 5.3):
    it shows the short fingerprint of the server's key, next to a form for
    the code. Signing the user in, and approving, are the server's: this page
    approves nothing by itself (L-5.2-11)."""
    shown = html.escape(fingerprint) if fingerprint else "(no TLS key: plain HTTP on loopback)"
    note = f"<p>{html.escape(message)}</p>" if message else ""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="referrer" content="no-referrer"><title>Pair a device</title></head><body>'
        "<h1>Pair a device</h1>"
        f"<p>This server's key: <code>{shown}</code>. Compare it with the one the device shows.</p>{note}"
        f'<form method="post" action="{html.escape(action)}"><label>Code '
        f'<input name="code" value="{html.escape(code)}" autocomplete="off"></label>'
        "<button>Continue</button></form></body></html>"
    )
