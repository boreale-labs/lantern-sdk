"""Games left for a console (SPEC.md § 23): the routes `LanternApp` mounts for them, and what its own pages call."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from collections.abc import Callable, Sequence

from lantern import ratings
from lantern._base import SCHEMA, JSONValue
from lantern._generated.models import PickupConsole
from lantern.pickups import ACCEPTS, CONSOLES_LIMIT, STATES, TITLES_LIMIT, pickup_step
from lantern.profiles import served, title_id_ok
from lantern.server.accounts import utc
from lantern.server.app_base import AppBase
from lantern.server.app_common import _no_content
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    platform_of,
    read_document,
)
from lantern.server.library import Account
from lantern.server.pickups import (
    LeftPickups,
    PickupRefusal,
    SentPickups,
    StoredConsole,
    StoredPickup,
    new_pickup_id,
)
from lantern.text import caseless
from lantern.vocabulary import PLATFORM

_CLIENT_ID = re.compile(r"[A-Za-z0-9_-]{16,64}")
#: A console's id, as the list gives it: an opaque text (SPEC.md § 13).
_ID_LIMIT = 512


def _texts(value: JSONValue, most: int, ok: Callable[[str], bool]) -> list[str] | None:
    """A list of 1 to `most` texts, each once and `ok`; None for anything else."""
    if not isinstance(value, list) or not 0 < len(value) <= most:
        return None
    found = [v for v in value if isinstance(v, str) and ok(v)]
    return found if len(found) == len(value) == len(set(found)) else None


class PickupRoutes(AppBase):
    """The routes of pickups (SPEC.md § 23): the caller's account's, and nobody else's (L-23-2)."""

    def _caller(self, user: str) -> Account:
        """An account as its own page of this server acts for it: with its scopes and its rating cap, without a device.
        ProblemError as a route answers: 404 while the family is off, 403 without its scopes or for a frozen one."""
        found = self.accounts.user(user) if self.accounts is not None else None
        if found is None:
            raise not_found("No such account.")
        account = Account(
            scopes=frozenset(found.scopes),
            state="frozen" if found.state == "frozen" else "active",
            name=found.name,
            rating_cap=found.rating_cap,
        )
        self.allow(account, "pickups")
        return account

    # What a server's own pages call.

    def pickup_consoles(self, user: str) -> list[PickupConsole]:
        """The account's consoles that said what they do with a pickup (SPEC.md § 23.1), by name; those whose `accept`
        is `none` take none. For this server's own pages: ProblemError as the routes answer."""
        return self._consoles(self._caller(user))

    def pickups_of(self, user: str) -> list[StoredPickup]:
        """What was left for the account's consoles and what became of it, the newest first: what the account itself
        may see (L-23.3-6). For this server's own pages."""
        return self._own_pickups(self._caller(user))

    def leave_pickups(
        self,
        user: str,
        platform: str,
        title_ids: Sequence[str],
        consoles: Sequence[str] | None = None,
        *,
        client_id: str | None = None,
    ) -> LeftPickups:
        """Leaves 1 to 8 games for 1 to 32 consoles of the account (their ids), or for all that accept one when
        `consoles` is None, as this server's own page does once its user pressed the button. `client_id`, one the page
        drew for its form: the same form sent twice leaves the games once. ValueError for what is not of its form."""
        with self._underway.work():
            account = self._caller(user)
            return self._leave(account, platform, title_ids, consoles, client_id)

    def withdraw_pickup(self, user: str, pickup_id: str) -> bool:
        """Withdraws a pickup of the account, whatever its state; False when it has none of that id."""
        return self._withdraw(self._caller(user), pickup_id)

    # What both do.

    def _pickup_shown(self, account: Account) -> Callable[[StoredPickup], bool]:
        """Whether the caller may see a pickup: with a rating cap or a view, only one of a game it gets (L-23.3-6)."""
        if account.rating_cap is None and self.view_of(account) is None:
            return lambda p: True
        hide, there = self.hides(account), self._games()
        return lambda p: (p.platform, p.title_id) in there and not hide(p.platform, p.title_id)

    def _games(self) -> set[tuple[str, str]]:
        return {(a.platform, a.title_id) for a in self.library.apps()}

    def _own_pickups(self, account: Account) -> list[StoredPickup]:
        owner, shown = self.owner(account), self._pickup_shown(account)
        self._sweep_pickups()
        self._settle_pickups(owner)
        with self._pickups_lock:
            found = self._pickup_store().pickups(owner)
        return [p for p in reversed(found) if shown(p)]

    def _consoles(self, account: Account, platform: str | None = None) -> list[PickupConsole]:
        assert self.accounts is not None
        owner = self.owner(account)
        with self._pickups_lock:
            said = self._pickup_store().consoles(owner)
        user, devices = self.accounts.user(owner), {d.id: d for d in self.accounts.devices(owner)}
        out = []
        for c in said:
            device = devices.get(c.device)
            if device is None or platform not in (None, c.platform):  # gone: out of the list at once (L-23.1-6)
                continue
            capped = ratings.stricter(device.rating_cap, user.rating_cap if user is not None else None) is not None
            out.append(
                PickupConsole(
                    id=c.device,
                    device=device.device,
                    platform=c.platform,
                    accept="ask" if c.accept == "auto" and capped else c.accept,  # L-23.1-4
                    current=True if c.device == account.device else None,
                    last_used=device.last_used,
                )
            )
        return sorted(out, key=lambda c: (caseless(c.device), c.id))

    def _leave(
        self,
        account: Account,
        platform: str,
        title_ids: Sequence[str],
        consoles: Sequence[str] | None,
        client_id: str | None,
    ) -> LeftPickups:
        assert self.accounts is not None
        if not PLATFORM.match(platform) or not served(platform):
            raise ValueError("platform is the games'")
        wanted = _texts(list(title_ids), TITLES_LIMIT, lambda t: title_id_ok(platform, t))
        if wanted is None:
            raise ValueError(f"title_ids lists 1 to {TITLES_LIMIT} title ids of {platform}, each once")
        chosen = None
        if consoles is not None:
            chosen = _texts(list(consoles), CONSOLES_LIMIT, lambda c: 0 < len(c) <= _ID_LIMIT)
            if chosen is None:
                raise ValueError(f"consoles lists 1 to {CONSOLES_LIMIT} ids of consoles, each once")
        if client_id is not None and not _CLIENT_ID.fullmatch(client_id):
            raise ValueError("client_id is 16 to 64 letters, digits, '_' and '-', drawn at random")
        owner, device, limits = self.owner(account), account.device or "", self.pickup_limits
        asked = json.dumps([platform, sorted(wanted), None if chosen is None else sorted(chosen)])
        content = hashlib.sha256(asked.encode()).hexdigest()
        self._sweep_pickups()
        self._settle_pickups(owner)
        user, caps = self.accounts.user(owner), {d.id: d.rating_cap for d in self.accounts.devices(owner)}
        games, hidden = self._games(), self.hides(account)
        names = {
            t: self.title_name(platform, t) for t in wanted if (platform, t) in games and not hidden(platform, t)
        }  # a game hidden from the caller is one the library does not have (L-23.2-3)
        store = self._pickup_store()
        with self._pickups_lock:
            accepts = {c.device: c.accept for c in store.consoles(owner) if c.platform == platform and c.device in caps}
            kept = store.pickups(owner)
            before = store.sent(owner, device, client_id) if client_id is not None else None
            if before is not None:
                if before.content != content:  # L-23.2-5
                    raise ProblemError(409, "conflict", "This client_id was sent with another content.")
                return LeftPickups([p for p in kept if p.id in before.ids], list(before.refused), new=False)
            targets = chosen if chosen is not None else [c for c, accept in accepts.items() if accept != "none"]
            hides = {
                c: self.caps(Account(rating_cap=ratings.stricter(caps[c], user.rating_cap if user else None)))
                for c in targets
                if c in accepts
            }
            waiting = [p for p in kept if p.open]
            made: list[StoredPickup] = []
            refused: list[PickupRefusal] = []
            now = utc()
            for title_id in wanted:
                for c in targets:
                    there = [p for p in waiting if p.console == c]
                    if title_id not in names:
                        why = "title"
                    elif accepts.get(c, "none") == "none":
                        why = "console"
                    elif hides[c](platform, title_id):
                        why = "rating_cap"
                    elif any((p.platform, p.title_id) == (platform, title_id) for p in there):
                        why = "waiting"
                    elif len(there) >= limits.per_console or len(waiting) >= limits.per_account:
                        why = "full"
                    else:
                        left = StoredPickup(
                            id=new_pickup_id(),
                            user=owner,
                            platform=platform,
                            title_id=title_id,
                            console=c,
                            state="waiting",
                            created=now,
                            updated=now,
                            name=names[title_id],
                            by=account.device_name,
                        )
                        waiting.append(left)
                        made.append(left)
                        continue
                    refused.append(PickupRefusal(title_id, c, why))
            sent = None
            if client_id is not None:
                sent = SentPickups(owner, device, client_id, content, tuple(p.id for p in made), tuple(refused), now)
            made = store.leave(made, sent)
        self.emit_all([self._pickup_news(p) for p in made])
        return LeftPickups(made, refused, new=bool(made))

    def _withdraw(self, account: Account, pickup_id: str) -> bool:
        owner, shown = self.owner(account), self._pickup_shown(account)
        with self._pickups_lock:
            store = self._pickup_store()
            found = next((p for p in store.pickups(owner) if p.id == pickup_id), None)
            if found is None or not shown(found):
                return False
            store.remove(owner, {pickup_id})
        self.emit_all([self._pickup_news(found, deleted=True)])
        return True

    # The routes.

    def h_pickup_consoles(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        return self._admin_page(
            request,
            [c.to_json() for c in self._consoles(account, platform)],
            self.cursors.scope("pickup-consoles", self.owner(account), platform),
            lambda d: (caseless(str(d["device"])), str(d["id"])),
        )

    def h_pickup_accept(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """What the calling device does with a pickup (SPEC.md § 23.1)."""
        platform, accept = platform_of(request, required=True), read_document(request).get("accept")
        assert platform is not None
        assert account.device is not None
        if not isinstance(accept, str) or accept not in ACCEPTS:
            raise bad_request("accept is none, ask or auto.")
        if not served(platform):
            raise bad_request(f"Nothing is installed on {platform}.")
        if accept == "auto" and account.rating_cap is not None:  # L-23.1-4
            raise ProblemError(403, "forbidden", "A device with a rating cap asks before each game.")
        owner, store = self.owner(account), self._pickup_store()
        with self._pickups_lock:
            store.set_console(owner, StoredConsole(account.device, platform, accept))
            declined = []
            if accept == "none":  # L-23.1-5
                declined = [
                    dataclasses.replace(p, state="declined", updated=utc())
                    for p in store.pickups(owner)
                    if p.console == account.device and p.state in ("waiting", "seen")
                ]
                store.update(declined)
        self.emit_all([self._pickup_news(p) for p in declined])
        mine = next((c for c in self._consoles(account) if c.current), None)
        if mine is None:  # signed out meanwhile
            raise not_found("No such device.")
        return json_response(request, {"schema": SCHEMA, **mine.to_json()})

    def h_pickups(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        if request.method == "POST":
            return self._pickup_post(request, account)
        platform, console, state = platform_of(request), request.query.get("console"), request.query.get("state")
        if state not in (None, "open", *STATES):
            raise bad_request("state is open, or one of " + ", ".join(STATES) + ".")
        wanted = account.device if console == "current" else console
        found = [
            p
            for p in self._own_pickups(account)
            if platform in (None, p.platform)
            and wanted in (None, p.console)
            and (state in (None, p.state) or (state == "open" and p.open))
        ]
        page = self.cursors.page(
            found,
            lambda p: (-p.seq,),
            size=self._size(request),
            cursor=request.query.get("cursor"),
            scope=self.cursors.scope("pickups", self.owner(account), wanted, state, platform),
        )
        items: list[JSONValue] = [p.to_json(self.pickup_limits.days) for p in page.items]
        return json_response(request, {"schema": SCHEMA, "items": items, "total": page.total, "next": page.next})

    def _pickup_post(self, request: ServerRequest, account: Account) -> ServerResponse:
        doc = read_document(request)
        client_id, platform, title_ids = doc.get("client_id"), doc.get("platform"), doc.get("title_ids")
        consoles, every = doc.get("consoles"), doc.get("all")
        if not isinstance(client_id, str) or not isinstance(platform, str) or not isinstance(title_ids, list):
            raise bad_request("Leaving games is {schema, client_id, platform, title_ids, consoles or all}.")
        if ("all" in doc and every is not True) or ("all" in doc) == ("consoles" in doc):
            raise bad_request("Give consoles, or all: true, and not both.")
        if "consoles" in doc and not isinstance(consoles, list):
            raise bad_request("consoles lists the ids of consoles.")
        try:
            left = self._leave(
                account,
                platform,
                title_ids,  # type: ignore[arg-type]  # _leave() refuses what is not a text
                consoles if isinstance(consoles, list) else None,  # type: ignore[arg-type]
                client_id,
            )
        except ValueError as e:
            raise bad_request(f"{e}.") from None
        shown, days = self._pickup_shown(account), self.pickup_limits.days
        items: list[JSONValue] = [p.to_json(days) for p in reversed(left.items) if shown(p)]
        refused: list[JSONValue] = [r.to_json() for r in left.refused]
        return json_response(request, {"schema": SCHEMA, "items": items, "refused": refused}, 201 if left.new else 200)

    def h_pickup_state(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """What became of a pickup, as its console says it (SPEC.md § 23.3)."""
        owner, shown, store = self.owner(account), self._pickup_shown(account), self._pickup_store()
        self._settle_pickups(owner)
        with self._pickups_lock:
            found = next((p for p in store.pickups(owner) if p.id == args[0]), None)
            if found is None or not shown(found):
                raise not_found("No such pickup.")
            if found.console != account.device:  # L-23.3-3
                raise ProblemError(403, "forbidden", "Only the console it was left for says what became of it.")
            doc = read_document(request)
            state, reason = doc.get("state"), doc.get("reason")
            step = pickup_step(found.state, state, reason)
            if step == "bad" or ("reason" in doc and reason is None):
                raise bad_request("state is seen, queued, installed or declined, or failed with a reason (§ 23.3).")
            if step == "conflict":  # L-23.3-1
                raise ProblemError(409, "conflict", f"This one is {found.state}.")
            if step == "change":
                found = dataclasses.replace(
                    found, state=str(state), reason=reason if isinstance(reason, str) else None, updated=utc()
                )
                store.update([found])
        if step == "change":
            self.emit_all([self._pickup_news(found)])
        return json_response(request, {"schema": SCHEMA, **found.to_json(self.pickup_limits.days)})

    def h_pickup_withdraw(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        if not self._withdraw(account, args[0]):
            raise not_found("No such pickup.")
        return _no_content(request)
