"""Permits, for when the server is away (SPEC.md § 27): the routes `LanternApp` mounts for them."""

from __future__ import annotations

import time
from collections.abc import Callable, Collection, Sequence
from datetime import UTC, datetime
from functools import cached_property

from lantern import ratings
from lantern._base import SCHEMA, JSONObject, JSONValue
from lantern.homebrew import packages_of
from lantern.server.accounts import Device, User, utc
from lantern.server.app_base import AppBase
from lantern.server.app_common import IMMUTABLE, _no_content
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
from lantern.server.offline import MirrorQuery, Permits, Readable, answer_mirrors
from lantern.signatures import keyid
from lantern.uid import is_valid_uid
from lantern.vocabulary import SHA256


class _Rights:
    """What each device of the server may read at this moment, each answer worked out once."""

    def __init__(
        self, app: AppBase, devices: Sequence[Device], user: Callable[[str], User | None], away: Collection[str]
    ) -> None:
        self._app, self._user, self.away = app, user, away
        self._devices = {d.id: d for d in devices}
        library = app.library
        self._apps = list(library.apps())
        self._homebrew = [
            (e, [p.sha256 for p in packages_of(e)])
            for e in (library.homebrew(()) if "homebrew" in library.families else ())
        ]
        self._found: dict[object, Readable] = {}

    @cached_property
    def held(self) -> frozenset[str]:
        return frozenset([a.sha256 for a in self._apps] + [sha for _, files in self._homebrew for sha in files])

    def of(self, device: str, key: str, platform: str | None) -> Readable | None:
        found = self._devices.get(device)
        user = self._user(found.user) if found is not None else None
        if found is None or user is None or found.key is None or keyid(found.key) != key or not found.live():
            return None
        if found.suspended or user.state == "frozen" or "library" not in found.scopes or "library" not in user.scopes:
            return None
        cap = ratings.stricter(found.rating_cap, user.rating_cap)
        caller = Account(name=user.name, device=device, rating_cap=cap)
        name = (platform, repr(cap), self._app.view_of(caller))
        if name not in self._found:
            hide, hide_homebrew = self._app.hides_app(caller), self._app.hides_homebrew(caller)
            every = [a.sha256 for a in self._apps if platform in (None, a.platform) and not hide(a)]
            for entry, files in self._homebrew:
                if platform in (None, entry.platform) and not hide_homebrew(entry):
                    every += files
            self._found[name] = Readable.of(every)
        return self._found[name]


class OfflineRoutes(AppBase):
    """The routes of permits: for a device whose token is bound to a key, and nobody else (L-27-1)."""

    def _permits(self) -> Permits:
        assert self.permits is not None  # allow() let the caller in
        return self.permits

    def _rights(self) -> _Rights:
        assert self.accounts is not None
        users: dict[str, User | None] = {}
        accounts = self.accounts

        def user(name: str) -> User | None:
            if name not in users:
                users[name] = accounts.user(name)
            return users[name]

        away = self.offline_away() if self.offline_away is not None else ()
        if away is None:
            raise ProblemError(
                503, "unavailable", "The library is being read; try again in a moment.", headers={"Retry-After": "30"}
            )
        return _Rights(self, accounts.devices(), user, frozenset(away))

    @staticmethod
    def _device(account: Account) -> tuple[str, bytes]:
        assert account.device is not None
        assert account.key is not None
        return account.device, account.key

    def h_offline(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """A permit (SPEC.md § 27.1)."""
        platform, (device, public) = platform_of(request), self._device(account)
        made = self._permits().permit(
            self._rights,
            device=device,
            user=self.owner(account),
            public=public,
            platform=platform,
            now=int(time.time()),
        )
        if made is None:
            raise ProblemError(503, "unavailable", "Too many devices have a permit; try again later.")
        permit, payload = made
        doc: JSONObject = {
            "schema": SCHEMA,
            "permit": permit,
            "expires": utc(datetime.fromtimestamp(payload.exp, UTC)),
            "files": {"url": f"{self.base}/v1/offline/files/{payload.root}", "count": payload.count},
        }
        if self.offline_mirrors is not None:
            named = answer_mirrors(self.offline_mirrors, MirrorQuery(platform, request.remote, account))
            if named:
                doc["mirrors"] = [*named]
        return self._not_kept(json_response(request, doc))

    @staticmethod
    def _not_kept(response: ServerResponse) -> ServerResponse:
        """Of the moment, and of one device (L-27.1-6)."""
        response.headers["Cache-Control"] = "no-store"
        return response

    def h_offline_files(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """The list that a permit stands for (SPEC.md § 27.2)."""
        device, public = self._device(account)
        files = None
        if SHA256.match(args[0]):
            files = self._permits().listed(
                self._rights,
                args[0],
                device=device,
                public=public,
                platform=platform_of(request),
                now=int(time.time()),
            )
        if files is None:
            raise not_found("Not the list that a permit of this device would have now: ask for a new one.")
        listed: list[JSONValue] = [*files]
        response = json_response(request, {"schema": SCHEMA, "files": listed})
        response.headers["Cache-Control"] = "private, " + IMMUTABLE  # its address names it (SPEC.md § 14, L-14-5)
        return response

    def h_offline_withdrawn(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """What was withdrawn (SPEC.md § 27.3)."""
        return json_response(request, self._permits().withdrawn(self._rights, now=int(time.time())))

    def h_offline_card(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """The card of a console that shares (SPEC.md § 27.5)."""
        device, _ = self._device(account)
        if request.method == "DELETE":
            self._permits().drop_cards(device)
            return _no_content(request)
        if not self.offline_settings.peers:  # L-27.5-1
            raise ProblemError(403, "forbidden", "This server does not let consoles give files.")
        doc = read_document(request)
        peer, spki = doc.get("peer"), doc.get("spki")
        if not isinstance(peer, str) or not is_valid_uid(peer) or not isinstance(spki, str) or not SHA256.match(spki):
            raise bad_request("peer is a UUID in lower case, version 4 or 7, and spki 64 lower-case hex digits.")
        made = self._permits().card(device=device, peer=peer, spki=spki, now=int(time.time()))
        if made is None:  # L-27.5-2, without a word of whose it is (L-27.5-4)
            raise ProblemError(409, "conflict", "Another device has a card for this peer, or this one has too many.")
        card, payload = made
        expires = utc(datetime.fromtimestamp(payload.exp, UTC))
        return self._not_kept(json_response(request, {"schema": SCHEMA, "card": card, "expires": expires}))
