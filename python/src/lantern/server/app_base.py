"""The core of `LanternApp`: dispatch, authentication, the handshake, the library, events and grants."""

from __future__ import annotations

import base64
import dataclasses
import functools
import hashlib
import re
import secrets
import threading
import time
import traceback
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from urllib.parse import parse_qsl

from lantern import ed25519, ratings
from lantern import signatures as sig
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import (
    App,
    Companion,
    Homebrew,
    MissingRequest,
    Rating,
    Section,
    SectionsSectionsPeriod,
)
from lantern.digest import sha256_hex
from lantern.grants import LIFETIME_LIMIT, make_grant
from lantern.homebrew import packages_of
from lantern.http import Headers
from lantern.limits import WORDS
from lantern.line import QUEUE_HEADER, can_wait
from lantern.links import PAGES
from lantern.missing import missing
from lantern.profiles import served
from lantern.server.about import ServerAbout, Text, in_language, language_of
from lantern.server.accounts import (
    Accounts,
    Device,
    Suspension,
    parse_time,
    utc,
)
from lantern.server.activity import (
    ACTIVITY_DAYS,
    ACTIVITY_DAYS_LIMIT,
    ActivityStore,
    StoredActivity,
    new_activity_id,
)
from lantern.server.app_backups import APP_BACKUP_PARTS, APP_BACKUPS_MODES, AppBackupLimits, AppBackupStore
from lantern.server.app_common import (
    ACCOUNT_FAMILIES,
    APP_SORTS,
    CHEAT_BODY,
    CORS_EXPOSED,
    CORS_HEADERS,
    CORS_MAX_AGE,
    CORS_METHODS,
    HSTS_MIN,
    IMMUTABLE,
    ORIGIN,
    ROUTES,
    SCOPE_OF,
    Handler,
    Route,
    Underway,
    _epoch,
    _ordinal,
    check_content_digest,
    suspension_doc,
)
from lantern.server.companions import PER_HOUR, CompanionBook, named
from lantern.server.deprecation import Deprecated, check_deprecated, mark_deprecated
from lantern.server.events import EVENT_SCOPES, EventHub, EventStreamBody, LibraryChange, NewEvent, Recorded, once
from lantern.server.files import FileRef, file_response
from lantern.server.groups import GroupStore
from lantern.server.http import (
    BODY_LIMIT,
    ProblemError,
    ServerRequest,
    ServerResponse,
    WaitingResponse,
    bad_request,
    gone,
    html_response,
    json_bytes_response,
    json_response,
    method_not_allowed,
    not_found,
    platform_of,
    problem_response,
    read_document,
    unauthorized,
)
from lantern.server.library import Account, Authenticate, CheatWriter, ChunkSource, Library, SectionSource
from lantern.server.line import FileLine, LineCaller, LineFile, queued
from lantern.server.maintenance import Maintenance
from lantern.server.message_parts import MessageParts
from lantern.server.messages import MessageLimits, MessageStore, StoredMessage
from lantern.server.offline import MirrorNamer, OfflineSettings, OfflineStore, Permits
from lantern.server.pace import PaceQuery, Pacer, pace_header
from lantern.server.paging import Cursors, Sealer, SinceTokens, SortKey, page_size
from lantern.server.pairing import Limiter, PairingDesk, Pending, approval_page, slow_down
from lantern.server.pickups import PickupLimits, PickupStore, StoredPickup
from lantern.server.rankings import FEWEST_APPS, MOST_APPS, TITLES, Download, Game, Rankings
from lantern.server.saves import (
    LineageSaveStore,
    SaveLimits,
    SaveStore,
)
from lantern.server.sources import SourceNamer, SourceQuery, answer_sources
from lantern.server.sync import SyncStore
from lantern.server.telemetry import (
    TELEMETRY_MOST,
    StoredTelemetry,
    TelemetryRecords,
    TelemetrySettings,
    TelemetryStore,
)
from lantern.server.title_requests import RequestAnswers, RequestDecider, RequestStore, StoredRequest
from lantern.server.views import View, Viewer
from lantern.spki import short as spki_short
from lantern.telemetry import RANKINGS
from lantern.text import caseless
from lantern.transfers import PACE_HEADER
from lantern.uid import check_uid
from lantern.vocabulary import (
    CORE_ID,
    FAMILIES,
    FORMAT_WORD,
    REQUIRES_TOKEN,
    SHA256,
    WORD,
    decimal_text,
)

#: The levels a server's owner gives a service that may be required (SPEC.md § 5.12).
SERVICE_LEVELS = ("optional", "proposed", "required")


class AppBase:
    """The state and the core routes of `LanternApp` (see its documentation); the route families are mixins over it."""

    def __init__(
        self,
        library: Library,
        *,
        uid: str,
        name: str,
        base: str = "/api/lantern",
        software: tuple[str, str] | None = None,
        motd: Text | None = None,
        language: str = "en",
        about: ServerAbout | None = None,
        authenticate: Authenticate | None = None,
        public: bool = True,
        anonymous_scopes: Sequence[str] = ("library", "cheats"),
        page_limit: int = 500,
        default_page_size: int = 100,
        secret: bytes | None = None,
        cursor_lifetime: float = 3600.0,
        platforms: Sequence[str] | None = None,
        accounts: Accounts | None = None,
        bound_only: bool = False,
        skew: int = sig.SKEW,
        nonce_limit: int = 200_000,
        nonce_network_limit: int | None = None,
        verify: str = "/pair",
        spki: str | None = None,
        token_lifetime: float | None = None,
        scheme: str | None = None,
        pair_page: Callable[[ServerRequest], ServerResponse] | None = None,
        events: bool | EventHub = True,
        heartbeat: int = 15,
        event_streams: int = 2,
        wait_limit: int = 60,
        stream_probe: float = 1.0,
        stream_lifetime: float = 3600.0,
        grant_seed: bytes | None = None,
        grant_lifetime: int = 600,
        sources: SourceNamer | None = None,
        pace: Pacer | None = None,
        sync: SyncStore | None = None,
        saves: SaveStore | None = None,
        save_limits: SaveLimits | None = None,
        encrypted_saves: bool = True,
        saves_new: bool = True,
        services: Mapping[str, str] | None = None,
        requests: RequestStore | None = None,
        activity: ActivityStore | None = None,
        activity_days: int = ACTIVITY_DAYS,
        messages: MessageStore | None = None,
        message_limits: MessageLimits | None = None,
        message_parts: MessageParts | None = None,
        app_backups: AppBackupStore | None = None,
        app_backups_mode: str = "off",
        app_backup_limits: AppBackupLimits | None = None,
        app_backup_parts: str | None = None,
        telemetry: TelemetryStore | None = None,
        telemetry_settings: TelemetrySettings | None = None,
        ranking_titles: Mapping[str, Text] | None = None,
        cheat_writes: bool = True,
        cors_origins: Iterable[str] = (),
        hsts: bool = False,
        hsts_max_age: int = 31536000,
        deprecated: Mapping[str, Deprecated] | None = None,
        maintenance: Maintenance | None = None,
        pickups: PickupStore | None = None,
        pickup_limits: PickupLimits | None = None,
        pages: Iterable[str] = (),
        queue: FileLine | None = None,
        companions: CompanionBook | None = None,
        offline: OfflineStore | None = None,
        offline_settings: OfflineSettings | None = None,
        offline_mirrors: MirrorNamer | None = None,
        offline_away: Callable[[], Collection[str] | None] | None = None,
        view: Viewer | None = None,
        groups: GroupStore | None = None,
        groups_on: bool = True,
        groups_new: bool = True,
    ) -> None:
        check_uid(uid)
        if not hsts_max_age >= HSTS_MIN:
            raise ValueError("hsts_max_age is 15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)")
        if not sig.SKEW_RANGE[0] <= skew <= sig.SKEW_RANGE[1]:
            raise ValueError("skew is 60 to 900 seconds (SPEC.md § 5.4)")
        if nonce_limit < 1 or (nonce_network_limit is not None and nonce_network_limit < 1):
            raise ValueError("nonce_limit and nonce_network_limit are 1 or more")
        if accounts is not None and authenticate is not None:
            raise ValueError("accounts or authenticate, not both")
        if not base.startswith("/"):
            raise ValueError("base is a path, such as /api/lantern")
        if not 1 <= page_limit <= 1000:
            raise ValueError("page_limit is 1 to 1000 (SPEC.md § 13)")
        if not (5 <= heartbeat <= 60 and event_streams >= 1 and 30 <= wait_limit <= 300):
            raise ValueError("heartbeat is 5 to 60 s, event_streams 1 or more, wait_limit 30 to 300 s (SPEC.md § 18.4)")
        if grant_seed is not None and len(grant_seed) != 32:
            raise ValueError("grant_seed is an Ed25519 seed of 32 bytes")
        if not 1 <= grant_lifetime <= LIFETIME_LIMIT:
            raise ValueError("grant_lifetime is 1 to 900 seconds (SPEC.md § 19.3)")
        if accounts is None and any(
            s is not None for s in (activity, messages, app_backups, telemetry, pickups, groups)
        ):
            raise ValueError(
                "activity, messages, app_backups, telemetry, pickups and groups are an account's: give accounts too"
            )
        if bad := sorted(set(pages) - set(PAGES)):
            raise ValueError(f"pages are {', '.join(PAGES)}, not {bad[0]!r} (SPEC.md § 24)")
        if telemetry is None and telemetry_settings is not None:
            raise ValueError("telemetry_settings needs telemetry, a store")
        if bad := sorted(set(ranking_titles or ()) - set(RANKINGS)):
            raise ValueError(f"ranking_titles are of {', '.join(RANKINGS)}, not {bad[0]}")
        if not 0 <= activity_days <= ACTIVITY_DAYS_LIMIT:
            raise ValueError(f"activity_days is 0 to {ACTIVITY_DAYS_LIMIT} (SPEC.md § 5.8)")
        origins = frozenset(cors_origins)
        if bad := sorted(o for o in origins if o != "*" and not ORIGIN.match(o)):
            raise ValueError(f"cors_origins: {bad[0]!r} is not an origin (https://app.example.org) or *")
        if platforms is not None and (unserved := [p for p in platforms if not served(p)]):
            raise ValueError(f"platforms: nothing is served of {unserved[0]}, which installs nothing (Annex A.7)")
        self.cors_origins = origins
        self.hsts, self.hsts_max_age = hsts, hsts_max_age
        self.deprecated = check_deprecated(dict(deprecated or {}))
        self.library, self.uid, self.name, self.base = library, uid, name, base.rstrip("/")
        self.software, self.motd, self.language, self.about = software, motd, language, about
        self.authenticate, self.public = authenticate, public
        self.anonymous_scopes = frozenset(anonymous_scopes)
        self.page_limit, self.default_page_size = page_limit, default_page_size
        sealer = Sealer(secret or secrets.token_bytes(32))
        self.cursors = Cursors(sealer, cursor_lifetime)
        self.since = SinceTokens(sealer)
        self.fixed_platforms = list(platforms) if platforms is not None else None
        self.on_error: Callable[[BaseException], object] = traceback.print_exception
        self.accounts, self.bound_only, self.skew = accounts, bound_only, skew
        self.verify, self.spki, self.scheme = verify, spki, scheme
        self.pair_page = pair_page
        self.nonces = sig.NonceCache(2 * skew, nonce_limit, group_share=nonce_network_limit)
        self.desk = (
            PairingDesk(accounts, lifetime=token_lifetime, announce=self._announce_pairing, paired=self._device_paired)
            if accounts is not None
            else None
        )
        self.hub = events if isinstance(events, EventHub) else (EventHub() if events else None)
        self.heartbeat, self.event_streams, self.wait_limit = heartbeat, event_streams, wait_limit
        self.stream_probe, self.stream_lifetime = stream_probe, stream_lifetime
        if sources is not None and grant_seed is None:
            raise ValueError("sources are named in a grant's answer: give grant_seed too (SPEC.md § 19.7)")
        self.grant_seed, self.grant_lifetime, self.sources = grant_seed, grant_lifetime, sources
        if view is not None and self.hub is None:
            raise ValueError("view needs events: they are how a caller learns that what it sees changed")
        self.view = view
        self._view_floors: dict[str | None, int] = {}  # whose view changed -> the first event since (None: everyone's)
        self.pace = pace
        self.grant_public = ed25519.public_key(grant_seed) if grant_seed is not None else None
        self.sync = sync
        self.saves, self.save_limits = saves, save_limits or SaveLimits()
        self.encrypted_saves = encrypted_saves
        #: False: closed to new saves (SPEC.md § 9.1): those kept are listed, given and erased, and the handshake
        #: says `limits.saves_new`. It may be set while the server runs.
        self.saves_new = saves_new
        self.requests, self.cheat_writes = requests, cheat_writes
        #: Without a store, or with 0 days, no activity is kept: `limits.activity_days` is 0.
        self.activity = activity if activity_days else None
        self.activity_days = activity_days if activity is not None else 0
        self.messages, self.message_limits = messages, message_limits or MessageLimits()
        self._message_minute = Limiter(self.message_limits.per_minute, 60.0)
        self._message_day = Limiter(self.message_limits.per_day, 86400.0)
        self.app_backups, self.app_backup_limits = app_backups, app_backup_limits or AppBackupLimits()
        self.app_backups_mode = app_backups_mode
        self.app_backup_parts = app_backup_parts
        #: `groups_new` False: closed to devices that keep nothing yet (L-28-5). It may be set while running.
        self.groups, self.groups_new, self._groups_on = groups, groups_new, groups_on
        self._groups_lock = threading.RLock()
        if groups is not None and not groups_on:
            groups.clear()
        self.services = services or {}
        #: The telemetry of the accounts (SPEC.md § 5.10), for this server's own pages too; None without a store.
        self.telemetry = (
            TelemetryRecords(
                telemetry,
                telemetry_settings,
                devices=lambda user: {d.id for d in accounts.devices(user)},
                exists=lambda user: accounts.user(user) is not None,
                unchosen=self._unchosen,
            )
            if telemetry is not None and accounts is not None
            else None
        )
        self.ranking_titles: dict[str, Text] = {**TITLES, **(ranking_titles or {})}
        self._used: tuple[str, set[str]] = ("", set())  # the devices whose last_used is this minute already
        self._purged: dict[str, float] = {}
        self._file_of: dict[str, tuple[str, str | None, str | None, str | None]] = {}
        self._underway = Underway()
        #: Games left for a console (SPEC.md § 23), and whether they are offered: its owner may turn them off (L-23-1).
        self.pickups, self.pickup_limits, self.pickups_on = pickups, pickup_limits or PickupLimits(), True
        self._pickups_lock = threading.RLock()
        self.pages = tuple(p for p in PAGES if p in pages)
        #: Who waits for the bytes of a file (SPEC.md § 25): None, nobody does. It may be set while the server runs.
        self.queue = queue
        #: The other servers of its owner (SPEC.md § 26): None, it names none. It may be set while the server runs.
        self.companions = companions
        self.companion_limiter = Limiter(PER_HOUR, 3600.0)
        if offline is not None and (accounts is None or grant_seed is None):
            raise ValueError("a permit is a device's, signed by the grant key: give accounts and grant_seed (§ 27)")
        #: Permits, for when the server is away (SPEC.md § 27): what its owner chose, which may change while it runs.
        self.offline_settings = offline_settings or OfflineSettings()
        self.offline_mirrors, self.offline_away = offline_mirrors, offline_away
        self.permits = (
            Permits(offline, self.offline_settings, uid=uid, seed=grant_seed)
            if offline is not None and grant_seed is not None
            else None
        )
        self._messages_lock = threading.RLock()
        self.message_parts = message_parts or MessageParts.none()
        if messages is not None and self.telemetry is None:  # nothing is shared any more (L-5.9-51)
            messages.untarget()
        self._saves_lock = threading.RLock()
        self._app_backups_lock = threading.RLock()
        self._requests_lock = threading.RLock()
        self._cheats_lock = threading.RLock()
        subscribe = getattr(library, "subscribe", None)
        if callable(subscribe) and (self.hub is not None or requests is not None):
            subscribe(self._library_change)
        #: What the server's owner plans, starts and ends (SPEC.md § 4.4), while the server runs too.
        self.maintenance = maintenance or Maintenance()
        if self.hub is not None:
            self.maintenance.listen(self._announce_maintenance)
        self.pair_limiter = Limiter(30, 60.0)  # pairing requests per address, as the reference server
        self.attempts = Limiter(10, 600.0)  # wrong invitation codes per address

    @property
    def app_backup_parts(self) -> str | None:
        """How the server asks what an app's backup holds (SPEC.md § 9.5): "optional", "proposed", "required", or
        None, which takes none of it and erases what the store kept. It may be set while the server runs. Give it to
        the constructor: a server that starts without it erases too."""
        return self._app_backup_parts

    @app_backup_parts.setter
    def app_backup_parts(self, asked: str | None) -> None:
        if asked is not None and asked not in APP_BACKUP_PARTS:
            raise ValueError("app_backup_parts is None, " + ", ".join(APP_BACKUP_PARTS))
        if asked is not None and self.app_backups is None:
            raise ValueError("app_backup_parts needs app_backups, a store")
        self._app_backup_parts = asked
        if asked is None and self.app_backups is not None:
            self.app_backups.forget_parts()

    @property
    def app_backups_mode(self) -> str:
        """What the server's owner says of the apps' own backups (SPEC.md § 9.5): "off" (the family is at 0, what is
        kept stays and is given to nobody), "open", or "closed" (no new one; those kept are listed, given and
        erased). It may be set while the server runs."""
        return self._app_backups_mode

    @app_backups_mode.setter
    def app_backups_mode(self, mode: str) -> None:
        if mode not in APP_BACKUPS_MODES:
            raise ValueError("app_backups_mode is " + ", ".join(APP_BACKUPS_MODES))
        if mode != "off" and self.app_backups is None:
            raise ValueError("app_backups_mode needs app_backups, a store")
        self._app_backups_mode = mode

    @property
    def services(self) -> dict[str, str]:
        """The level of each service that the server's owner set (SPEC.md § 5.12): `app_backups` and `saves`, each
        "optional" (the default), "proposed" or "required". A level is said in `asks.services` only while the service
        is offered and takes new ones (L-5.12-1). A required one is asked at pairing alone: no paired device is held
        for it (L-5.12-10). It may be set while the server runs."""
        return dict(self._services)

    @services.setter
    def services(self, levels: Mapping[str, str]) -> None:
        stores = {"app_backups": self.app_backups, "saves": self.saves, "groups": self.groups}
        for name, level in levels.items():
            if name not in stores or level not in SERVICE_LEVELS or (name == "groups" and level == "required"):
                raise ValueError(
                    f"services maps {', '.join(stores)} to {', '.join(SERVICE_LEVELS)}, groups never required: "
                    "telemetry says its own in telemetry_settings, and messages admit no level"
                )
            if level != "optional" and stores[name] is None:
                raise ValueError(f"services: {name} is {level} and has no store")
        self._services = {name: level for name, level in levels.items() if level != "optional"}

    @property
    def groups_on(self) -> bool:
        """The owner's switch of one account's devices together (SPEC.md § 28). Turned off, everything they left is
        erased (L-28-12). It may be set while the server runs."""
        return self._groups_on

    @groups_on.setter
    def groups_on(self, on: bool) -> None:
        with self._groups_lock:
            self._groups_on = on
            if not on and self.groups is not None:
                self.groups.clear()

    def _sweep_groups(self, user: str | None = None) -> None:
        """Erases what devices without an access left (L-28-12): a token revoked, expired or signed out. For one
        account at once, or for all of them, once a minute at most."""
        if self.groups is None or self.accounts is None or (user is None and not self._due("groups")):
            return
        for name in (user,) if user is not None else tuple(self.groups.users()):
            with self._groups_lock:
                devices = {d.device for d in self.groups.documents(name)}
                live = {d.id for d in self.accounts.devices(name)}  # read last: a device just paired is there
                for left in devices - live:
                    self.groups.erase(name, device=left)

    def services_asked(self) -> tuple[list[str], list[str]]:
        """(required, proposed) as `asks.services` says them now: what the owner set, of the services that are
        offered and take new ones."""
        taking = {
            "app_backups": self.app_backups_mode == "open",
            "saves": self.saves is not None and self.saves_new,
            "groups": self.offered("groups") and self.groups_new,
        }
        said = [(n, self._services.get(n)) for n in taking if taking[n]]
        return [n for n, level in said if level == "required"], [n for n, level in said if level == "proposed"]

    def asks(self) -> JSONObject | None:
        """The handshake's `asks`, the same for every caller (L-4.2-19): what telemetry asks and the services that
        are proposed or required; None when there is neither."""
        said = dict((self.telemetry.asks() if self.telemetry is not None else None) or {})
        required, proposed = self.services_asked()
        if required or proposed:
            said["services"] = {"required": [*required], "proposed": [*proposed]}
        return said or None

    @property
    def message_parts(self) -> MessageParts:
        """What the administrators' messages may hold beyond a text (SPEC.md § 5.9), and whether views are taken. It may
        be set while the server runs: a part turned off leaves every message, those written before included (L-5.9-25),
        and turning `views` off erases every view and every agreement to give them (L-5.9-58)."""
        return self._message_parts

    @message_parts.setter
    def message_parts(self, parts: MessageParts) -> None:
        with self._messages_lock:
            self._message_parts = parts
            if self.messages is not None and not parts.views:
                self.messages.stop_views()

    # Dispatch.

    def handle(self, request: ServerRequest) -> ServerResponse:
        """The answer to `request`: never raises (a failure of the server answers 500 `internal`)."""
        if request.method == "OPTIONS" and self.cors_route(request.path):
            return self._answered(request, lambda: self.preflight(request))
        return self._answered(request, lambda: self.route(request))

    def _answered(self, request: ServerRequest, work: Callable[[], ServerResponse]) -> ServerResponse:
        try:
            response = work()
            if isinstance(response, WaitingResponse):  # not an answer yet: what every answer gets comes with it
                return dataclasses.replace(response, again=functools.partial(self._answered, request, response.again))
        except ProblemError as e:
            response = problem_response(request, e)
        except Exception as e:  # noqa: BLE001 - any failure of the server answers 500 (SPEC.md § 12)
            self.on_error(e)
            response = problem_response(request, ProblemError(500, "internal", "The server failed; try again later."))
        mark_deprecated(self.deprecated, self.base, request.path, response.headers)
        return self.with_hsts(request, self.with_cors(request, response))

    def with_hsts(self, request: ServerRequest, response: ServerResponse) -> ServerResponse:
        """`Strict-Transport-Security` (L-2-11) on an answer that went over TLS, or when the app is told it is
        served over HTTPS (`hsts=True`: behind a proxy that ends TLS); never over plain HTTP otherwise."""
        if self.hsts or request.scheme == "https":
            response.headers["Strict-Transport-Security"] = f"max-age={self.hsts_max_age}"
        return response

    # Browsers (SPEC.md § 2.5).

    def cors_route(self, path: str) -> bool:
        """Whether `path` is a route of the text: the handshake, or any below <base>."""
        return path == "/.well-known/lantern" or path.startswith(self.base + "/")

    def cors_allow(self, request: ServerRequest) -> str | None:
        """The Access-Control-Allow-Origin of this request: "*", or its Origin when the server allows it; None
        when it does not (or the request has no Origin, or is not to a route of the text)."""
        origin = (request.header("Origin") or "").strip()
        if not self.cors_origins or not origin or not self.cors_route(request.path):
            return None
        if "*" in self.cors_origins:
            return "*"
        return origin if origin in self.cors_origins else None

    def preflight(self, request: ServerRequest) -> ServerResponse:
        """A browser's preflight (SPEC.md § 2.5, L-2.5-3): 204 with what a page may send, on any route and
        without a token. An OPTIONS that is not one, or of an origin not allowed, is a method no route takes."""
        if self.cors_allow(request) is None or not request.header("Access-Control-Request-Method"):
            raise method_not_allowed(CORS_METHODS.split(", "))
        asked = [h.strip() for h in (request.header("Access-Control-Request-Headers") or "").split(",") if h.strip()]
        known = {h.lower(): h for h in CORS_HEADERS}
        allowed = [known[h.lower()] for h in asked if h.lower() in known] or list(CORS_HEADERS)
        headers = Headers(
            {
                "Access-Control-Allow-Methods": CORS_METHODS,
                "Access-Control-Allow-Headers": ", ".join(allowed),
                "Access-Control-Max-Age": str(CORS_MAX_AGE),
                "Cache-Control": "no-store",
                "Vary": "Access-Control-Request-Headers",
                "Content-Length": "0",
            }
        )
        if (request.header("Access-Control-Request-Private-Network") or "").strip().lower() == "true":
            headers["Access-Control-Allow-Private-Network"] = "true"
        return ServerResponse(204, headers)

    def with_cors(self, request: ServerRequest, response: ServerResponse) -> ServerResponse:
        """`response` with the headers of an origin the server allows (L-2.5-2), errors included: the origin
        (or *) allowed, the headers a page reads, and Vary: Origin when the answer depends on it. Never a
        credential: no Access-Control-Allow-Credentials (L-2.5-5)."""
        allow = self.cors_allow(request)
        if allow is not None:
            response.headers["Access-Control-Allow-Origin"] = allow
            if not (response.status == 204 and request.method == "OPTIONS"):
                response.headers["Access-Control-Expose-Headers"] = ", ".join(CORS_EXPOSED)
        if self.cors_origins and "*" not in self.cors_origins and self.cors_route(request.path):
            vary = response.headers.get("Vary")
            if vary is None:
                response.headers["Vary"] = "Origin"
            elif "origin" not in {v.strip().lower() for v in vary.split(",")}:
                response.headers["Vary"] = vary + ", Origin"
        return response

    def owns(self, path: str) -> bool:
        """Whether `path` is one of Lantern's: the handshake, below <base>/v1/, or the approval page."""
        return (
            path == "/.well-known/lantern"
            or path == self.base + "/v1"
            or path.startswith(self.base + "/v1/")
            or (path == self.verify_path and self.verify_path is not None)
        )

    @property
    def verify_path(self) -> str | None:
        """The approval page's path, when it is on this server and LanternApp pairs."""
        return self.verify if self.accounts is not None and self.verify.startswith("/") else None

    def approval(self, request: ServerRequest) -> ServerResponse:
        """The approval page (SPEC.md § 5.2, § 5.3): the server's own, or one that shows the code asked
        and the short fingerprint of the server's key, and approves nothing."""
        if self.pair_page is not None:
            return self.pair_page(request)
        if request.method not in ("GET", "HEAD"):
            raise method_not_allowed(["GET", "HEAD"])
        code = (request.query.get("code") or request.query.get("invitation") or "")[:64]
        page = approval_page(
            fingerprint=spki_short(self.spki) if self.spki else None,
            code=code,
            message="Sign in on this server to approve a device: an administrator approves it from an admin app.",
            action=self.verify,
        )
        return html_response(request, page)

    @staticmethod
    def _plain_query(request: ServerRequest) -> ServerRequest:
        """The query as SPEC.md § 2.4 reads it: a parameter given twice is 400, an empty value is absent.
        The target stays as sent (a signature covers it)."""
        if "?" in request.target:
            names = [k for k, _ in parse_qsl(request.target.partition("?")[2], keep_blank_values=True)]
            if len(names) != len(set(names)):
                raise bad_request("Each query parameter is given once.")
        if any(v == "" for v in request.query.values()):
            return dataclasses.replace(request, query={k: v for k, v in request.query.items() if v != ""})
        return request

    def route(self, request: ServerRequest) -> ServerResponse:
        request = self._plain_query(request)
        self.maintenance.follow()
        path = request.path
        if self.verify_path is not None and path == self.verify_path:
            return self.approval(request)
        if path in ("/.well-known/lantern", self.base + "/v1", self.base + "/v1/"):
            account = self.account(request)
            self.check_signature(request, account)
            if request.method not in ("GET", "HEAD"):
                raise method_not_allowed(["GET", "HEAD"])
            self._device_used(account)
            self._sweep_groups()
            self._sweep_pickups()  # here too: what is kept goes in time, the family off or on
            return json_response(
                request, self.handshake(account, request.languages, request.remote, self.is_plain_lan(request))
            )
        prefix = self.base + "/v1/"
        if not path.startswith(prefix):
            raise not_found("No such route on this server.")
        segments = path[len(prefix) :].split("/")
        matched = [
            (route, [s for p, s in zip(route.pattern, segments, strict=True) if p == "{}"])
            for route in ROUTES
            if len(route.pattern) == len(segments)
            and all(p == s or (p == "{}" and s) for p, s in zip(route.pattern, segments, strict=True))
        ]
        if not matched:
            raise not_found("No such route on this server.")
        # A literal segment beats a wildcard one: GET /homebrew/updates is the POST route's, not an entry named
        # "updates", so it answers 405 (SPEC.md § 2.4) rather than 404.
        literal = max(sum(p != "{}" for p in r.pattern) for r, _ in matched)
        matched = [(r, a) for r, a in matched if sum(p != "{}" for p in r.pattern) == literal]
        if not any(self.offered(self._family(r, request)) for r, _ in matched):
            raise not_found("This server does not offer it.")
        if matched[0][0].family == "icon":  # whoever reaches the server reads it, whatever token it sends (L-4.2-14)
            route, args = matched[0]
            if request.method not in route.methods:
                raise method_not_allowed(list(route.methods))
            icon: Handler = getattr(self, "h_" + route.handler)
            return icon(request, Account(state="anonymous"), args)
        # A long poll waits, and writes nothing; deleting an account waits for the others
        if any(
            self._family(r, request) == "events" or (r.handler == "admin_user" and request.method == "DELETE")
            for r, _ in matched
        ):
            return self._answer(request, matched)
        with self._underway.work():
            return self._answer(request, matched)

    def _answer(self, request: ServerRequest, matched: Sequence[tuple[Route, list[str]]]) -> ServerResponse:
        """The answer of the route of `matched` that takes the request, for the caller its token says."""
        account = self.account(request)
        self.check_signature(request, account)
        self._device_used(account)
        # A method of a family the server does not offer (writing cheat sets) is one the route does not take.
        offered = [(r, a) for r, a in matched if self.offered(self._family(r, request))]
        chosen = next(((r, a) for r, a in offered if request.method in r.methods), None)
        if chosen is None:
            raise method_not_allowed(list(dict.fromkeys(m for r, _ in offered for m in r.methods)))
        route, args = chosen
        family = self._family(route, request)
        self.allow(account, family, request.remote)
        self.hold(account, family, route.handler)
        if route.handler != "file":  # a file begun before the maintenance goes on: h_file() looks
            self.check_open(request, account, family)
        handler: Handler = getattr(self, "h_" + route.handler)
        return handler(request, account, args)

    @staticmethod
    def _family(route: Route, request: ServerRequest) -> str:
        """The family a request is of: changes with `wait` is a long poll of events (SPEC.md § 18.3)."""
        if route.handler == "changes" and "wait" in request.query:
            return "events"
        return route.family

    # Who calls, and what they may do (SPEC.md § 4.2, § 5.1).

    def account(self, request: ServerRequest) -> Account:
        header = request.header("Authorization")
        if not header:
            return Account(scopes=self.anonymous_scopes if self.public else frozenset(), state="anonymous")
        scheme, _, value = header.strip().partition(" ")
        if scheme.lower() != "bearer" or not value.strip():
            raise unauthorized("Send a token: Authorization: Bearer <token>.")
        planned = self.maintenance.planned
        if planned is not None and not planned.accounts and (said := self.maintenance.document()) and said["active"]:
            # Nobody can say what the token is worth: never 401 (L-4.4-5)
            raise self._in_maintenance({"active": True, "retry": said["retry"]})
        if self.accounts is not None:
            account = self.account_of(value.strip())
        else:
            account = self.authenticate(request) if self.authenticate is not None else None
        if account is None:
            raise unauthorized("Unknown, revoked or expired token.", invalid_token=True)
        return account

    def account_of(self, token: str) -> Account | None:
        """The caller of a token the server issued: its device's scopes, cut back to its account's."""
        assert self.accounts is not None
        device = self.accounts.device_of(token)
        user = self.accounts.user(device.user) if device is not None else None
        if device is None or user is None:
            return None
        suspension = None
        if user.frozen:
            suspension = dataclasses.replace(user.suspension or Suspension(), of="account")
        elif device.frozen:
            suspension = dataclasses.replace(device.suspension or Suspension(), of="device")
        return Account(
            scopes=frozenset(s for s in device.scopes if s in user.scopes),
            state="active" if suspension is None else "frozen",
            suspension=suspension,
            name=user.name,
            key=device.key,
            rating_cap=ratings.stricter(device.rating_cap, user.rating_cap),
            device=device.id,
            device_name=device.device,
            paired=device.created,
        )

    # Maintenance (SPEC.md § 4.4).

    def _announce_maintenance(self, active: bool, spread: int) -> None:
        if self.hub is not None:  # straight to the hub: it is no account's, and waits for none
            self.hub.emit("maintenance", {"schema": SCHEMA, "active": active, "spread": spread}, self._token_at)

    def maintenance_for(self, account: Account, languages: Sequence[str] = ()) -> tuple[JSONObject | None, str | None]:
        """The handshake's `maintenance` as this caller reads it (None: nothing to say), and its text's language. To who
        is offered nothing beyond pairing, only that one is under way (L-4.4-6)."""
        planned, doc = self.maintenance.planned, self.maintenance.document()
        if planned is None or doc is None:
            return None, None
        offered = [f for f, v in self.features(account).items() if v]
        if not set(offered) - {"pairing", "signatures"}:
            return ({"active": True, "retry": doc["retry"]} if doc["active"] else None), None
        language = None
        if planned.text:
            language = language_of(planned.text, languages, self.language)
            doc["text"] = in_language(planned.text, language)
        if doc["active"]:
            everything = planned.admin and "admin" in account.scopes
            doc["open"] = [f for f in offered if everything or f in planned.open]
        return doc, language

    @staticmethod
    def _in_maintenance(doc: JSONObject, language: str | None = None) -> ProblemError:
        text = doc.get("text")
        return ProblemError(
            503,
            "maintenance",
            text if isinstance(text, str) else "This server is in maintenance; try again later.",
            title="Maintenance",
            headers={"Retry-After": str(doc["retry"])},
            language=language,
            members={"maintenance": doc},
        )

    def closes(self, account: Account, family: str) -> bool:
        """Whether a maintenance under way closes `family` to this caller."""
        planned = self.maintenance.planned
        if planned is None or not self.maintenance.active or (planned.admin and "admin" in account.scopes):
            return False
        return ("account" if family == "sign_out" else family.split(".", maxsplit=1)[0]) not in planned.open

    def check_open(
        self, request: ServerRequest, account: Account, family: str, *, file: str | None = None, length: int = 0
    ) -> None:
        """Raises the 503 of a maintenance that closes `family` to this caller (L-4.4-3). LanternApp does it for its own
        routes; a host does it for those it adds, once the caller is known and allowed. `file`: the id of a file of
        which `length` bytes are about to be sent, which goes on when it was begun before (L-4.4-10)."""
        if file is not None:
            caller = self._stream_key(request)
            if not self.maintenance.active:
                if length:
                    self.maintenance.reads(caller, file, length)
                return
            if self.maintenance.begun(caller, file):
                return
        if self.closes(account, family):
            doc, language = self.maintenance_for(account, request.languages)
            if doc is not None and doc["active"]:  # it may have just ended
                raise self._in_maintenance(doc, language)

    # Signed requests (SPEC.md § 5.4).

    def signature_problem(
        self, request: ServerRequest, code: str, detail: str, with_token: bool, key_id: str | None
    ) -> ProblemError:
        titles = {
            "signature_required": "Signature required",
            "signature_invalid": "Signature invalid",
            "signature_expired": "Signature expired",
            "signature_replayed": "Signature replayed",
        }
        challenge = 'Bearer realm="lantern"' + (', error="invalid_token"' if with_token else "")
        headers = {
            "WWW-Authenticate": challenge,
            "Accept-Signature": sig.accept_signature(with_token, bool(request.body), key_id),
        }
        return ProblemError(401, code, detail, title=titles[code], headers=headers)

    def verify_signature(self, request: ServerRequest, public: bytes, *, with_token: bool) -> None:
        """Checks the request's signature by `public`, or raises its 401; then its body against its
        Content-Digest (422 `digest_mismatch`)."""
        try:
            uri = request.target_uri(self.scheme)
        except ValueError:
            raise bad_request("No Host this server can read.") from None
        try:
            sig.verify_request(
                request.method,
                uri,
                request.headers,
                public,
                with_token=with_token,
                with_body=bool(request.body),
                nonces=self.nonces,
                skew=self.skew,
                group=sig.address_group(request.remote) if request.remote else None,
            )
        except sig.Refused as e:
            raise self.signature_problem(request, e.code, e.detail, with_token, sig.keyid(public)) from None
        except sig.NonceCacheFull:
            raise slow_down(1, "Too many signed requests are being tracked; try again in a moment.") from None
        if request.body:
            check_content_digest(request)

    def is_plain_lan(self, request: ServerRequest) -> bool:
        """Whether `request` came in plain HTTP on a local network (SPEC.md § 2.6): its tokens are then bound to a
        device key, whatever `bound_only` says (L-2.6-19, L-2.6-20). Never, unless the server overrides it: one that
        serves such requests also answers 403 `https_required` while its owner has not turned that on, or to an address
        that is not a local network address (L-2.6-16 to L-2.6-18), and takes no password there (L-2.6-21)."""
        return False

    def binds(self, request: ServerRequest) -> bool:
        """Whether this request takes tokens bound to a device key alone."""
        return self.bound_only or self.is_plain_lan(request)

    def check_signature(self, request: ServerRequest, account: Account) -> None:
        if account.key is not None:
            self.verify_signature(request, account.key, with_token=True)
        elif self.binds(request) and account.state != "anonymous":
            raise self.signature_problem(
                request,
                "signature_required",
                "This server takes only tokens bound to a device key: pair this device again, with a key.",
                True,
                None,
            )

    def serves_files(self) -> bool:
        """Whether a family that names files is offered: the library, or homebrew, whose packages are served by a
        server with no library too (L-6-4), with their line, their grants and their permits."""
        return bool({"library", "homebrew"} & self.library.families)

    def offered(self, family: str) -> bool:
        if family in ("pairing", "signatures"):
            return self.accounts is not None
        if family in ("admin", "account", "account.read", "sign_out"):
            return self.accounts is not None
        if family in ("messages", "admin.messages"):
            return self.messages is not None
        if family in ("messages.image", "admin.messages.image"):
            return self.messages is not None and self.message_parts.image > 0
        if family == "app_backups":  # until the server's owner turns it on, nothing (L-9.5-1)
            return self.app_backups is not None and self.app_backups_mode != "off"
        if family == "telemetry":  # off, at 0 only once nothing is kept (L-5.10-5)
            return self.telemetry is not None and self.telemetry.offered()
        if family == "pickups":
            return self.pickups is not None and self.pickups_on and "library" in self.library.families
        if family == "groups":  # its documents are sealed from the save key (L-28-2)
            return self.groups is not None and self.groups_on and self.offered("encrypted_saves")
        if family == "queue":
            return self.queue is not None and self.serves_files()
        if family == "companions":
            return self.companions is not None
        if family == "offline":
            return self.permits is not None and self.offline_settings.on and self.offered("peers")
        if family == "files":
            return self.serves_files()
        if family == "icon":
            return self.about is not None and self.about.icon is not None
        if family == "changes":
            return "library" in self.library.families and self.library.journal() is not None
        if family == "events":
            return self.hub is not None
        if family == "peers":
            return self.grant_seed is not None and self.serves_files()
        if family in ("sync", "sync.write"):
            return self.sync is not None
        if family == "saves":
            return self.saves is not None
        if family == "encrypted_saves":
            return self.saves is not None and self.encrypted_saves
        if family == "requests":
            return self.requests is not None
        if family == "sections":
            return self.curates() or self.ranks()
        if family == "cheats.write":
            return "cheats" in self.library.families and self.cheat_writes and isinstance(self.library, CheatWriter)
        return family in self.library.families

    def companions_of(self, account: Account, address: str | None = None) -> list[Companion]:
        """The companions told to this caller at `address` (SPEC.md § 26.1): to a token bound to a key, of an active
        account that reads the library, and to nobody else (L-26-3)."""
        if self.companions is None or account.device is None or not account.bound or account.state != "active":
            return []
        if "library" not in account.scopes:
            return []
        return named(self.companions, self.uid, self.owner(account), account.device, address)

    def agreement_required(self, detail: str) -> ProblemError:
        """The `403` of a pairing without what the server requires, and of a device that no longer meets it, with
        `asks` as the handshake gives it (L-5.10-73, L-5.10-75)."""
        asks = self.asks()
        return ProblemError(
            403,
            "agreement_required",
            detail + " An app that does not ask for it is older than this server: update it.",
            title="Agreement required",
            members={"asks": asks or {}},
        )

    def held(self, account: Account) -> bool:
        """Whether the caller's device is held to what the server requires (L-5.10-75): it no longer meets it,
        and is past what L-5.10-77, L-5.10-82 and L-5.10-83 give it."""
        if self.telemetry is None or account.device is None or account.name is None:
            return False
        paired = parse_time(account.paired)
        if paired is None or not self.telemetry.settings.required:
            return False
        return self.telemetry.holds(account.name, account.device, paired, "account" in account.scopes)

    def hold(self, account: Account, family: str, handler: str) -> None:
        """Raises the `403` of a held device, for every route but the handshake's, the account's (SPEC.md § 5.8)
        and telemetry's: there its user sees what the server has, agrees again, erases it or signs out."""
        if family in ("pairing", "telemetry", "account", "account.read", "sign_out") or handler.startswith("account"):
            return
        if self.held(account):
            raise self.agreement_required("This device no longer shares what this server requires.")

    def held_devices(self, user: str | None = None) -> list[Device]:
        """The devices, of an account or of every one, that the server holds now: for its own pages."""
        if self.accounts is None or self.telemetry is None or not self.telemetry.settings.required:
            return []
        found = []
        for device in self.accounts.devices(user):
            paired, owner = parse_time(device.created), self.accounts.user(device.user)
            scopes = set(device.scopes) & set(owner.scopes) if owner is not None else set()
            if paired is not None and self.telemetry.holds(device.user, device.id, paired, "account" in scopes):
                found.append(device)
        return found

    def allow(self, account: Account, family: str, address: str | None = None) -> None:
        if not self.offered(family):
            raise not_found("This server does not offer it.")
        if family == "pairing":  # whoever reaches the server may ask to pair (SPEC.md § 4.2, § 5.2)
            return
        if account.state == "anonymous" and (not self.public or family in ACCOUNT_FAMILIES):
            raise unauthorized("This server asks for a token.")
        if family == "sections" and account.state == "anonymous" and not self.curates():
            raise unauthorized("The rankings are for the accounts.")  # even where the library is public (L-5.10-55)
        if family == "sign_out":  # a frozen account's device too (L-5.8-7)
            return
        if account.state == "frozen" and not self._kept_open(account, family):
            raise self._frozen(account)
        if family == "events":  # SPEC.md § 18: offered to whoever may read one kind of event
            if not set(EVENT_SCOPES.values()) & account.scopes:
                raise ProblemError(403, "forbidden", "This account may read no event.")
            return
        if family == "account":  # whatever the token's scopes (SPEC.md § 5.8)
            return
        if family == "messages.image":  # who may see a message with it (L-5.9-37)
            if not {"messages", "admin"} & account.scopes:
                raise ProblemError(403, "forbidden", "This account lacks the scope messages.")
            return
        if SCOPE_OF[family] not in account.scopes:
            raise ProblemError(403, "forbidden", f"This account lacks the scope {SCOPE_OF[family]}.")
        if family == "pickups" and "library" not in account.scopes:  # a game to leave is one it reads (§ 23)
            raise ProblemError(403, "forbidden", "This account lacks the scope library.")
        if family == "offline" and (not account.bound or account.device is None):  # L-27-1, L-27.1-2
            raise ProblemError(403, "forbidden", "A permit is for a device whose token is bound to its key.")
        if family == "groups" and (not account.bound or account.device is None):  # L-28-2
            raise ProblemError(403, "forbidden", "A group is for a device whose token is bound to its key.")
        if family == "companions" and not self.companions_of(account, address):  # no list, rather than an empty one
            raise not_found("This server does not offer it.")

    @staticmethod
    def _kept_open(account: Account, family: str) -> bool:
        """Whether a suspended access keeps this: its own messages, unless its operator closed them (L-5.11-8), and
        nothing else (L-5.11-9)."""
        if family not in ("messages", "messages.image") or "messages" not in account.scopes:
            return False
        return account.suspension is None or account.suspension.messages

    @staticmethod
    def _frozen(account: Account) -> ProblemError:
        """What a suspended access is answered: the operator's own words when they wrote some (L-5.11-7)."""
        said = account.suspension
        if said is None or said.reason is None:
            return ProblemError(403, "account_frozen", "This account may do nothing for now.", title="Account frozen")
        return ProblemError(403, "account_frozen", said.reason, title="Account frozen", language=said.language or "")

    def features(self, account: Account, address: str | None = None) -> dict[str, int]:
        out = {}
        for family in FAMILIES:
            try:
                if family not in SCOPE_OF and family not in ("events", "account"):
                    raise not_found()
                self.allow(account, family, address)
                out[family] = SCHEMA
            except ProblemError:
                out[family] = 0
        # The same for every caller (SPEC.md § 4.2): whoever reaches the server may pair, with a key.
        out["pairing"] = out["signatures"] = SCHEMA if self.accounts is not None else 0
        return out

    def platforms(self) -> list[str]:
        """The platforms the server has something for (SPEC.md § 4.2)."""
        if self.fixed_platforms is not None:
            return sorted(set(self.fixed_platforms))
        found: set[str] = set()
        lib = self.library
        if "library" in lib.families:
            found |= {a.platform for a in lib.apps()}
        if "titles" in lib.families:
            found |= {t.platform for t in lib.titles(())}
        if "homebrew" in lib.families:
            found |= {h.platform for h in lib.homebrew(())}
        if "cheats" in lib.families:
            found |= {c.platform for c in lib.cheats()}
        return sorted(p for p in found if served(p))

    def handshake(
        self, account: Account, languages: Sequence[str] = (), address: str | None = None, bound: bool = False
    ) -> JSONObject:
        """The handshake document (SPEC.md § 4.2) for `account`, its texts in the best of `languages` they have.
        `address`, the caller's: a companion of a private network is named only there (L-26.1-5). `bound`: this caller
        gets no bearer-only token, though `bound_only` is off (§ 2.6)."""
        scopes: list[JSONValue] = [*sorted(account.scopes)]
        acc: JSONObject = {"state": account.state, "scopes": scopes}
        if account.name:
            acc["name"] = account.name
        if account.state != "anonymous":
            acc["bound"] = account.bound
        if account.rating_cap is not None:
            acc["rating_cap"] = account.rating_cap.to_json()
        if account.state == "frozen" and account.suspension is not None:  # to who it suspends alone (L-5.11-1)
            acc["suspension"] = suspension_doc(account.suspension)
        doc: JSONObject = {"schema": SCHEMA, "uid": self.uid, "name": self.name}
        if self.software:
            doc["software"] = {"name": self.software[0], "version": self.software[1]}
        platforms: list[JSONValue] = list(self.platforms())
        doc.update({"base": self.base, "versions": [1], "platforms": platforms})
        text = self.motd or (self.about.text if self.about is not None else None)
        language = language_of(text, languages, self.language) if text else self.language
        if self.motd:
            doc["motd"] = in_language(self.motd, language)
        if text:  # one language for both (SPEC.md § 4.2)
            doc["language"] = language
        if self.about is not None:
            doc["about"] = self.about.document(
                f"{self.base}/v1/server/icon/{self.about.icon_name()}", language
            ).to_json()
        maintenance, spoken = self.maintenance_for(account, [language] if text else languages)
        if maintenance is not None:
            doc["maintenance"] = maintenance
            if spoken is not None:
                doc["language"] = spoken
        features: JSONObject = dict(self.features(account, address))
        doc.update({"account": acc, "features": features})
        if features["signatures"]:
            doc["auth"] = {"bearer_only": not (self.bound_only or bound), "skew": self.skew}
        if self.grant_public is not None and self.offered("peers"):  # the same for every caller (L-19.3-3)
            doc["peers"] = {"key": base64.b64encode(self.grant_public).decode(), "grant_lifetime": self.grant_lifetime}
        limits: JSONObject = {"page_size": self.page_limit}
        if self.hub is not None:
            limits.update(heartbeat=self.heartbeat, event_streams=self.event_streams, wait=self.wait_limit)
        if self.sync is not None:
            limits["sync_items"] = self.sync.limit
        if self.saves is not None:
            limits.update(
                save_body=self.save_limits.body,
                save_size=self.save_limits.size,
                saves_kept_per_title=self.save_limits.kept,
                saves_total_size=self.save_limits.total,
            )
            if isinstance(self.saves, LineageSaveStore):
                limits["save_lineage"] = True
        if self.saves is not None and not self.saves_new and self._may(account, "saves"):
            limits["saves_new"] = False  # closed to new ones (§ 9.1)
        if self.accounts is not None:
            limits["activity_days"] = self.activity_days  # the same for every caller (L-5.8-12)
        if self.messages is not None and (self._may(account, "messages") or self._may(account, "admin")):
            m = self.message_limits
            limits.update(
                message_size=m.size,
                messages_per_minute=m.per_minute,
                messages_per_day=m.per_day,
                messages_kept=m.kept,
                message_days=m.days,
                **self.message_parts.limits(),
            )
        if self._may(account, "app_backups"):
            limits.update(app_backup_size=self.app_backup_limits.size, app_backups_kept=self.app_backup_limits.kept)
            if self.app_backups_mode == "closed":
                limits["app_backups_new"] = False
            if self.app_backup_parts is not None:
                limits["app_backup_parts"] = self.app_backup_parts
        if self.telemetry is not None and features["telemetry"]:
            limits.update(self.telemetry.limits())
            doc["telemetry"] = self.telemetry.announce()
        asks = self.asks() if self.desk is not None else None
        if asks is not None:  # the same for every caller, before any token (L-4.2-19)
            doc["asks"] = asks
        if features["groups"] and not self.groups_new:
            limits["groups_new"] = False  # closed to new ones (§ 28)
        if features["pickups"]:
            limits.update(self.pickup_limits.document())
        doc["limits"] = limits
        if features["offline"]:
            doc["offline"] = {"lifetime": self.offline_settings.lifetime, "peers": self.offline_settings.peers}
        if self.pages:  # the same for every caller (L-4.2-18)
            doc["pages"] = [*self.pages]
        return doc

    # What an account's devices did (SPEC.md § 5.8).

    def _device_used(self, account: Account) -> None:
        """Notes when the device's token last came, to the minute (L-5.8-4): written once a minute at most."""
        if self.accounts is None or account.device is None:
            return
        minute = utc()[:17] + "00Z"
        if self._used[0] != minute:
            self._used = (minute, set())
        if account.device not in self._used[1]:
            self._used[1].add(account.device)
            self.accounts.used(account.device, minute)

    def _due(self, what: str, now: bool = False) -> bool:
        """Whether to erase what is old in `what`: once a minute at most, unless asked `now`."""
        at = time.monotonic()
        if not now and at - self._purged.get(what, float("-inf")) < 60:
            return False
        self._purged[what] = at
        return True

    @staticmethod
    def _ago(seconds: float) -> str:
        return utc(datetime.now(UTC) - timedelta(seconds=seconds))

    def note_activity(
        self,
        user: str,
        device_id: str,
        device: str,
        kind: str,
        *,
        platform: str | None = None,
        title_id: str | None = None,
        homebrew: str | None = None,
        name: str | None = None,
    ) -> None:
        """Keeps an item of an account's activity; a download already noted within a day for this device and title
        is the same one, however many requests it takes (L-5.8-11)."""
        if self.activity is None:
            return
        with self._underway.work():
            if not self._remains(user):
                return
            self.activity_of(user)
            item = StoredActivity(
                id=new_activity_id(),
                user=user,
                kind=kind,
                time=utc(),
                device=device,
                device_id=device_id,
                platform=platform,
                title_id=title_id,
                homebrew=homebrew,
                name=name,
            )
            self.activity.add(item, self._ago(86400))

    def _remains(self, user: str) -> bool:
        """Whether something may still be kept for `user`: not for an account deleted meanwhile (L-5.7-7)."""
        return self.accounts is None or user.startswith("device:") or self.accounts.user(user) is not None

    def _note(self, account: Account, kind: str, platform: str, *, title_id: str) -> None:
        if self.activity is not None and account.device is not None:
            view = self.view_of(account)
            named = view is None or view.title(platform, title_id)
            self.note_activity(
                self.owner(account),
                account.device,
                account.device_name or "?",
                kind,
                platform=platform,
                title_id=title_id,
                name=self.title_name(platform, title_id) if named else None,
            )

    def activity_of(self, user: str) -> Sequence[StoredActivity]:
        """An account's activity, the newest first; what is older than `activity_days` is erased (L-5.8-12)."""
        if self.activity is None:
            return []
        since = self._ago(self.activity_days * 86400)
        if self._due("activity"):
            self.activity.purge(since)
        return self.activity.activity(user, since)

    # The rankings (SPEC.md § 5.10, § 6.5).

    def curates(self) -> bool:
        """Whether the library has shelves of its own: never on a server with no library (L-6-1)."""
        return {"library", "sections"} <= self.library.families and isinstance(self.library, SectionSource)

    def ranks(self) -> bool:
        """Whether this server ranks its games: the use `rankings` of its telemetry."""
        return (
            self.telemetry is not None
            and "rankings" in self.telemetry.settings.uses
            and "library" in self.library.families
        )

    def rankings(self) -> Rankings | None:
        """The rankings of the week, whole, for this server's own pages: a caller gets of each what it may see. None
        without the use `rankings`. The first call of a week counts them: make one each Monday (UTC), or the activity,
        kept for `activity_days`, may no longer hold the four weeks that `most-downloaded` needs."""
        return self._ranked()[0]

    def _ranked(self) -> tuple[Rankings | None, dict[Game, App]]:
        """The rankings, and the app that stands for each game: its newest base."""
        if self.telemetry is None or not self.ranks():
            return None, {}
        bases: dict[Game, App] = {}
        for a in self.library.apps():
            game = (a.platform, a.title_id)
            if a.type == "base" and (game not in bases or a.version_code > bases[game].version_code):
                bases[game] = a
        names = {g: a.name or g[1] for g, a in bases.items()}
        if "titles" in self.library.families:
            names.update({g: t.name for t in self.library.titles(()) if (g := (t.platform, t.title_id)) in bases})
        found = self.telemetry.rankings(names, self._downloads)
        if found is not None and self.activity is None:  # turned off since they were counted
            found = dataclasses.replace(found, kinds={k: v for k, v in found.kinds.items() if k != "most-downloaded"})
        return found, bases

    def _downloads(self, first: date, users: Collection[str]) -> list[Download] | None:
        """What these accounts downloaded since that day; None when the activity does not go back that far."""
        assert self.telemetry is not None
        start = datetime(first.year, first.month, first.day, tzinfo=UTC)
        if self.activity is None or self.telemetry.now() - start > timedelta(days=self.activity_days):
            return None
        since = utc(start - timedelta(seconds=1))
        return [
            Download(user, i.device_id, i.time[:10], i.platform, i.title_id)
            for user in users
            for i in self.activity.activity(user, since)
            if i.kind == "download" and i.platform is not None and i.title_id is not None
        ]

    def ranking_sections(self, account: Account, platform: str | None, languages: Sequence[str]) -> list[Section]:
        """The rankings as this caller gets them (L-6.5-3): none without an account (L-5.10-55), nor of fewer than 3
        games it may see."""
        if account.state == "anonymous":
            return []
        found, bases = self._ranked()
        hide, unseen, out = self.hides(account), self.hides_app(account), []
        for kind, games in found.kinds.items() if found is not None else ():
            there = [g for g in games if g in bases and platform in (None, g[0])]
            seen = [g for g in there if not hide(*g) and not unseen(bases[g])][:MOST_APPS]
            if found is None or len(seen) < FEWEST_APPS:
                continue
            title = self.ranking_titles[kind]
            first, last = found.period
            out.append(
                Section(
                    id=f"ranking-{kind}",
                    title=in_language(title, language_of(title, languages, self.language)),
                    apps=[bases[g].id for g in seen],
                    kind=kind,
                    period=SectionsSectionsPeriod(first_week=first, last_week=last)
                    if kind != "most-installed"
                    else None,
                    calculated=found.calculated,
                )
            )
        return out

    def _device_paired(self, device: Device) -> None:
        self.note_activity(device.user, device.id, device.device, "signed_in")

    def revoke_device(self, device_id: str) -> bool:
        """Revokes a device's token, at once: its next request gets 401 and its streams end (L-5.8-6); the telemetry it
        sent last goes with it (L-5.10-33), as does what was left for it (L-23.1-6). Notes it in its account's activity.
        For a server's own pages too; False when there is no such device."""
        assert self.accounts is not None
        device = next((d for d in self.accounts.devices() if d.id == device_id), None)
        if not self.accounts.revoke(device_id):
            return False
        if device is not None:
            self.note_activity(device.user, device.id, device.device, "signed_out")
            if self.telemetry is not None:
                self.telemetry.device_gone(device.user, device.id)
            self._settle_pickups(device.user)
            if self.groups is not None:
                with self._groups_lock:
                    self.groups.erase(device.user, device=device.id)
        if self.hub is not None:
            self.hub.wake()
        return True

    def title_name(self, platform: str, title_id: str) -> str | None:
        """A title's name, from the library's titles, else its apps."""
        if "titles" in self.library.families:
            for t in self.library.titles(()):
                if (t.platform, t.title_id) == (platform, title_id):
                    return t.name
        if "library" in self.library.families:
            for a in self.library.apps():
                if (a.platform, a.title_id) == (platform, title_id) and a.name:
                    return a.name
        return None

    def homebrew_named(self, platform: str, homebrew_id: str) -> Homebrew | None:
        if "homebrew" not in self.library.families:
            return None
        return next((e for e in self.library.homebrew(()) if (e.platform, e.id) == (platform, homebrew_id)), None)

    def _note_download(self, account: Account, file_id: str) -> None:
        """A device read a file of an app or of a homebrew: what it is is looked up once per file, whose id never
        names another."""
        if self.activity is None or account.device is None:
            return
        what = self._file_of.get(file_id)
        if what is None:
            what = self._what_is(file_id)
            if what is None:
                return
            if len(self._file_of) >= 1024:
                self._file_of.clear()
            self._file_of[file_id] = what
        platform, title_id, homebrew, name = what
        self.note_activity(
            self.owner(account),
            account.device,
            account.device_name or "?",
            "download",
            platform=platform,
            title_id=title_id,
            homebrew=homebrew,
            name=name,
        )

    def _what_is(self, file_id: str) -> tuple[str, str | None, str | None, str | None] | None:
        """(platform, title id, homebrew id, name) of the app or the homebrew a file is of."""
        tail = "/files/" + file_id
        for a in self.library.apps():
            if a.file.endswith(tail):
                return a.platform, a.title_id, None, self.title_name(a.platform, a.title_id)
        if "homebrew" in self.library.families:
            for e in self.library.homebrew(()):
                if any(p.file.endswith(tail) for p in packages_of(e)):
                    return e.platform, None, e.id, e.name
        return None

    # Messages (SPEC.md § 5.9), as the other families count them.

    def _message_store(self) -> MessageStore:
        assert self.messages is not None
        return self.messages

    def _purge_messages(self, now: bool = False) -> None:
        """Erases what is older than `message_days` or past its `expires` (L-5.9-19)."""
        if self._due("messages", now):
            self._message_store().purge(self._ago(self.message_limits.days * 86400), utc())
            self._sweep_message_images()

    def _unchosen(self, entry: StoredTelemetry) -> None:
        """A console may be chosen no more: the messages that were for it say so no longer (L-5.9-51). Called under the
        telemetry's lock, which is therefore always taken before the messages'."""
        if self.messages is not None:
            with self._messages_lock:
                self.messages.untarget(entry.user, entry.console, entry.homebrew)

    def _sweep_message_images(self) -> None:
        """Erases the images whose last message is gone, and those no message named within a day (L-5.9-36)."""
        self._message_store().sweep_images(self._ago(86400))

    def _live(self, found: Iterable[StoredMessage]) -> list[StoredMessage]:
        """Those not yet to be erased: none is shown past its time, whenever it is erased."""
        until, now = self._ago(self.message_limits.days * 86400), utc()
        return [m for m in found if m.created > until and (m.expires is None or m.expires > now)]

    def messages_of(self, user: str) -> list[StoredMessage]:
        """What an account sees, the oldest first."""
        with self._messages_lock:
            self._purge_messages()
            return self._live(self._message_store().view(user))

    def every_message(self, user: str | None = None) -> list[StoredMessage]:
        """What the administrators see, the oldest first: every conversation and the announcements, or one account's
        conversation. For a server's own pages too."""
        with self._messages_lock:
            self._purge_messages()
            return self._live(self._message_store().every(user))

    def message_counts(self, user: str) -> tuple[int, int]:
        """(the messages an account sees, those of the server it has not read)."""
        total, unread, _ = self._message_totals(user)
        return total, unread

    def _message_totals(self, user: str) -> tuple[int, int, int | None]:
        """message_counts(), then those of the level `quiet` among the unread ones: None on a server without it."""
        with self._messages_lock:
            seen, read = self.messages_of(user), self._message_store().read_up_to(user)
        unread = [m for m in seen if m.sender == "server" and m.seq > read]
        quiet = sum(m.level == "quiet" for m in unread) if self.message_parts.quiet else None
        return len(seen), len(unread), quiet

    # Games left for a console (SPEC.md § 23), as the other families erase them.

    def _pickup_store(self) -> PickupStore:
        assert self.pickups is not None
        return self.pickups

    @staticmethod
    def _pickup_news(p: StoredPickup, *, deleted: bool = False) -> NewEvent:
        """The event `pickup` (L-23.3-8), for the account's devices: those of its platform when they name one."""
        data: JSONObject = {
            "schema": SCHEMA,
            "id": p.id,
            "console": p.console,
            "platform": p.platform,
            "title_id": p.title_id,
        }
        data.update({"deleted": True} if deleted else {"state": p.state})
        return NewEvent("pickup", data, EVENT_SCOPES["pickup"], p.user, p.platform, p.title_id)

    def _settle_pickups(self, user: str) -> None:
        """What time and the devices gone change for an account: what was left for a device revoked, expired or signed
        out is erased (L-23.1-6), an open pickup expires `days` after its last change, a final one is erased then
        (L-23.3-5)."""
        if self.pickups is None or self.accounts is None:
            return
        store, until, now = self.pickups, self._ago(self.pickup_limits.days * 86400), utc()
        with self._pickups_lock:
            said, kept = store.consoles(user), store.pickups(user)
            live = {d.id for d in self.accounts.devices(user)}  # read last: a device just paired is there
            for c in said:
                if c.device not in live:
                    store.drop_console(user, c.device)
            gone = [p for p in kept if p.console not in live]
            old = [p for p in kept if p.console in live and p.updated <= until]
            expired = [dataclasses.replace(p, state="expired", updated=now) for p in old if p.open]
            if erased := {p.id for p in (*gone, *old)} - {p.id for p in expired}:
                store.remove(user, erased)
            if expired:
                store.update(expired)
        news = [self._pickup_news(p, deleted=True) for p in gone] + [self._pickup_news(p) for p in expired]
        if news:
            self.emit_all(news)

    def _sweep_pickups(self) -> None:
        """The same for every account, once a minute at most, and what their requests were answered."""
        if self.pickups is None or not self._due("pickups"):
            return
        until = self._ago(self.pickup_limits.days * 86400)
        for user in self.pickups.users():
            self._settle_pickups(user)
            with self._pickups_lock:
                self.pickups.forget_sent(user, until)

    # What a caller sees: its rating cap (SPEC.md § 5.6), and its view (lantern.server.views).

    def view_of(self, account: Account) -> View | None:
        """What this caller sees of the library; None: all there is, within its rating cap."""
        return self.view(account) if self.view is not None else None

    def hides(self, account: Account) -> Callable[[str, str], bool]:
        """Whether the title (platform, title_id), its sheet and its cheat sets are hidden from the caller."""
        capped, view = self.caps(account), self.view_of(account)
        if view is None:
            return capped
        return lambda platform, title_id: not view.title(platform, title_id) or capped(platform, title_id)

    def hides_app(self, account: Account) -> Callable[[App], bool]:
        """Whether an app is hidden from the caller."""
        capped, view = self.caps(account), self.view_of(account)
        return lambda a: (view is not None and not view.app(a)) or capped(a.platform, a.title_id)

    def hides_homebrew(self, account: Account) -> Callable[[Homebrew], bool]:
        """Whether a homebrew is hidden from the caller."""
        cap, view = account.rating_cap, self.view_of(account)
        return lambda e: (view is not None and not view.homebrew(e)) or ratings.hidden(e.ratings, cap)

    def view_changed(self, users: Iterable[str] | None = None) -> None:
        """What these accounts see is not what it was (None: every account's): their clients read the library again.
        Call it once `view` answers as it does from now on, in each process of the server."""
        if self.hub is None:
            return
        whose: list[str | None] = [None] if users is None else [*dict.fromkeys(users)]
        if not whose:
            return
        first = self.hub.seq + 1  # before the event: a client that it wakes finds its token too old
        for user in whose:
            self._view_floors[user] = first
        changes = [LibraryChange("apps", p) for p in self.platforms()]
        news = [NewEvent("library", {"schema": SCHEMA}, "library", user, changes=changes) for user in whose]
        self.hub.emit_all(news, self._token_at)

    def _check_view(self, account: Account, kind: str, since: str) -> None:
        """410 for a token given before what its caller sees changed."""
        if not self._view_floors or self.hub is None:
            return
        floor = max(self._view_floors.get(None, 0), self._view_floors.get(self.owner(account), 0))
        seen = self.since.events(kind, since)
        if floor and (seen is None or seen[0] != self.hub.epoch or seen[1] < floor):
            raise gone("What this caller sees changed: read them all again.")

    def caps(self, account: Account) -> Callable[[str, str], bool]:
        """Whether the caller's rating cap hides the title (platform, title_id), whatever its view."""
        cap = account.rating_cap
        if cap is None:
            return lambda platform, title_id: False
        rated: dict[tuple[str, str], list[Rating]] = {}
        if "titles" in self.library.families:
            rated = {(t.platform, t.title_id): list(t.ratings or ()) for t in self.library.titles(())}
        return lambda platform, title_id: ratings.hidden(rated.get((platform, title_id), []), cap)

    def file_hidden(self, account: Account, file_id: str) -> bool:
        """Whether the file is a hidden app's or a hidden homebrew's (SPEC.md § 5.6)."""
        if account.rating_cap is None and self.view_of(account) is None:
            return False
        hide, hide_homebrew = self.hides_app(account), self.hides_homebrew(account)
        tail = "/files/" + file_id
        for a in self.library.apps():
            if a.file.endswith(tail) and hide(a):
                return True
        if "homebrew" in self.library.families:
            for e in self.library.homebrew(()):
                files = [p.file for p in packages_of(e)]
                if any(f.endswith(tail) for f in files) and hide_homebrew(e):
                    return True
        return False

    # Library (SPEC.md § 6).

    def _size(self, request: ServerRequest) -> int:
        return page_size(request.query.get("page_size"), self.default_page_size, self.page_limit)

    def app_key(self, sort: str, releases: dict[tuple[str, str], int]) -> Callable[[App], SortKey]:
        if sort == "added":
            return lambda a: (-(_epoch(a.added) or 0), a.id)
        if sort == "release":

            def release(a: App) -> SortKey:
                day = releases.get((a.platform, a.title_id))
                return (0, -day, a.id) if day is not None else (1, 0, a.id)

            return release
        return lambda a: (caseless(a.name or ""), a.id)

    def releases(self) -> dict[tuple[str, str], int]:
        if "titles" not in self.library.families:
            return {}
        out = {}
        for t in self.library.titles(()):
            day = _ordinal(t.release)
            if day is not None:
                out[(t.platform, t.title_id)] = day
        return out

    def _sort(self, request: ServerRequest) -> str:
        sort = request.query.get("sort") or "name"
        if sort not in APP_SORTS:
            raise bad_request("sort is " + ", ".join(APP_SORTS) + ".")
        return sort

    def _apps_page(self, request: ServerRequest, apps: list[App], scope: str, sort: str) -> ServerResponse:
        key = self.app_key(sort, self.releases() if sort == "release" else {})
        page = self.cursors.page(apps, key, size=self._size(request), cursor=request.query.get("cursor"), scope=scope)
        return json_response(
            request,
            {"schema": SCHEMA, "items": [a.to_json() for a in page.items], "total": page.total, "next": page.next},
        )

    def h_apps(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        q = request.query
        kind, title_id, text = q.get("type"), q.get("title_id"), q.get("q")
        if kind is not None and not WORD.match(kind):
            raise bad_request("type is a lower-case word, such as base, update or dlc.")
        if title_id is not None and not CORE_ID.match(title_id):
            raise bad_request("title_id is 1 to 128 letters, digits, '.', '_' and '-'.")
        fmt = q.get("format")  # a format no app has gives an empty list, never an error (L-6.2-7)
        sort = self._sort(request)
        hide = self.hides_app(account)
        apps = [
            a
            for a in self.library.apps()
            if not hide(a)
            and (platform is None or a.platform == platform)
            and (kind is None or a.type == kind)
            and (fmt is None or a.format == fmt)
            and (title_id is None or a.title_id == title_id)
            and (not text or caseless(text) in caseless(a.name or ""))
        ]
        scope = self.cursors.scope("apps", platform, kind, fmt, title_id, text, sort)
        return self._apps_page(request, apps, scope, sort)

    @staticmethod
    def _words(doc: JSONObject, name: str, pattern: re.Pattern[str]) -> set[str] | None:
        """The words of an optional array of a missing request (`formats`, `satisfies`: SPEC.md § 6.3): None when
        absent; 400 when it is not an array of at most 16 words of `pattern`. An empty array is a filter."""
        if name not in doc:
            return None
        words = doc[name]
        if not (
            isinstance(words, list)
            and len(words) <= WORDS
            and all(isinstance(w, str) and pattern.fullmatch(w) for w in words)
        ):
            raise bad_request(f"{name} is an array of at most {WORDS} words of the form {pattern.pattern}.")
        return {w for w in words if isinstance(w, str)}

    def h_missing(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        raw = read_document(request)
        formats = self._words(raw, "formats", FORMAT_WORD)
        satisfies = self._words(raw, "satisfies", REQUIRES_TOKEN)
        try:
            doc = MissingRequest.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(f"installed is a list of {{app_id, version_code}}, want a list: {e}") from None
        platform = platform_of(request, required=True)
        assert platform is not None
        if any(not CORE_ID.match(i.app_id) or i.version_code < 0 for i in doc.installed):
            raise bad_request("installed is a list of {app_id, version_code}.")
        if not doc.want or any(w not in ("base", "update", "dlc") for w in doc.want):
            raise bad_request("want lists base, update or dlc.")
        sort = self._sort(request)
        hide = self.hides_app(account)
        found = missing(
            [a for a in self.library.apps() if a.platform == platform and not hide(a)],
            platform,
            [(i.app_id, i.version_code) for i in doc.installed],
            set(doc.want),
            formats=formats,
            satisfies=satisfies,
        )
        scope = self.cursors.scope(
            "missing",
            platform,
            sorted((i.app_id, i.version_code) for i in doc.installed),
            sorted(set(doc.want)),
            None if formats is None else sorted(formats),
            None if satisfies is None else sorted(satisfies),
            sort,
        )
        return self._apps_page(request, found, scope, sort)

    def h_file(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        file = self.library.file(args[0])
        if file is None or self.file_hidden(account, args[0]):
            raise not_found("No such file; read the app again.")
        response = file_response(request, file)
        length = int(response.headers["Content-Length"]) if request.method == "GET" else 0
        self.check_open(request, account, "library", file=args[0], length=length)
        if request.method == "GET":
            if self.pace is not None:
                query = PaceQuery(file.sha256, file.size, request.remote, account)
                said = pace_header(self.pace, query, known=account.state != "anonymous")
                if said is not None:
                    response.headers[PACE_HEADER] = said
            if length and self._in_line(request, account, file, length):  # sent slowly (L-25.1-5)
                response.headers.setdefault(PACE_HEADER, "busy")
            self._note_download(account, args[0])
        return response

    # The line for files (SPEC.md § 25); its routes are in app_queue.

    def _line_caller(self, request: ServerRequest, account: Account) -> LineCaller:
        """Who the line knows a caller by: its device, else its token, else the address it calls from (§ 25.2)."""
        if account.device is not None:
            key = "d:" + account.device
        else:
            key = "h:" + sha256_hex(f"{self.uid} {self._stream_key(request)}".encode())[:32]
        user = self.owner(account) if account.name is not None or account.device is not None else None
        return LineCaller(key, user, request.remote, account)

    def _in_line(self, request: ServerRequest, account: Account, file: FileRef, length: int) -> bool:
        """Asks the application's line before a file is sent: raises `queued` when its device waits, and returns True
        for one whose client did not say that it can (L-25.1-3). What is refused was, before (L-25.1-4)."""
        if self.queue is None or not self._may(account, "queue"):
            return False
        waits = can_wait(request.header(QUEUE_HEADER))
        try:
            place = self.queue.place(
                self._line_caller(request, account), LineFile(file.sha256, file.size, length, waits)
            )
            refusal = queued(place) if place is not None and place.state == "waiting" else None
        except ProblemError:
            raise
        except Exception as e:  # noqa: BLE001 - the application's code: a line that fails never costs the file
            self.on_error(e)
            return False
        if refusal is not None and waits:
            raise refusal
        return refusal is not None

    def changes_token(self) -> str:
        """The token of now (SPEC.md § 6.4): the journal's position, and the events' when there are."""
        journal = self.library.journal()
        epoch, position = (journal.epoch, journal.position()) if journal is not None else ("", 0)
        return self.since.give("s", epoch, position, (self.hub.epoch, self.hub.seq) if self.hub else None)

    def _token_at(self, seq: int) -> str:
        """An event's id: a token of /v1/changes at the journal's position now (L-18.1-1)."""
        journal = self.library.journal()
        epoch, position = (journal.epoch, journal.position()) if journal is not None else ("", 0)
        assert self.hub is not None
        return self.since.give("s", epoch, position, (self.hub.epoch, seq))

    def _app_changes(
        self, account: Account, since: str, platform: str | None
    ) -> tuple[list[JSONValue], list[JSONValue]]:
        journal = self.library.journal()
        if journal is None or not self._may(account, "changes"):
            return [], []
        self._check_view(account, "s", since)
        after = self.since.position("s", since, journal.epoch, journal.oldest(), journal.position())
        added, removed = journal.app_changes(after, platform)
        hide, view = self.hides_app(account), self.view_of(account)
        left: list[JSONValue] = [i for i in removed if view is None or view.app_gone(i)]
        return [a.to_json() for a in added if not hide(a)], left

    def h_changes(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        if "wait" in request.query:
            return self.long_poll(request, account)
        journal = self.library.journal()
        if journal is None:
            raise not_found("This server does not offer it.")
        platform = platform_of(request)
        token = self.changes_token()
        since = request.query.get("since")
        if since is None:
            return json_response(request, {"schema": SCHEMA, "added": [], "removed": [], "since": token})
        shown, gone_ids = self._app_changes(account, since, platform)
        return json_response(request, {"schema": SCHEMA, "added": shown, "removed": gone_ids, "since": token})

    # Events (SPEC.md § 18).

    def _may(self, account: Account, family: str) -> bool:
        try:
            self.allow(account, family)
        except ProblemError:
            return False
        return True

    def emit(
        self,
        event: str,
        data: JSONObject,
        *,
        user: str | None = None,
        platform: str | None = None,
        title_id: str | None = None,
    ) -> Recorded | None:
        """Sends an event of the server's own (a request done, a backup kept: SPEC.md § 18.2) to the streams
        that may see it: of its scope, of `user`'s account, of `platform`, within their rating cap for
        `title_id`. None when the server offers no events, or has no account `user` any more."""
        found = self.emit_all([NewEvent(event, data, EVENT_SCOPES.get(event), user, platform, title_id)])
        return found[0] if found else None

    def emit_all(self, events: Sequence[NewEvent]) -> list[Recorded]:
        """`emit()` for many events at once: recorded in order in one go, and the streams woken once. Those of an
        account that is gone are left out."""
        if self.hub is None or not events:
            return []
        with self._underway.work():
            there = {user: self._remains(user) for user in {e.user for e in events if e.user is not None}}
            return self.hub.emit_all([e for e in events if e.user is None or there[e.user]], self._token_at)

    def library_changed(self, changes: Sequence[LibraryChange]) -> None:
        """The library changed (MemoryLibrary says so by itself): the event `library`, each caller told only
        of the families and platforms of which it sees a change (L-18.2-1)."""
        if self.hub is None or not changes:
            return
        self.hub.emit("library", {"schema": SCHEMA}, self._token_at, scope="library", changes=changes)

    def _announce_pairing(self, entry: Pending) -> None:
        doc: JSONObject = {
            "schema": SCHEMA,
            "id": entry.id,
            "code": entry.code,
            "device": entry.device,
            "expires": entry.expires,
        }
        if entry.key is not None:
            doc["key"] = sig.short_fingerprint(entry.key)
        self.emit("pairing", doc)

    def shutdown(self) -> None:
        """The server stops on purpose: every stream gets `shutdown` and ends (L-18.2-2)."""
        if self.hub is not None:
            self.hub.stop()

    def visible(self, account: Account, platform: str | None, rec: Recorded) -> JSONObject | None:
        """The data of an event for this caller, or None when it may not see it (SPEC.md § 18.2): of its
        scopes and account, of its platform when it named one, within its rating cap."""
        if rec.event in ("ready", "shutdown", "maintenance"):
            return rec.data
        if rec.event == "turn":  # one device's: _heard_by() knows whose
            return None
        if rec.event == "message":
            return self._visible_message(account, rec)
        # The event `request` also goes to the scope admin, whoever's request it is (SPEC.md § 11, L-11-6).
        admin_sees = rec.event == "request" and "admin" in account.scopes
        if rec.scope is None or (rec.scope not in account.scopes and not admin_sees):
            return None
        if rec.event == "library":
            if rec.user is not None and rec.user != self.owner(account):
                return None  # another's view changed
            hide, view = self.caps(account) if account.rating_cap is not None else None, self.view_of(account)
            families, platforms = set(), set()
            for c in rec.changes:
                if platform is not None and c.platform != platform:
                    continue
                if account.rating_cap is not None and c.ratings is not None:
                    hidden = ratings.hidden(list(c.ratings), account.rating_cap)
                else:
                    hidden = hide is not None and c.title_id is not None and hide(c.platform, c.title_id)
                if view is not None and c.title_id is not None and not hidden:  # it may have left with this change
                    hidden = not (view.title(c.platform, c.title_id) or view.title_gone(c.platform, c.title_id))
                if not hidden:
                    families.add(c.family)
                    platforms.add(c.platform)
            if not families:
                return None
            fams: list[JSONValue] = [*sorted(families)]
            plats: list[JSONValue] = [*sorted(platforms)]
            return {"schema": SCHEMA, "families": fams, "platforms": plats}
        if rec.user is not None and rec.user != self.owner(account) and not admin_sees:
            return None
        if platform is not None and rec.platform not in (None, platform):
            return None
        capped = rec.title_id is not None and rec.platform is not None and account.rating_cap is not None
        if capped and self.caps(account)(str(rec.platform), str(rec.title_id)):
            return None
        return {**rec.data, "user": rec.user} if admin_sees and rec.user is not None else rec.data

    def _heard_by(
        self, request: ServerRequest, account: Account, platform: str | None, rec: Recorded
    ) -> JSONObject | None:
        """visible(), for the device that listens: a turn is told to its own alone, and not whose it is (§ 18.2)."""
        if rec.event != "turn":
            return self.visible(account, platform, rec)
        if "library" not in account.scopes or rec.data.get("key") != self._line_caller(request, account).key:
            return None
        return {k: v for k, v in rec.data.items() if k != "key"}

    def _visible_message(self, account: Account, rec: Recorded) -> JSONObject | None:
        """The event `message` for this caller (SPEC.md § 18.2): to an account it is about, with its own count; to an
        admin, with whose conversation it is, when a message was written."""
        counts = {k: v for k, v in rec.data.items() if k in ("unread", "unread_quiet")}
        data = {k: v for k, v in rec.data.items() if k not in counts}
        own = {k: v.get(self.owner(account)) if isinstance(v, dict) else None for k, v in counts.items()}
        unread = own.get("unread")
        mine = unread is not None and "messages" in account.scopes
        admin = "id" in data and "admin" in account.scopes
        if not mine and not admin:
            return None
        if admin and rec.user is not None:
            data["user"] = rec.user
        if mine:
            data.update({k: v for k, v in own.items() if v is not None})
        return data

    def _event_start(self, since: str | None) -> int:
        """The event a stream or a long poll starts after: `since`'s, or now's; 400 for a token never given,
        410 for one too old (L-18.1-4)."""
        assert self.hub is not None
        if since is None:
            return self.hub.seq
        found = self.since.events("s", since)
        if found is None or found[0] != self.hub.epoch or found[1] < self.hub.floor:
            raise ProblemError(
                410, "gone", "This event id is too old for this server: read again, then connect without one."
            )
        if found[1] > self.hub.seq:
            raise bad_request("Unknown event id: one this server never gave.")
        return found[1]

    @staticmethod
    def _stream_key(request: ServerRequest) -> str:
        header = request.header("Authorization")
        return "t:" + hashlib.sha256(header.encode()).hexdigest() if header else "a:" + request.remote

    def long_poll(self, request: ServerRequest, account: Account) -> ServerResponse:
        assert self.hub is not None
        wait, since = request.query.get("wait") or "", request.query.get("since")
        if not decimal_text(wait) or since is None:
            raise bad_request("wait is a number of seconds, from 0, with since (SPEC.md § 18.3).")
        platform = platform_of(request)
        start = self._event_start(since)
        deadline = time.monotonic() + min(int(wait), self.wait_limit)
        hub = self.hub
        # A waiting poll holds a slot like a stream does, as many as a stream's (SPEC.md § 18.4), counted apart.
        key = "p:" + self._stream_key(request)
        if not hub.take_stream(key, self.event_streams):
            raise slow_down(self.heartbeat, f"At most {self.event_streams} event streams at once (SPEC.md § 18.4).")
        release = once(lambda: hub.release_stream(key))

        def look(account: Account) -> tuple[int, list[JSONValue], float]:
            """The last event examined, those of this caller, and the seconds left to wait for one."""
            examined = hub.seq
            found: list[JSONValue] = []
            for e in hub.after(start):
                if e.seq > examined:
                    break
                data = self._heard_by(request, account, platform, e)
                if data is not None and e.event not in ("ready", "shutdown"):
                    found.append({"id": e.id, "event": e.event, "data": data})
            left = 0.0 if found or hub.stopping.is_set() else deadline - time.monotonic()
            return examined, found, min(left, 1.0)

        def still() -> Account:
            self.maintenance.follow()
            account = self.account(request)  # its token may no longer hold: told nothing of what came since
            self.allow(account, "events")
            return account

        def answer(account: Account | None) -> ServerResponse:
            waiting = False
            try:
                while True:
                    if account is None:
                        account = still()
                    turn = hub.turn
                    examined, found, left = look(account)
                    if left <= 0:
                        break
                    if request.waits:
                        waiting = True
                        return WaitingResponse(
                            200,
                            wait=functools.partial(hub.changed_since, turn, left),
                            again=functools.partial(answer, None),
                            release=release,
                        )
                    hub.wait(examined, left)
                    account = None
            finally:
                if not waiting:
                    release()
            added, removed = self._app_changes(account, since, platform)
            doc: JSONObject = {
                "schema": SCHEMA,
                "added": added,
                "removed": removed,
                "since": self._token_at(examined),
                "events": found,
            }
            response = json_response(request, doc)
            response.headers["Cache-Control"] = "no-store"
            return response

        return answer(account)

    def h_events(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.hub is not None
        hub = self.hub
        platform = platform_of(request)
        since = request.query.get("since") or (request.header("Last-Event-ID") or "").strip() or None
        start = self._event_start(since)
        ready = since if since is not None else self._token_at(start)
        key = self._stream_key(request)
        if not hub.take_stream(key, self.event_streams):
            raise slow_down(self.heartbeat, f"At most {self.event_streams} event streams at once (SPEC.md § 18.4).")

        def alive() -> bool:
            try:
                now = self.account(request)
            except ProblemError as e:
                return e.status == 503  # a maintenance that keeps the accounts from being read: not a refusal
            return now.state != "frozen"

        body = EventStreamBody(
            hub,
            start=start,
            ready_id=ready,
            visible=lambda rec: self._heard_by(request, account, platform, rec),
            alive=alive,
            release=lambda: hub.release_stream(key),
            shutdown_id=lambda: self._token_at(hub.seq),
            heartbeat=self.heartbeat,
            probe=self.stream_probe,
            lifetime=self.stream_lifetime,
            over=lambda: self.closes(account, "events"),
        )
        headers = Headers(
            {
                "Content-Type": "text/event-stream; charset=utf-8",
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
                "Vary": "Authorization, Lantern-Platform",
            }
        )
        return ServerResponse(200, headers, body)

    # Grants (SPEC.md § 19.3).

    def h_grant(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.grant_seed is not None
        sha = args[0]
        if not SHA256.match(sha):
            raise not_found("A file is named by its SHA-256, lower-case hex.")
        platform = platform_of(request)
        hide, hide_homebrew = self.hides_app(account), self.hides_homebrew(account)
        size = next(
            (
                a.size
                for a in self.library.apps()
                if a.sha256 == sha and (platform is None or a.platform == platform) and not hide(a)
            ),
            None,
        )
        if size is None and "homebrew" in self.library.families:
            for e in self.library.homebrew(()):
                if (platform is None or e.platform == platform) and not hide_homebrew(e):
                    size = next((p.size for p in packages_of(e) if p.sha256 == sha), size)
        if size is None:
            raise not_found("No such file for this caller.")
        exp = int(time.time()) + self.grant_lifetime
        doc: JSONObject = {
            "schema": SCHEMA,
            "sha256": sha,
            "size": size,
            "grant": make_grant(self.grant_seed, self.uid, sha, size, exp),
            "expires": utc(datetime.fromtimestamp(exp, UTC)),
        }
        if self.sources is not None:
            named = answer_sources(self.sources, SourceQuery(sha, size, platform, request.remote, account))
            if named:
                doc["sources"] = [*named]
        response = json_response(request, doc)
        response.headers["Cache-Control"] = "no-store"
        return response

    # Differential updates (SPEC.md § 22).

    def h_chunk_index(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """The chunk index of a file the caller may read: the bytes its app or package gives `chunks` for
        (L-22.1-2); 404 otherwise, as for a file the server does not have."""
        sha = args[0]
        if not SHA256.match(sha):
            raise not_found("A file is named by its SHA-256, lower-case hex.")
        platform = platform_of(request)
        hide, hide_homebrew = self.hides_app(account), self.hides_homebrew(account)
        found = any(
            a.sha256 == sha and a.chunks is not None and (platform is None or a.platform == platform) and not hide(a)
            for a in self.library.apps()
        )
        if not found and "homebrew" in self.library.families:
            for e in self.library.homebrew(()):
                if (platform is None or e.platform == platform) and not hide_homebrew(e):
                    found = found or any(p.sha256 == sha and p.chunks is not None for p in packages_of(e))
        raw = self.library.chunk_index(sha) if found and isinstance(self.library, ChunkSource) else None
        if raw is None:
            raise not_found("This file has no chunk index: read it whole.")
        response = json_bytes_response(request, raw)
        if response.status in (200, 304):
            # What an address names by a SHA-256 never changes (SPEC.md § 14, L-14-5).
            response.headers["Cache-Control"] = (
                "private, " if request.header("Authorization") else "public, "
            ) + IMMUTABLE
        return response

    @property
    def body_limit(self) -> int:
        """The largest body an adapter reads for this app: a request document's, a cheat set's, a save sent in
        one request or an upload's chunk, an app's backup. The adapters read it once, when they mount the app."""
        limit = BODY_LIMIT
        if self.saves is not None:
            limit = max(limit, self.save_limits.body, self.save_limits.chunk)
        if self.app_backups is not None:  # whatever the mode, which may change later
            limit = max(limit, self.app_backup_limits.size)
        if self.telemetry is not None:  # the most the settings, which may change later, can say
            limit = max(limit, TELEMETRY_MOST)
        if self.offered("cheats.write"):
            limit = max(limit, CHEAT_BODY)
        return limit

    @staticmethod
    def owner(account: Account) -> str:
        """Whose data a caller reads and writes: its account's name, else its device's id."""
        return account.name if account.name is not None else "device:" + (account.device or "")

    def _library_change(self, change: LibraryChange) -> None:
        """The library changed: the event `library` (SPEC.md § 18.2), and the open requests of a title whose
        app just arrived are done (§ 11)."""
        self.library_changed([change])
        if self.requests is None or change.family != "apps" or change.title_id is None:
            return
        with self._requests_lock:
            waiting = [
                r
                for r in self.requests.requests()
                if r.status == "open" and (r.platform, r.title_id) == (change.platform, change.title_id)
            ]
        if not waiting:  # before looking at the library: filled with thousands of apps, it would be read as many times
            return
        came = [a for a in self.library.apps() if (a.platform, a.title_id) == (change.platform, change.title_id)]
        if not came:
            return
        views = {user: self.view_of(Account(name=user)) for user in {r.user for r in waiting}}
        seen = {user for user, view in views.items() if view is None or any(view.app(a) for a in came)}
        done = [r.id for r in waiting if r.user in seen]  # for the others, it is not there
        if done:
            self.answer_requests(done, "done")  # one decided meanwhile stays so (L-11-3)

    def _admin_page(
        self, request: ServerRequest, docs: list[JSONObject], scope: str, key: Callable[[JSONObject], SortKey]
    ) -> ServerResponse:
        page = self.cursors.page(docs, key, size=self._size(request), cursor=request.query.get("cursor"), scope=scope)
        items: list[JSONValue] = list(page.items)
        return json_response(request, {"schema": SCHEMA, "items": items, "total": page.total, "next": page.next})

    def _request_store(self) -> RequestStore:
        assert self.requests is not None
        return self.requests

    @staticmethod
    def _request_news(r: StoredRequest, *, deleted: bool = False) -> NewEvent:
        """The event `request` (SPEC.md § 18.2): the account's devices of its platform learn of it."""
        data: JSONObject = {"schema": SCHEMA, "id": r.id, "platform": r.platform, "title_id": r.title_id}
        if deleted:
            data["deleted"] = True
        else:
            data["status"] = r.status
        return NewEvent("request", data, EVENT_SCOPES["request"], r.user, r.platform, r.title_id)

    def _request_event(self, r: StoredRequest, *, deleted: bool = False) -> None:
        self.emit_all([self._request_news(r, deleted=deleted)])

    def answer_request(self, request_id: str, status: str, reason: str | None = None) -> StoredRequest | None:
        """Decides an open request: `done`, or `declined` with a `reason` for its requester (SPEC.md § 11).
        `done` and `declined` are final (L-11-3): a request no longer open raises ProblemError 409 `conflict`.
        The account's devices and the admins' get its event (§ 18.2). None when there is none.
        It is `answer_requests()` of one: a server that adds to what an answer does overrides that one."""
        said = self.answer_requests([request_id], status, reason)
        if said.final:
            raise ProblemError(409, "conflict", f"The request is {said.final[0].status}: it is final.")
        return said.answered[0] if said.answered else None

    def answer_requests(self, request_ids: Iterable[str], status: str, reason: str | None = None) -> RequestAnswers:
        """Decides many requests at once, as `answer_request()` does one: in one write of the store, all or none
        (a RequestDecider), then the event of each, in one go. Those no longer open are left as they are and get no
        event, so the same call made again changes nothing. Every answer goes through here, those of the
        administration's route and of a title that arrives in the library too."""
        if status not in ("done", "declined"):
            raise ValueError("status is done or declined")
        asked = list(dict.fromkeys(request_ids))
        if not asked:
            return RequestAnswers([], [], [])
        store, now = self._request_store(), utc()
        answered: list[StoredRequest] = []
        try:
            with self._requests_lock:
                if isinstance(store, RequestDecider):
                    answered, final = store.decide(asked, status, reason=reason, updated=now)
                else:
                    kept = {r.id: r for r in store.requests()}
                    before = [kept[rid] for rid in asked if rid in kept]
                    final = [r for r in before if r.status != "open"]
                    for r in before:
                        if r.status == "open" and (after := store.set_status(r.id, status, reason=reason, updated=now)):
                            answered.append(after)
        finally:  # a store without decide() may fail halfway: those it did decide are told
            self.emit_all([self._request_news(r) for r in answered])
        known = {r.id for r in (*answered, *final)}
        return RequestAnswers(answered, final, [rid for rid in asked if rid not in known])
