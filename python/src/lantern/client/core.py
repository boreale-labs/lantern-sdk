"""The client without its I/O: what each call sends, and how its answer is
read. LanternClient (sync) and AsyncLanternClient share it."""

from __future__ import annotations

import contextlib
import json
import logging
import math
import re
import secrets
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from email.utils import format_datetime, parsedate_to_datetime
from typing import Generic, NamedTuple, TypeVar
from urllib.parse import quote, urlencode, urljoin, urlsplit

from lantern import e2e
from lantern import sync as syncing
from lantern import telemetry as telemetering
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import (
    AccountActivity,
    AccountDetails,
    AccountDevice,
    AccountDevices,
    AccountDeviceUpdate,
    AccountUpdate,
    ActivityItem,
    AdminDevices,
    AdminMessageCreate,
    AdminMessageRecipients,
    AdminMessages,
    AdminPairingDecision,
    AdminPairings,
    AdminRequestDecision,
    AdminRequests,
    AdminUser,
    AdminUserCreate,
    AdminUsers,
    AdminUserUpdate,
    App,
    AppBackup,
    AppBackups,
    AppsPage,
    Changes,
    CheatSet,
    CheatSets,
    CheatWrite,
    ClientApp,
    Companion,
    CompanionInvitation,
    Grant,
    GroupExchange,
    Handshake,
    HandshakeOffline,
    HomebrewPage,
    HomebrewUpdatesRequest,
    InstalledApp,
    InstalledHomebrew,
    Invitation,
    InvitationCreate,
    Invitations,
    Limits,
    Maintenance,
    Message,
    MessageAnswer,
    MessageCreate,
    MessageImage,
    MessageRead,
    Messages,
    MessageSubject,
    MissingRequest,
    OfflineCard,
    OfflineCardRequest,
    PairingCode,
    PairingRequest,
    PairingToken,
    Pickup,
    PickupConsole,
    PickupConsoles,
    PickupConsoleUpdate,
    PickupCreate,
    PickupCreated,
    Pickups,
    PickupState,
    Problem,
    QueuePlace,
    RatingCap,
    RequestCreate,
    Save,
    Saves,
    Sections,
    ServerIcon,
    Sync,
    SyncCollection,
    SyncItem,
    SyncWrite,
    Telemetry,
    TelemetryEntries,
    TelemetryEntry,
    Title,
    TitleChanges,
    TitleRequest,
    TitleRequests,
    Titles,
    Upload,
    UploadRequest,
)
from lantern._generated.models import DeviceKey as DeviceKeyDocument
from lantern._generated.models import (
    Homebrew as HomebrewEntry,
)
from lantern._version import __version__
from lantern.asks import read_asks, services_plan
from lantern.client.auth import Pairing
from lantern.client.coding import accepted
from lantern.client.line import Line
from lantern.client.transport import Credentials, Pipeline, Request, RequestSigner
from lantern.companions import read_companions
from lantern.digest import format_digest, sha256_hex
from lantern.documents import schema_of
from lantern.errors import (
    InMaintenance,
    InsecureTransport,
    LanternError,
    NewerSchema,
    NotAgreed,
    Queued,
    SignatureExpired,
    SignatureRefused,
    SignatureReplayed,
    Unauthorized,
    UnexpectedResponse,
    problem_error,
)
from lantern.events import ServerEvent, event_of
from lantern.grants import grant_key, read_grant
from lantern.groups import NAMES_LIMIT, SEALED_LEAST, SEALED_LIMIT, SEQ_LIMIT, SealedDocument, is_name, key_id_of
from lantern.http import JSON, PLATFORM_HEADER, Headers, media_type, origin, plain_http_allowed
from lantern.icon import ICON_LIMIT, image_shape
from lantern.limits import CHEAT_SET, JSON_DOCUMENT, NAME, NOTE, PROFILE, TITLES_AT_ONCE, WORDS, load_json, printable
from lantern.line import read_place
from lantern.maintenance import RETRY, RETRY_LIMIT, event_wait, family_of, may_ask, read_maintenance
from lantern.messages import IMAGE_LIMIT, SEEN_AT_ONCE, plain_rich
from lantern.offline import KeptPermit, permit_problem, read_mirrors, read_permit, vouched_for
from lantern.pickups import ACCEPTS, CONSOLES_LIMIT, STATES, TITLES_LIMIT, said_ok
from lantern.pinning import ServerRecord, ServerStore, kept_key
from lantern.profiles import served, title_id_ok
from lantern.signatures import SKEW, DeviceKey
from lantern.uid import check_uid
from lantern.vocabulary import (
    BUILD_ID,
    CORE_ID,
    FAMILIES,
    FORMAT_WORD,
    HOMEBREW_ID,
    INVITATION_CODE,
    REQUIRES_TOKEN,
    SHA256,
    decimal_text,
    is_platform,
)

T = TypeVar("T")
ERROR_BODY = 1 << 16
USER_AGENT = f"LanternPython/{__version__}"
#: The `schema` this library reads, per family (sent as Accept-Schema, SPEC.md § 3.2).
KNOWN: Mapping[str, int] = dict.fromkeys(FAMILIES, SCHEMA)
#: The largest backup of an app that a server may take (SPEC.md § 9.5).
APP_BACKUP_MOST = 64 << 20
#: The values of `limits.app_backup_parts` (SPEC.md § 9.5); another reads as absent.
APP_BACKUP_PARTS = ("optional", "proposed", "required")
APP_PART_ID = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
APP_VERSION = re.compile(r"[!-~](?:[ -~]{0,62}[!-~])?\Z")
MISSING_WANTS = ("base", "update", "dlc")
#: A client asks for a permit once in these seconds at most (SPEC.md § 27.6).
PERMIT_EVERY = 86400


log = logging.getLogger("lantern")


@dataclass(frozen=True)
class Deprecation:
    """A route or schema a server said is going away (SPEC.md § 3.4): `since`
    (Deprecation, a Structured Fields date such as `@1793318400`), `sunset`
    (the HTTP date after which it may stop answering), and the `link` that
    says what replaces it."""

    what: str
    since: str
    sunset: str | None
    link: str | None


@dataclass
class Call(Generic[T]):
    """One request below <base>/v1 (or the handshake, or an address a document
    gave: `url`), and how its answer reads: a JSON document for a status of
    `statuses`, through `read`; none for a status of `empty_statuses`, through
    `empty`. `raw` is a body that is not JSON (a save's archive, a chunk);
    `anonymous` sends no credentials (pairing); `signer` signs it in place of
    the client's own (a keyed pairing's poll)."""

    method: str
    path: str
    read: Callable[[JSONValue], T]
    what: str
    query: list[tuple[str, str]] = field(default_factory=list)
    body: JSONObject | None = None
    well_known: bool = False
    statuses: tuple[int, ...] = (200,)
    empty_statuses: tuple[int, ...] = ()
    empty: Callable[[int, Headers], T] | None = None
    #: In place of `empty`, for a status of `empty_statuses` whose answer may have a body (a pairing's 202).
    empty_body: Callable[[bytes], T] | None = None
    raw: bytes | None = None
    headers: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    anonymous: bool = False
    signer: RequestSigner | None = None
    #: The seconds to wait for its answer, when not the client's own (a long poll's).
    timeout: float | None = None

    def with_cursor(self, cursor: str) -> Call[T]:
        query = [(k, v) for k, v in self.query if k != "cursor"] + [("cursor", cursor)]
        return replace(self, query=query)


def _model(cls: type[T]) -> Callable[[JSONValue], T]:
    def read(data: JSONValue) -> T:
        return cls.from_json(data)  # type: ignore[attr-defined, no-any-return]

    return read


def _platform(platform: str | None) -> list[tuple[str, str]]:
    if platform is None:
        return []
    if not is_platform(platform):
        raise ValueError(f"{platform!r} is not a platform's name")
    return [("platform", platform)]


def _none(status: int, headers: Headers) -> None:
    return None


@dataclass(frozen=True, slots=True)
class PairingWaiting:
    """A poll's 202 (SPEC.md § 5.2): `doc`, its body, None without one or with one that is not a JSON object."""

    doc: JSONObject | None = None


def _waiting(status: int, headers: Headers) -> PairingWaiting:
    return PairingWaiting()


def _waiting_with(body: bytes) -> PairingWaiting:
    """A 202's body, read without trust: one that is not a small JSON object is none (L-5.2-19)."""
    try:
        doc = load_json(body, limit=1 << 12, where="pairing state")
    except DocumentError:
        return PairingWaiting()
    return PairingWaiting(doc if isinstance(doc, dict) else None)


def _object(data: JSONValue) -> JSONObject:
    if not isinstance(data, dict):
        raise DocumentError("not an object")
    return data


def _read_queue(data: JSONValue) -> QueuePlace | None:
    return read_place(data)


def _reject(data: JSONValue) -> None:
    raise UnexpectedResponse("a document where the protocol gives none")


_BASE64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def save_parents(parents: Sequence[str]) -> list[str]:
    """A backup's `parents` as sent (SPEC.md § 9.6): a list of save ids; ValueError for one that is not."""
    if isinstance(parents, str) or any(not CORE_ID.match(p) for p in parents):
        raise ValueError("parents is a list of save ids")
    return list(parents)


def _upload_offset(status: int, headers: Headers) -> int:
    value = (headers.get("Upload-Offset") or "").strip()
    if not decimal_text(value):
        raise UnexpectedResponse(f"status {status} without an Upload-Offset", status)
    return int(value)


class UploadState(NamedTuple):
    """Where an upload stands (SPEC.md § 9.3, HEAD): its `Upload-Offset`, its `Upload-Length`, and its
    `Lantern-Chunk-Size` (L-9.3-3), the chunks to resume in; None for a header the server did not send."""

    offset: int
    length: int | None
    chunk_size: int | None


def _upload_state(status: int, headers: Headers) -> UploadState:
    length = (headers.get("Upload-Length") or "").strip()
    chunk = (headers.get("Lantern-Chunk-Size") or "").strip()
    return UploadState(
        _upload_offset(status, headers),
        int(length) if decimal_text(length) else None,
        int(chunk) if decimal_text(chunk) and int(chunk) > 0 else None,
    )


#: The chunks an upload resumes in when its server's HEAD does not say (SPEC.md § 9.3 asks it to).
RESUME_CHUNK = 1 << 20


def _header_text(value: str, limit: int, what: str) -> str:
    """A text for a save's header (SPEC.md § 9.2): UTF-8, percent-encoded, within § 13's limit."""
    if len(value.encode()) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"{what}: at most {limit} bytes, without control characters")
    return quote(value, safe="")


def _ascii_word(value: str, what: str) -> str:
    if not CORE_ID.match(value):
        raise ValueError(f"{what}: 1 to 64 letters, digits, '.', '_' and '-'")
    return value


def _collection(name: str) -> str:
    if not name or len(name) > 32 or not name.replace("_", "").isalnum() or not name[0].isalpha():
        raise ValueError(f"{name!r} is not a sync collection's name")
    return name


def _listing(page_size: int | None, cursor: str | None, **filters: str | None) -> list[tuple[str, str]]:
    out = [(k, v) for k, v in filters.items() if v is not None]
    if page_size is not None:
        if page_size < 1:
            raise ValueError("page_size is 1 or more")
        out.append(("page_size", str(page_size)))
    if cursor is not None:
        out.append(("cursor", cursor))
    return out


def _words(name: str, words: Iterable[str] | None, pattern: re.Pattern[str]) -> list[str] | None:
    """A missing request's `formats` or `satisfies` (SPEC.md § 6.3): None leaves it out (no filter), an empty
    list keeps it (nothing is installable that needs one); at most 16 distinct words of `pattern`."""
    if words is None:
        return None
    if isinstance(words, str):
        raise ValueError(f"{name} is a list of words, not a string")
    out = list(dict.fromkeys(words))
    if len(out) > WORDS or not all(isinstance(w, str) and pattern.fullmatch(w) for w in out):
        raise ValueError(f"{name} is at most {WORDS} words of the form {pattern.pattern}")
    return out


#: The form of a message's `client_id` (SPEC.md § 5.9).
_CLIENT_ID = re.compile(r"[A-Za-z0-9_-]{16,64}")


def new_client_id() -> str:
    """The `client_id` of a message to write (SPEC.md § 5.9): draw it once, keep it with the draft, and give it
    again when the message is sent again after a cut, so that the server keeps one message (L-5.9-8)."""
    return secrets.token_urlsafe(18)


def _device_text(value: str, what: str) -> str:
    """A device's name (L-5.8-5): not blank, 512 bytes at most, no control character."""
    if not value.strip() or len(value.encode()) > NAME or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{what} is a name of {NAME} bytes at most, without control characters")
    return value


def signed_out_by(error: Exception) -> bool:
    """Whether a sign-out that failed with `error` still leaves no access on the server: its 401 says that the
    token was already dead (L-5.8-9). One about the signature (a wrong clock) says nothing of the token."""
    return isinstance(error, Unauthorized) and not isinstance(error, SignatureRefused)


class ClientCore:
    """The client's state (the server's origin and base, its handshake) and
    its calls, as requests and readers."""

    def __init__(
        self,
        url: str,
        *,
        user_agent: str = USER_AGENT,
        platform: str | None = None,
        credentials: Credentials | None = None,
        signer: RequestSigner | None = None,
        accept_language: str | None = None,
        base: str | None = None,
    ) -> None:
        if "://" not in url:
            url = "https://" + url
        if not plain_http_allowed(url):
            raise InsecureTransport(f"{url}: plain HTTP is allowed only to a loopback address (SPEC.md § 2)")
        parts = urlsplit(url)
        self.root = f"{parts.scheme}://{parts.netloc}"
        self.pipeline = Pipeline(origin(url), credentials, signer)
        if platform is not None and not is_platform(platform):
            raise ValueError(f"{platform!r} is not a platform's name")
        if "/" in user_agent and " " not in user_agent.split("/", maxsplit=1)[0]:
            self.user_agent = user_agent
        else:
            raise ValueError("User-Agent is <Name>/<version> (SPEC.md § 2)")
        self.platform = platform
        self.accept_language = accept_language
        self.base = self._check_base(base) if base is not None else None
        self.hello: Handshake | None = None
        #: Seconds to add to this device's clock to read the server's (SPEC.md § 5.4, Annex B.9).
        self.clock_offset = 0.0
        #: The fingerprint of the key of the last TLS connection, when the transport said.
        self.last_spki: str | None = None
        #: What the server said is deprecated (SPEC.md § 3.4), once each.
        self.deprecations: list[Deprecation] = []
        #: The server's maintenance (SPEC.md § 4.4), planned or under way, as last read; None without one.
        self.maintenance: Maintenance | None = None
        #: How many times it was read: who waited for the end of one sees that another call read it since.
        self.maintenance_reads = 0
        self._maintenance_at = 0.0
        self._handshake_due: float | None = None
        self.clock: Callable[[], float] = time.monotonic
        #: This device's place in the line for the server's files (SPEC.md § 25).
        self.line = Line(lambda: self.clock())  # noqa: PLW0108 (the clock can be replaced)

    def note(self, what: str, headers: Headers) -> None:
        """Records a Deprecation (and its Sunset) where developers see it: `deprecations`, and the log
        `lantern` (L-3.4-5)."""
        since = headers.get("Deprecation")
        if not since:
            return
        links = [p for p in (headers.get("Link") or "").split(",") if 'rel="deprecation"' in p]
        link = links[0].split(";")[0].strip().strip("<>") if links else None
        found = Deprecation(what, printable(since, 64), printable(headers.get("Sunset") or "", 64) or None, link)
        if found not in self.deprecations:
            self.deprecations.append(found)
            log.warning("%s is deprecated since %s, sunset %s: %s", what, found.since, found.sunset, link or "")

    def now(self) -> float:
        """The time to sign with: this device's clock, corrected by its offset to the server's."""
        return time.time() + self.clock_offset

    def server_offset(self, headers: Headers) -> float | None:
        """The offset of the server's Date to this device's clock, in seconds; None without a Date."""
        value = headers.get("Date")
        if not value:
            return None
        try:
            when = parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError):
            return None
        if when.tzinfo is None:
            return None
        return when.timestamp() - time.time()

    def date(self, headers: Headers) -> float | None:
        """The time an answer's Date says, in Unix seconds; None without a Date."""
        offset = self.server_offset(headers)
        return None if offset is None else time.time() + offset

    def adjust_clock(self, headers: Headers) -> bool:
        """Takes the offset of the server's Date (after a 401 signature_expired, SPEC.md § 5.4);
        False when the answer has no Date to take it from, or it would change nothing."""
        offset = self.server_offset(headers)
        if offset is None or abs(offset - self.clock_offset) < 1:
            return False
        self.clock_offset = offset
        return True

    def skew(self) -> int:
        auth = self.hello.auth if self.hello is not None else None
        return auth.skew if auth is not None else SKEW

    @staticmethod
    def _check_base(base: str) -> str:
        if not base.startswith("/") or base.startswith("//") or "?" in base or "#" in base:
            raise DocumentError(f"base {base[:80]!r} is not a path on the server's origin")
        return base.rstrip("/")

    # Requests.

    def url(self, path: str) -> str:
        """An absolute URL for a path or URL a document gave (`file`, `poll`…), on the server's origin
        unless it names another. A space or a control character (CR, LF, NUL, DEL) would end the request line
        it goes into, so it is refused (and `urljoin` would drop a CR or LF without a word)."""
        if any(ch <= " " or ch == "\x7f" for ch in path):
            raise UnexpectedResponse(f"an address the server gave is malformed: {path[:100]!r}")
        return urljoin(self.root + "/", path)

    def on_origin(self, address: str, what: str) -> str:
        """An address a document gave (a poll, an upload), made absolute: it must be on the server's origin,
        where alone the client's token and signatures go."""
        url = self.url(address)
        try:
            same = origin(url) == self.pipeline.server_origin
        except ValueError:
            same = False
        if not same:
            raise UnexpectedResponse(f"{what}: {address[:100]!r} is not on the server's origin")
        return url

    def v1(self, path: str) -> str:
        if self.base is None:
            raise LanternError("no base yet: read the handshake first")
        return self.root + self.base + "/v1" + path

    def address(self, call: Call[T]) -> str:
        if call.url is not None:
            url = call.url
        elif call.well_known:
            url = self.root + "/.well-known/lantern"
        else:
            url = self.v1(call.path)
        return url + ("?" + urlencode(call.query, quote_via=quote, safe=",") if call.query else "")

    def request(self, call: Call[T]) -> Request:
        return self.prepare(
            call.method,
            self.address(call),
            call.body,
            call.headers,
            raw=call.raw,
            anonymous=call.anonymous,
            signer=call.signer,
        )

    def prepare(
        self,
        method: str,
        url: str,
        body: JSONObject | None = None,
        headers: Mapping[str, str] | None = None,
        *,
        raw: bytes | None = None,
        anonymous: bool = False,
        signer: RequestSigner | None = None,
    ) -> Request:
        if not plain_http_allowed(url):
            raise InsecureTransport(f"{url}: plain HTTP is allowed only to a loopback address (SPEC.md § 2)")
        h = Headers(
            {
                "User-Agent": self.user_agent,
                "Accept": JSON,
                "Accept-Encoding": accepted(),
                "Accept-Schema": ", ".join(f"{k}={v}" for k, v in KNOWN.items()),
            }
        )
        if self.accept_language:
            h["Accept-Language"] = self.accept_language
        if self.platform:
            h[PLATFORM_HEADER] = self.platform
        if body is not None:
            raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
            h["Content-Type"] = JSON
        for k, v in (headers or {}).items():
            h[k] = v
        request = Request(method, url, h, raw)
        if anonymous or signer is not None:
            pipeline = Pipeline(self.pipeline.server_origin, None if anonymous else self.pipeline.credentials, signer)
            return pipeline.prepare(request)
        return self.pipeline.prepare(request)

    def finish(self, call: Call[T], status: int, headers: Headers, body: bytes) -> T:
        """The answer's document, read; the error of its status otherwise."""
        self.note(call.what, headers)
        if status in call.statuses:
            if media_type(headers.get("Content-Type")) != JSON:
                raise UnexpectedResponse(f"{call.what}: Content-Type {headers.get('Content-Type')!r}, not JSON", status)
            doc = load_json(body, where=call.what)
            schema = schema_of(doc, call.what)
            if schema > SCHEMA:
                raise NewerSchema(call.what, schema)
            result = call.read(doc)
            if call.well_known:
                self.hello = self.accept_handshake(result)  # type: ignore[arg-type]
                self.observe_clock(headers)
                self.keep_maintenance(read_maintenance(self.hello.maintenance, self.server_time(headers)))
            return result
        if status in call.empty_statuses and call.empty is not None:
            if call.empty_body is not None and body:
                return call.empty_body(body)
            return call.empty(status, headers)
        raise self.refusal(call.what, status, headers, body)

    # The server's companions (SPEC.md § 26).

    def companions(self) -> Call[list[Companion]]:
        return Call("GET", "/companions", read_companions, "companions")

    def companion_invitation(self, uid: str) -> Call[CompanionInvitation]:
        def read(data: JSONValue) -> CompanionInvitation:
            made = CompanionInvitation.from_json(data)
            if made.uid != uid or not INVITATION_CODE.match(made.code):
                raise UnexpectedResponse("an invitation of another server, or whose code is not of § 5.5")
            return made

        return Call("POST", f"/companions/{check_uid(uid)}/invitation", read, "companion invitation", statuses=(201,))

    # The line for files (SPEC.md § 25).

    def queue_place(self) -> Call[QueuePlace | None]:
        return Call("GET", "/queue", _read_queue, "queue")

    def queue_leave(self) -> Call[None]:
        return Call("DELETE", "/queue", _reject, "queue", statuses=(), empty_statuses=(204,), empty=_none)

    def queue_pass(self) -> Call[QueuePlace | None]:
        return Call("PUT", "/queue/pass", _read_queue, "queue pass")

    @staticmethod
    def not_waited(place: QueuePlace) -> Queued:
        """The error of a file whose app chose not to wait for its turn."""
        problem = Problem(
            schema=SCHEMA,
            type="https://lantern.boreale.dev/errors/queued",
            title="Waiting for its turn",
            status=503,
            code="queued",
            queue=place,
        )
        error = Queued(503, problem)
        error.left = True
        return error

    # Maintenance (SPEC.md § 4.4).

    def server_time(self, headers: Headers) -> datetime:
        """The server's time as its answer says it (Annex B.9)."""
        offset = self.server_offset(headers)
        return datetime.fromtimestamp(time.time() + (self.clock_offset if offset is None else offset), UTC)

    def keep_maintenance(self, found: Maintenance | None) -> None:
        """What the server just said of its maintenance."""
        self.maintenance, self._maintenance_at, self._handshake_due = found, self.clock(), None
        self.maintenance_reads += 1

    def refusal(self, what: str, status: int, headers: Headers, body: bytes) -> LanternError:
        """The error of an answer of the server's own; its maintenance is kept when it says one."""
        error = self.error(what, status, headers, body)
        if isinstance(error, InMaintenance):
            self.keep_maintenance(error.maintenance)
        if isinstance(error, Queued):
            self.line.said(error.place)
        return error

    def announced(self, event: ServerEvent) -> None:
        """An event of the server's: `maintenance` has the handshake read again, after a wait of its own; `turn`, the
        files that wait asked for now (SPEC.md § 25.2)."""
        if event.event == "turn":
            self.line.turn_came()
        if event.event == "maintenance":
            due = self.clock() + event_wait(event.data.get("spread"))
            self._handshake_due = due if self._handshake_due is None else min(due, self._handshake_due)

    def handshake_due(self) -> float | None:
        """In how many seconds the handshake is to be read again because of a maintenance, 0 when it is time; None
        when nothing asks for it."""
        now, found = self.clock(), []
        if self._handshake_due is not None:
            found.append(self._handshake_due)
        if self.maintenance is not None and self.maintenance.active:
            found.append(self._maintenance_at + (self.maintenance.retry or RETRY))
        return max(0.0, min(found) - now) if found else None

    def holds(self, family: str | None) -> float | None:
        """None when `family` may be called; else the seconds it waits, 0 when the handshake is read first."""
        if family is None:
            return None
        if self._handshake_due is not None and self.clock() >= self._handshake_due:
            return 0.0
        if may_ask(self.maintenance, family, -1.0):
            return None
        return self.handshake_due()

    def in_maintenance(self) -> InMaintenance:
        """The error of a call that waits, without asking the server."""
        said = replace(self.maintenance or Maintenance(active=True, open=[], retry=RETRY))
        said.retry = min(RETRY_LIMIT, max(1, math.ceil(self.handshake_due() or 0.0)))
        problem = Problem(
            schema=SCHEMA,
            type="https://lantern.boreale.dev/errors/maintenance",
            title="Maintenance",
            status=503,
            code="maintenance",
            detail=said.text,
            maintenance=said,
        )
        return InMaintenance(503, problem, {"Date": format_datetime(datetime.fromtimestamp(self.now(), UTC), True)})

    def family(self, url: str) -> str | None:
        """The family of an address of the server's, None for one that no maintenance closes or of another host. A
        file may be anywhere: `file_family()`."""
        parts = urlsplit(url)
        prefix = (self.base or "") + "/v1/"
        if origin(url) != self.pipeline.server_origin or self.base is None or not parts.path.startswith(prefix):
            return None
        query = parts.query.split("&")
        return family_of(parts.path[len(prefix) :], waits=any(q.startswith("wait=") for q in query))

    def file_family(self, url: str) -> str | None:
        """The family of the address a document gives for a file: `library` for one that is not below the base."""
        try:
            url = self.url(url)
            return self.family(url) or ("library" if origin(url) == self.pipeline.server_origin else None)
        except (UnexpectedResponse, ValueError):  # refused when it is asked
            return None

    def observe_clock(self, headers: Headers) -> None:
        """After the handshake (Annex B.9): a server that checks signatures, and a clock off by half its
        window or more, and the client signs with the server's time from then on."""
        offset = self.server_offset(headers)
        if offset is not None and abs(offset - self.clock_offset) >= self.skew() / 2:
            self.clock_offset = offset

    @staticmethod
    def error(what: str, status: int, headers: Headers, body: bytes) -> LanternError:
        if 300 <= status < 400:
            return UnexpectedResponse(f"{what}: a redirect ({status}), which Lantern never sends", status)
        if status >= 400:
            return problem_error(status, body, headers)
        return UnexpectedResponse(f"{what}: status {status}", status)

    def accept_handshake(self, hello: Handshake) -> Handshake:
        if 1 not in hello.versions:
            raise LanternError("the server does not serve version 1 of the protocol")
        if self.base is None:
            self.base = self._check_base(hello.base)
        return hello

    # The calls.

    def handshake(self) -> Call[Handshake]:
        return Call("GET", "", _model(Handshake), "handshake", well_known=True)

    def apps(
        self,
        *,
        platform: str | None,
        type: str | None,
        title_id: str | None,
        q: str | None,
        sort: str | None,
        page_size: int | None,
        cursor: str | None,
        format: str | None = None,
    ) -> Call[AppsPage]:
        if sort is not None and sort not in ("name", "added", "release"):
            raise ValueError("sort is name, added or release")
        query = _platform(platform) + _listing(
            page_size, cursor, type=type, format=format, title_id=title_id, q=q, sort=sort
        )
        return Call("GET", "/apps", _model(AppsPage), "apps", query)

    def missing(
        self,
        installed: Iterable[InstalledApp | tuple[str, int]],
        want: Iterable[str],
        *,
        platform: str | None,
        page_size: int | None,
        cursor: str | None,
        formats: Iterable[str] | None = None,
        satisfies: Iterable[str] | None = None,
    ) -> Call[AppsPage]:
        if platform is None and self.platform is None:
            raise ValueError("what is missing needs a platform (SPEC.md § 6.3)")
        wants = list(dict.fromkeys(want))
        if not wants or any(w not in MISSING_WANTS for w in wants):
            raise ValueError("want lists base, update or dlc")
        items = [i if isinstance(i, InstalledApp) else InstalledApp(app_id=i[0], version_code=i[1]) for i in installed]
        doc = MissingRequest(
            schema=SCHEMA,
            installed=items,
            want=wants,
            formats=_words("formats", formats, FORMAT_WORD),
            satisfies=_words("satisfies", satisfies, REQUIRES_TOKEN),
        ).to_json()
        return Call(
            "POST", "/apps/missing", _model(AppsPage), "missing", _platform(platform) + _listing(page_size, cursor), doc
        )

    def changes(self, since: str | None, platform: str | None) -> Call[Changes]:
        query = _platform(platform) + ([("since", since)] if since is not None else [])
        return Call("GET", "/changes", _model(Changes), "changes", query)

    def sections(self, platform: str | None) -> Call[Sections]:
        return Call("GET", "/sections", _model(Sections), "sections", _platform(platform))

    def title(self, title_id: str, platform: str | None) -> Call[Title]:
        if not CORE_ID.match(title_id) or title_id == "changes":
            raise ValueError(f"{title_id!r} is not a title id")
        return Call("GET", "/titles/" + quote(title_id, safe=""), _model(Title), "title", _platform(platform))

    def titles(self, ids: list[str], platform: str | None) -> Call[Titles]:
        if not ids or len(ids) > TITLES_AT_ONCE:
            raise ValueError(f"1 to {TITLES_AT_ONCE} title ids at once")
        bad = [i for i in ids if not CORE_ID.match(i)]
        if bad:
            raise ValueError(f"{bad[0]!r} is not a title id")
        query = [("ids", ",".join(ids)), *_platform(platform)]
        return Call("GET", "/titles", _model(Titles), "titles", query)

    def title_changes(self, since: str | None, platform: str | None) -> Call[TitleChanges]:
        query = _platform(platform) + ([("since", since)] if since is not None else [])
        return Call("GET", "/titles/changes", _model(TitleChanges), "title changes", query)

    def homebrew(
        self,
        *,
        platform: str | None,
        q: str | None,
        kind: str | None,
        genre: str | None,
        page_size: int | None,
        cursor: str | None,
    ) -> Call[HomebrewPage]:
        query = _platform(platform) + _listing(page_size, cursor, q=q, kind=kind, genre=genre)
        return Call("GET", "/homebrew", _model(HomebrewPage), "homebrew", query)

    def homebrew_entry(self, homebrew_id: str, platform: str | None) -> Call[HomebrewEntry]:
        if not HOMEBREW_ID.match(homebrew_id):
            raise ValueError(f"{homebrew_id!r} is not a homebrew id")
        return Call(
            "GET",
            "/homebrew/" + quote(homebrew_id, safe=""),
            _model(HomebrewEntry),
            "homebrew entry",
            _platform(platform),
        )

    def homebrew_updates(
        self,
        installed: Iterable[InstalledHomebrew | tuple[str, int]],
        *,
        platform: str | None,
        page_size: int | None,
        cursor: str | None,
    ) -> Call[HomebrewPage]:
        if platform is None and self.platform is None:
            raise ValueError("homebrew updates need a platform (SPEC.md § 8.5)")
        items = [i if isinstance(i, InstalledHomebrew) else InstalledHomebrew(id=i[0], build=i[1]) for i in installed]
        doc = HomebrewUpdatesRequest(schema=SCHEMA, installed=items).to_json()
        return Call(
            "POST",
            "/homebrew/updates",
            _model(HomebrewPage),
            "homebrew updates",
            _platform(platform) + _listing(page_size, cursor),
            doc,
        )

    def cheats(self, *, title_id: str | None, build_id: str | None, platform: str | None) -> Call[CheatSets]:
        query = _platform(platform) + _listing(None, None, title_id=title_id, build_id=build_id)
        return Call("GET", "/cheats", _model(CheatSets), "cheats", query)

    def cheat_url(self, cheat_id: str) -> str:
        if self.base is None:
            raise LanternError("no base yet: read the handshake first")
        return self.root + self.base + "/v1/cheats/" + quote(cheat_id, safe="")

    # Pairing (SPEC.md § 5.2, § 5.4, § 5.5).

    def pairing(
        self,
        device: str,
        scopes: Sequence[str],
        key: DeviceKey | None,
        invitation: str | None,
        app: ClientApp | None = None,
        *,
        agreed: Sequence[str] | None = None,
        agreed_services: Sequence[str] | None = None,
    ) -> Call[PairingCode]:
        _device_text(device, "device")
        if not scopes:
            raise ValueError("ask for one scope at least")
        agreed = self.agreed_for(agreed)
        agreed_services = self.agreed_services_for(scopes, agreed_services)
        doc = PairingRequest(
            schema=SCHEMA,
            device=device,
            scopes=list(dict.fromkeys(scopes)),
            key=DeviceKeyDocument(alg="ed25519", public_key=key.public_b64) if key is not None else None,
            invitation=invitation,
            app=app,
            agreed=agreed,
            agreed_services=agreed_services,
        ).to_json()
        return Call("POST", "/pairing", _model(PairingCode), "pairing", body=doc, anonymous=True)

    def agreed_for(self, agreed: Sequence[str] | None) -> list[str] | None:
        """What a pairing request says in `agreed`, by the handshake's `asks`: nothing to a server that requires
        nothing (L-5.10-72), the required choices its user agreed to otherwise. NotAgreed, before anything is
        sent, where the server requires a choice that this version does not know (L-5.10-71), or a use that
        `agreed` lacks (L-5.10-70): a section may lack, which the app may not read."""
        said = read_asks(self.hello.asks if self.hello is not None else None)
        if said.older:
            raise NotAgreed("older")
        if not said.required:
            return None
        accepted = set(agreed or ())
        if agreed is None or any(c in telemetering.USES and c not in accepted for c in said.required):
            raise NotAgreed("refused")
        return [c for c in said.required if c in accepted]

    def agreed_services_for(self, scopes: Sequence[str], agreed_services: Sequence[str] | None) -> list[str] | None:
        """What a pairing request says in `agreed_services`: nothing to a server that requires no service of those
        asked for (L-5.12-8), the required ones its user agreed to otherwise. NotAgreed, before anything is sent,
        where the server requires a service that this version does not know (L-5.12-7), or one that
        `agreed_services` lacks (L-5.12-13)."""
        asks = self.hello.asks if self.hello is not None else None
        plan = services_plan(asks, scopes, agreed_services or ())
        if plan.why is not None:
            raise NotAgreed(plan.why)
        return None if plan.agreed_services is None else list(plan.agreed_services)

    def poll(self, url: str, signer: RequestSigner | None) -> Call[PairingToken | PairingWaiting]:
        """One poll: the token's document once approved; while waiting (202), the body the server gave, if any."""
        read: Callable[[JSONValue], PairingToken | PairingWaiting] = _model(PairingToken)
        return Call(
            "GET",
            "",
            read,
            "pairing poll",
            url=self.on_origin(url, "pairing poll"),
            empty_statuses=(202,),
            empty=_waiting,
            empty_body=_waiting_with,
            anonymous=True,
            signer=signer,
        )

    # Saves (SPEC.md § 9).

    def saves(self, title_id: str | None, platform: str | None) -> Call[Saves]:
        query = _platform(platform) + _listing(None, None, title_id=title_id)
        return Call("GET", "/saves", _model(Saves), "saves", query)

    def save_path(self, title_id: str, save_id: str | None = None) -> str:
        if not CORE_ID.match(title_id) or (save_id is not None and not CORE_ID.match(save_id)):
            raise ValueError("a title id and a save id are 1 to 128 letters, digits, '.', '_' and '-'")
        return "/saves/" + quote(title_id, safe="") + ("/" + quote(save_id, safe="") if save_id is not None else "")

    def save_post(
        self,
        title_id: str,
        data: bytes,
        *,
        kind: str | None,
        slot: str | None,
        game_version_code: int | None,
        profile: str | None,
        note: str | None,
        platform: str | None,
        key_id: str | None = None,
        parents: Sequence[str] | None = None,
        sealed: str | None = None,
    ) -> Call[Save]:
        """A save in one request (SPEC.md § 9.2): the zip, its Content-Digest, and its fields as headers;
        with `key_id`, a backup encrypted on the device (§ 9.4), its bytes the encrypted ones. `parents` (None says
        nothing, an empty list that it starts a line) and `sealed` (§ 9.6)."""
        self._needs_platform(platform, "writing a save")
        self._needs_new_saves()
        headers = {"Content-Type": "application/zip", "Content-Digest": format_digest(sha256_hex(data))}
        if key_id is not None:
            if len(key_id) != 16 or any(c not in "0123456789abcdef" for c in key_id):
                raise ValueError("a key id is 16 lower-case hex digits")
            headers["Content-Type"] = "application/octet-stream"
            headers["Lantern-Save-Encryption"] = e2e.encryption_header(key_id)
        if kind is not None:
            headers["Lantern-Save-Kind"] = _ascii_word(kind, "kind")
        if slot is not None:
            headers["Lantern-Save-Slot"] = _ascii_word(slot, "slot")
        if game_version_code is not None:
            if game_version_code < 0:
                raise ValueError("game_version_code is 0 or more")
            headers["Lantern-Game-Version"] = str(game_version_code)
        if profile is not None:
            headers["Lantern-Profile"] = _header_text(profile, PROFILE, "profile")
        if note is not None:
            headers["Lantern-Note"] = _header_text(note, NOTE, "note")
        if parents is not None:
            ids = save_parents(parents)
            if ids == ["none"]:
                raise ValueError("a single parent named none cannot be said in a header: upload this backup")
            headers["Lantern-Save-Parents"] = ",".join(ids) or "none"
        if sealed is not None:
            if not sealed or any(c not in _BASE64 for c in sealed):
                raise ValueError("sealed is Base64")
            headers["Lantern-Save-Sealed"] = sealed
        return Call(
            "POST",
            self.save_path(title_id),
            _model(Save),
            "save",
            _platform(platform),
            raw=data,
            headers=headers,
            statuses=(201,),
        )

    def saves_open(self) -> bool:
        """Whether the server takes new saves from this caller (SPEC.md § 9.1)."""
        if not self.offers("saves"):
            return False
        limits = self.hello.limits if self.hello is not None else None
        return limits is None or limits.saves_new is not False

    def _needs_new_saves(self) -> None:
        """Refuses, before anything leaves, a save for a server closed to new ones (L-9.1-5)."""
        limits = self.hello.limits if self.hello is not None else None
        if limits is not None and limits.saves_new is False:
            raise LanternError("the server takes no more saves; those it has can be read and erased")

    def upload_open(self, title_id: str, request: UploadRequest, platform: str | None) -> Call[Upload]:
        self._needs_platform(platform, "writing a save")
        self._needs_new_saves()
        return Call(
            "POST",
            self.save_path(title_id) + "/uploads",
            _model(Upload),
            "upload",
            _platform(platform),
            body=request.to_json(),
            statuses=(201,),
        )

    def upload_chunk(self, upload: str, offset: int, chunk: bytes) -> Call[int | Save]:
        """One chunk (SPEC.md § 9.3): the server's new offset (204), or the save once the last arrived (201)."""
        read: Callable[[JSONValue], int | Save] = _model(Save)
        return Call(
            "PATCH",
            "",
            read,
            "upload chunk",
            url=self.on_origin(upload, "upload"),
            raw=chunk,
            headers={
                "Content-Type": "application/offset+octet-stream",
                "Upload-Offset": str(offset),
                "Content-Digest": format_digest(sha256_hex(chunk)),
            },
            statuses=(201,),
            empty_statuses=(204,),
            empty=_upload_offset,
        )

    def upload_state(self, upload: str) -> Call[UploadState]:
        """HEAD of an upload: where to resume (Upload-Offset), its length, and its chunk size."""
        read: Callable[[JSONValue], UploadState] = _reject  # type: ignore[assignment]
        return Call(
            "HEAD",
            "",
            read,
            "upload state",
            url=self.on_origin(upload, "upload"),
            statuses=(),
            empty_statuses=(200, 204),
            empty=_upload_state,
        )

    def delete(self, url: str, what: str) -> Call[None]:
        return Call(
            "DELETE", "", _reject, what, url=self.on_origin(url, what), statuses=(), empty_statuses=(204,), empty=_none
        )

    # An app's own backups (SPEC.md § 9.5).

    def app_backups(
        self, homebrew: str | None, platform: str | None, page_size: int | None, cursor: str | None
    ) -> Call[AppBackups]:
        if homebrew is not None:
            self.app_backup_path(homebrew)
        query = _platform(platform) + _listing(page_size, cursor, homebrew=homebrew)
        return Call("GET", "/app-backups", _model(AppBackups), "app backups", query)

    @staticmethod
    def app_backup_path(homebrew: str, backup_id: str | None = None) -> str:
        if not HOMEBREW_ID.match(homebrew) or (backup_id is not None and not CORE_ID.match(backup_id)):
            raise ValueError("an app's backup is named by its homebrew's id and a backup id")
        return "/app-backups/" + quote(homebrew, safe="") + ("" if backup_id is None else "/" + quote(backup_id))

    def app_backups_open(self) -> bool:
        """Whether the server takes new backups of an app from this caller (SPEC.md § 9.5)."""
        if not self.offers("app_backups"):
            return False
        limits = self.hello.limits if self.hello is not None else None
        return limits is None or limits.app_backups_new is not False

    def app_backup_parts(self) -> str | None:
        """How the server asks what an app's backup holds: "optional", "proposed", "required", or None when it takes
        none of it (SPEC.md § 9.5)."""
        limits = self.hello.limits if self.hello is not None else None
        asked = limits.app_backup_parts if limits is not None else None
        return asked if asked in APP_BACKUP_PARTS else None

    def app_backup_post(
        self,
        homebrew: str,
        sealed: bytes,
        platform: str | None,
        parts: Sequence[str] | None = None,
        app_version: str | None = None,
    ) -> Call[AppBackup]:
        """Bytes already encrypted, and nothing else about them but the scheme, the key's id and, when the server
        asks and the user agreed, the kinds of data and the app's version (L-9.5-3, L-9.5-26)."""
        path = self.app_backup_path(homebrew)
        self._needs_platform(platform, "an app's backup")
        if not self.offers("app_backups"):  # L-9.5-2
            raise LanternError("the server does not offer this account the apps' own backups")
        if not self.app_backups_open():  # L-9.5-23
            raise LanternError("the server takes no new backup of an app; those it has can be read and erased")
        key_id = e2e.key_id_of(sealed, app=True)  # refuses what is not encrypted, before anything leaves
        if len(sealed) < e2e.HEADER + e2e.TAG:
            raise e2e.RefusedBackup("not a whole encrypted backup")
        told: dict[str, str] = {}
        if parts is not None or app_version is not None:  # L-9.5-30, L-9.5-31
            ids = list(parts or ())
            if (
                app_version is None
                or not APP_VERSION.match(app_version)
                or not 1 <= len(ids) <= 32
                or len(set(ids)) != len(ids)
                or not all(APP_PART_ID.match(p) for p in ids)
            ):
                raise ValueError("parts are 1 to 32 ids, each once, with app_version, 1 to 64 printable characters")
            if self.app_backup_parts() is not None:
                told = {"Lantern-App-Backup-Parts": ", ".join(ids), "Lantern-App-Version": app_version}
        if not told and self.app_backup_parts() == "required":  # L-9.5-28
            raise LanternError("the server keeps no backup of an app unless told what kinds of data it holds")
        limits = self.hello.limits if self.hello is not None else None
        most = limits.app_backup_size if limits is not None else None
        if most is not None and len(sealed) > most:
            raise ValueError(f"an app's backup is {most} bytes at most on this server")
        return Call(
            "POST",
            path,
            _model(AppBackup),
            "app backup",
            _platform(platform),
            raw=sealed,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Digest": format_digest(sha256_hex(sealed)),
                "Lantern-Save-Encryption": e2e.encryption_header(key_id, app=True),
                **told,
            },
            statuses=(200, 201),
        )

    @staticmethod
    def check_app_backup(homebrew: str, backup: AppBackup, key: e2e.SaveKey) -> None:
        """Refuses, before anything is downloaded, an entry that this key cannot open for this homebrew
        (L-9.5-15)."""
        if backup.homebrew != homebrew:
            raise e2e.RefusedBackup("a backup of another homebrew")
        if backup.encryption.scheme != e2e.APP_SCHEME:
            raise e2e.RefusedBackup(f"not a backup encrypted with {e2e.APP_SCHEME}")
        if backup.encryption.key_id != key.key_id:
            raise e2e.RefusedBackup(f"a backup of the key {backup.encryption.key_id}, not of {key.key_id}")
        if backup.size > APP_BACKUP_MOST:
            raise e2e.RefusedBackup(f"an app's backup is {APP_BACKUP_MOST} bytes at most")

    def app_backups_erase(self, homebrew: str, backup_id: str | None, platform: str | None) -> Call[None]:
        """One backup of a homebrew, or all of them."""
        return Call(
            "DELETE",
            self.app_backup_path(homebrew, backup_id),
            _reject,
            "app backups",
            _platform(platform),
            statuses=(),
            empty_statuses=(204,),
            empty=_none,
        )

    # One account's devices together (SPEC.md § 28): lantern.groups seals and reads what is exchanged.

    @staticmethod
    def group_path(homebrew: str, rest: str = "") -> str:
        if not HOMEBREW_ID.match(homebrew):
            raise ValueError("a group is named by its homebrew's id")
        return "/groups/" + quote(homebrew, safe="") + rest

    def _needs_groups(self) -> None:
        if not self.offers("groups"):  # L-28-2
            raise LanternError("the server does not offer this account its devices' groups")

    def group_exchange(
        self, homebrew: str, documents: Sequence[SealedDocument], since: str | None = None
    ) -> Call[GroupExchange]:
        path = self.group_path(homebrew)
        self._needs_groups()
        if len(documents) > NAMES_LIMIT or len({d.name for d in documents}) != len(documents):
            raise ValueError(f"an exchange sends at most {NAMES_LIMIT} documents, each name once")
        for d in documents:  # nothing in clear leaves (L-28-9)
            if not (is_name(d.name) and 1 <= d.seq <= SEQ_LIMIT and SEALED_LEAST <= len(d.sealed) <= SEALED_LIMIT):
                raise ValueError(f"not a document of a group: {d.name[:40]!r}")
            if key_id_of(d.sealed) is None:
                raise ValueError(f"{d.name}: not sealed (GroupKey.seal)")
        body: JSONObject = {"schema": SCHEMA, "documents": [d.to_json() for d in documents]}
        if since is not None:
            body["since"] = since
        return Call("POST", path, _model(GroupExchange), "group exchange", body=body)

    def group_erase(self, homebrew: str, *, every_device: bool) -> Call[None]:
        """What this device keeps in a group, or what every device of the account keeps there."""
        path = self.group_path(homebrew, "" if every_device else "/devices/current")
        self._needs_groups()
        return Call("DELETE", path, _reject, "group", statuses=(), empty_statuses=(204,), empty=_none)

    def groups_open(self) -> bool:
        """Whether the server takes a device that keeps nothing in a group yet (L-28-5)."""
        if not self.offers("groups"):
            return False
        limits = self.hello.limits if self.hello is not None else None
        return limits is None or limits.groups_new is not False

    # Cheats, written (SPEC.md § 10).

    @staticmethod
    def cheat_write(
        platform: str, title_id: str, text: str, *, build_id: str | None, source: str | None, note: str | None
    ) -> JSONObject:
        if not is_platform(platform) or not CORE_ID.match(title_id):
            raise ValueError("a platform's name and a title id")
        if build_id is not None and not BUILD_ID.match(build_id):
            raise ValueError("build_id is 1 to 64 letters, digits, '.', '_' and '-'")
        if len(text.encode()) > CHEAT_SET:
            raise ValueError(f"a cheat set is {CHEAT_SET} bytes at most")
        doc = CheatWrite(
            schema=SCHEMA, platform=platform, title_id=title_id, build_id=build_id, source=source, note=note, text=text
        )
        return doc.to_json()

    def cheat_create(self, doc: JSONObject) -> Call[CheatSet]:
        return Call("POST", "/cheats", _model(CheatSet), "cheat set", body=doc, statuses=(201,))

    def cheat_replace(self, cheat_id: str, doc: JSONObject) -> Call[None]:
        return Call(
            "PUT",
            "/cheats/" + quote(cheat_id, safe=""),
            _reject,
            "cheat set",
            body=doc,
            statuses=(),
            empty_statuses=(204,),
            empty=_none,
        )

    # Requests (SPEC.md § 11).

    def requests(self, platform: str | None) -> Call[TitleRequests]:
        return Call("GET", "/requests", _model(TitleRequests), "requests", _platform(platform))

    def request_create(self, title_id: str, platform: str | None) -> Call[TitleRequest]:
        if not CORE_ID.match(title_id):
            raise ValueError(f"{title_id!r} is not a title id")
        if platform is not None and not is_platform(platform):
            raise ValueError(f"{platform!r} is not a platform's name")
        doc = RequestCreate(schema=SCHEMA, platform=platform, title_id=title_id).to_json()
        return Call("POST", "/requests", _model(TitleRequest), "request", body=doc, statuses=(200, 201))

    def icon_request(self) -> tuple[ServerIcon, Request] | None:
        """The server's icon and the request for it, on its origin and without credentials; None without an icon,
        or with one no client reads (above 256 KiB, L-4.2-13)."""
        about = self.hello.about if self.hello is not None else None
        icon = about.icon if about is not None else None
        if icon is None or not 0 < icon.size <= ICON_LIMIT:
            return None
        try:
            url = self.on_origin(icon.url, "icon")
        except UnexpectedResponse:
            return None
        return icon, self.prepare("GET", url, headers={"Accept": icon.type}, anonymous=True)

    # One's own account (SPEC.md § 5.8).

    def account(self) -> Call[AccountDetails]:
        return Call("GET", "/account", _model(AccountDetails), "account")

    def account_devices(self, page_size: int | None, cursor: str | None) -> Call[AccountDevices]:
        return Call("GET", "/account/devices", _model(AccountDevices), "devices", _listing(page_size, cursor))

    def account_update_device(self, device: str | None, app: ClientApp | None) -> Call[AccountDevice]:
        if device is None and app is None:
            raise ValueError("give the device's new name, the app, or both")
        doc = AccountDeviceUpdate(
            schema=SCHEMA, device=_device_text(device, "device") if device is not None else None, app=app
        )
        return Call("PATCH", "/account/devices/current", _model(AccountDevice), "device", body=doc.to_json())

    def account_sign_out(self) -> Call[None]:
        return self._deletion("/account/devices/current", "sign-out")

    def account_activity(self, page_size: int | None, cursor: str | None) -> Call[AccountActivity]:
        return Call("GET", "/account/activity", _model(AccountActivity), "activity", _listing(page_size, cursor))

    def account_erase_activity(self) -> Call[None]:
        return self._deletion("/account/activity", "activity")

    def account_update(self, views: bool) -> Call[AccountDetails]:
        doc = AccountUpdate(schema=SCHEMA, views=views)
        return Call("PATCH", "/account", _model(AccountDetails), "account", body=doc.to_json())

    @staticmethod
    def _empty(
        method: str,
        path: str,
        what: str,
        *,
        body: JSONObject | None = None,
        raw: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> Call[None]:
        """A call answered without a document (204)."""
        return Call(
            method,
            path,
            _reject,
            what,
            body=body,
            raw=raw,
            headers=headers or {},
            statuses=(),
            empty_statuses=(204,),
            empty=_none,
        )

    @staticmethod
    def _deletion(path: str, what: str) -> Call[None]:
        return Call("DELETE", path, _reject, what, statuses=(), empty_statuses=(204,), empty=_none)

    # Telemetry (SPEC.md § 5.10).

    @staticmethod
    def telemetry_path(console: str | None = None, homebrew: str | None = None, choice: str | None = None) -> str:
        if console is None or homebrew is None:
            if console is not None or homebrew is not None or choice is not None:
                raise ValueError("telemetry is named by a console's id and an app's, both, or by neither for all of it")
            return "/telemetry"
        if not telemetering.CONSOLE_ID.match(console):
            raise ValueError("a console's id is 22 to 64 letters, digits, '_' and '-': see new_console_id()")
        if not HOMEBREW_ID.match(homebrew):
            raise ValueError(f"{homebrew!r} is not a homebrew's id")
        if choice is not None and choice not in (*telemetering.USES, *telemetering.SECTIONS):
            raise ValueError(f"{choice!r} is neither a use nor a section of telemetry")
        path = f"/telemetry/{quote(console, safe='')}/{quote(homebrew, safe='')}"
        return path if choice is None else f"{path}/{choice}"

    def telemetry(self, page_size: int | None, cursor: str | None) -> Call[TelemetryEntries]:
        query = _listing(page_size, cursor)
        return Call("GET", self.telemetry_path(), _model(TelemetryEntries), "telemetry", query)

    def telemetry_entry(self, console: str, homebrew: str) -> Call[TelemetryEntry]:
        return Call("GET", self.telemetry_path(console, homebrew), _model(TelemetryEntry), "telemetry")

    def telemetry_put(
        self, console: str, homebrew: str, document: Telemetry, agreed: telemetering.Agreement, platform: str | None
    ) -> Call[TelemetryEntry]:
        """Checked again against the agreement and what the server announces: what goes beyond either does not leave."""
        path = self.telemetry_path(console, homebrew)
        self._needs_platform(platform, "telemetry")
        send = telemetering.plan_of(self.hello, agreed).send if self.hello is not None else None
        if send is None:
            raise LanternError("no telemetry leaves: the server does not offer it, or its user did not agree")
        doc: JSONObject = {"schema": SCHEMA, **telemetering.read(document.to_json())}
        if not (
            document.consent == agreed.consent
            and set(document.uses) <= set(send.uses)
            and set(telemetering.SECTIONS) & doc.keys() <= set(send.sections)
            and ("history" not in document.uses or not telemetering.longer(document.history_days, send.history_days))
            and ("rankings" not in document.uses or document.rankings_accounts == send.rankings_accounts)
            and set(telemetering.SECTIONS) & doc.keys() <= set(telemetering.needed(document.uses))
        ):
            raise LanternError("this telemetry is not what its user agreed to: make it with telemetry.document()")
        limits = self.hello.limits if self.hello is not None else None
        most = limits.telemetry_size if limits is not None else None
        size = len(json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode())
        if most is not None and size > most:
            raise ValueError(f"a telemetry document is {most} bytes at most on this server, not {size}")
        return Call(
            "PUT",
            path,
            _model(TelemetryEntry),
            "telemetry",
            _platform(platform),
            body=doc,
            statuses=(200, 201),
        )

    def telemetry_stop(self, console: str | None, homebrew: str | None, choice: str | None) -> Call[None]:
        return self._deletion(self.telemetry_path(console, homebrew, choice), "telemetry")

    # Messages (SPEC.md § 5.9).

    def _message_text(self, body: str, client_id: str) -> None:
        """What a server would refuse is refused before it is sent (L-5.9-6); the size is counted in bytes of
        UTF-8, against the server's own limit once its handshake is read."""
        if not body.strip() or any(unicodedata.category(ch) == "Cc" and ch != "\n" for ch in body):
            raise ValueError("a message is a plain text, not blank, its only control character the line feed")
        limits = self.hello.limits if self.hello is not None else None
        size = limits.message_size if limits is not None else None
        if size is not None and len(body.encode()) > size:
            raise ValueError(f"a message is {size} bytes of UTF-8 at most on this server")
        if not _CLIENT_ID.fullmatch(client_id):
            raise ValueError("client_id is 16 to 64 letters, digits, '_' and '-': see new_client_id()")

    def messages(self, page_size: int | None, cursor: str | None) -> Call[Messages]:
        return Call("GET", "/messages", _model(Messages), "messages", _listing(page_size, cursor))

    def message_send(
        self, body: str, client_id: str, language: str | None, reply_to: str | None, subject: MessageSubject | None
    ) -> Call[Message]:
        self._message_text(body, client_id)
        doc = MessageCreate(
            schema=SCHEMA, client_id=client_id, body=body, language=language, reply_to=reply_to, subject=subject
        )
        return Call("POST", "/messages", _model(Message), "message", body=doc.to_json(), statuses=(200, 201))

    def messages_read(self, up_to: str | None = None, seen: Sequence[str] | None = None) -> Call[None]:
        if seen is not None and not 1 <= len(seen) <= SEEN_AT_ONCE:
            raise ValueError(f"1 to {SEEN_AT_ONCE} messages are said seen at once")
        return Call(
            "POST",
            "/messages/read",
            _reject,
            "messages read",
            body=MessageRead(schema=SCHEMA, up_to=up_to, seen=list(seen) if seen is not None else None).to_json(),
            statuses=(),
            empty_statuses=(204,),
            empty=_none,
        )

    def message_remove(self, message_id: str) -> Call[None]:
        if not message_id or len(message_id) > 128:
            raise ValueError("an id is 1 to 128 characters")
        return self._deletion("/messages/" + quote(message_id, safe=""), "message")

    def message_answer(self, message_id: str, choice: str) -> Call[None]:
        if not message_id or len(message_id) > 128:
            raise ValueError("an id is 1 to 128 characters")
        return self._empty(
            "PUT",
            f"/messages/{quote(message_id, safe='')}/answer",
            "answer",
            body=MessageAnswer(schema=SCHEMA, choice=choice).to_json(),
        )

    def message_image_request(self, image: MessageImage) -> Request | None:
        """The request for a message's image, on the server's origin alone; None for one no client reads (L-5.9-38)."""
        if not 0 < image.size <= IMAGE_LIMIT:
            return None
        try:
            url = self.on_origin(image.url, "image")
        except UnexpectedResponse:
            return None
        return self.prepare("GET", url, headers={"Accept": image.type})

    def admin_messages(self, user: str | None, page_size: int | None, cursor: str | None) -> Call[AdminMessages]:
        return Call("GET", "/admin/messages", _model(AdminMessages), "messages", _listing(page_size, cursor, user=user))

    @staticmethod
    def more_than_a_text(doc: AdminMessageCreate) -> bool:
        """Whether an administrator's message holds what only some servers take: their handshake says it."""
        parts = (doc.display, doc.rich, doc.image, doc.actions)
        return any(p is not None for p in parts) or doc.level not in (None, "info", "important")

    def _message_parts(self, doc: AdminMessageCreate) -> None:
        """Refuses what this server does not announce: an older one would drop it in silence, and what is sent to
        everyone cannot be taken back (L-5.9-27)."""
        limits = (self.hello.limits if self.hello is not None else None) or Limits()

        def announced(name: str, value: str | None, known: Sequence[str] | None) -> None:
            if value is not None and value not in (known or ()):
                raise LanternError(f"this server does not take the {name} {value!r} in a message")

        announced("level", doc.level, limits.message_levels or ("info", "important"))
        announced("display", doc.display, limits.message_displays)
        for action in doc.actions or ():
            announced("button", action.kind, limits.message_actions)
        if doc.image is not None and not limits.message_image:
            raise LanternError("this server takes no image in a message")
        if doc.rich is not None:
            if not limits.message_rich:
                raise LanternError("this server takes no text in blocks")
            if not 1 <= len(doc.rich) <= limits.message_rich:
                raise ValueError(f"a text is 1 to {limits.message_rich} blocks on this server")
            if plain_rich(doc.rich) != doc.body:
                raise ValueError("body is the plain text of rich: see lantern.messages.plain_rich()")
        if doc.display in ("banner", "poster") and doc.expires is None:
            raise ValueError("a banner or a poster needs expires")

    def admin_message_image(self, data: bytes) -> tuple[str, Call[None]]:
        """An image's SHA-256, and the call that sends it."""
        limits = self.hello.limits if self.hello is not None else None
        most = limits.message_image if limits is not None else None
        if not most:
            raise LanternError("this server takes no image in a message")
        if len(data) > most:
            raise ValueError(f"an image is {most} bytes at most on this server")
        shape = image_shape(data)
        if shape is None:
            raise ValueError("an image is a PNG or a JPEG")
        sha256 = sha256_hex(data)
        headers = {"Content-Type": shape.type}
        return sha256, self._empty("PUT", "/admin/messages/images/" + sha256, "image", raw=data, headers=headers)

    def admin_message_recipients(
        self, message_id: str, page_size: int | None, cursor: str | None
    ) -> Call[AdminMessageRecipients]:
        if not message_id or len(message_id) > 128:
            raise ValueError("an id is 1 to 128 characters")
        path = f"/admin/messages/{quote(message_id, safe='')}/recipients"
        return Call("GET", path, _model(AdminMessageRecipients), "recipients", _listing(page_size, cursor))

    def admin_message_send(self, doc: AdminMessageCreate) -> Call[Message]:
        if (doc.user is None) == (doc.everyone is None):
            raise ValueError("a message goes to one account (user) or to everyone, not both")
        if doc.everyone is not None and doc.reply_to is not None:
            raise ValueError("an announcement answers no message")
        self._message_text(doc.body, doc.client_id)
        if self.more_than_a_text(doc):
            self._message_parts(doc)
        return Call("POST", "/admin/messages", _model(Message), "message", body=doc.to_json(), statuses=(200, 201))

    # Games left for a console (SPEC.md § 23).

    def pickup_consoles(self, platform: str | None, page_size: int | None, cursor: str | None) -> Call[PickupConsoles]:
        query = _platform(platform) + _listing(page_size, cursor)
        return Call("GET", "/pickups/consoles", _model(PickupConsoles), "pickup consoles", query)

    def pickup_accept(self, accept: str, platform: str | None) -> Call[PickupConsole]:
        if accept not in ACCEPTS:
            raise ValueError(f"accept is one of {', '.join(ACCEPTS)}")
        if platform is None and self.platform is None:
            raise ValueError("a console says what it does with a pickup for a platform (SPEC.md § 23.1)")
        body = PickupConsoleUpdate(schema=SCHEMA, accept=accept).to_json()
        return Call(
            "PUT",
            "/pickups/consoles/current",
            _model(PickupConsole),
            "pickup console",
            _platform(platform),
            body=body,
        )

    def pickups(
        self, console: str | None, state: str | None, platform: str | None, page_size: int | None, cursor: str | None
    ) -> Call[Pickups]:
        if state not in (None, "open", *STATES):
            raise ValueError(f"state is open, or one of {', '.join(STATES)}")
        query = _platform(platform) + _listing(page_size, cursor, console=console, state=state)
        return Call("GET", "/pickups", _model(Pickups), "pickups", query)

    def pickup_leave(
        self, platform: str, title_ids: Iterable[str], consoles: Iterable[str] | None, client_id: str
    ) -> Call[PickupCreated]:
        """What a server would refuse is refused before it is sent (L-23.2-1)."""
        if isinstance(title_ids, str) or isinstance(consoles, str):
            raise ValueError("title_ids and consoles are lists")
        ids, to = list(title_ids), None if consoles is None else list(consoles)
        if not is_platform(platform) or not served(platform):
            raise ValueError(f"{platform!r} is not a platform whose games are left for a console")
        if not 1 <= len(ids) <= TITLES_LIMIT or len(set(ids)) != len(ids):
            raise ValueError(f"1 to {TITLES_LIMIT} title ids, each once")
        if bad := next((t for t in ids if not title_id_ok(platform, t)), None):
            raise ValueError(f"{bad!r} is not a title id of {platform}")
        if to is not None and (not 1 <= len(to) <= CONSOLES_LIMIT or len(set(to)) != len(to) or not all(to)):
            raise ValueError(f"1 to {CONSOLES_LIMIT} ids of consoles, each once, or None for all of them")
        if not _CLIENT_ID.fullmatch(client_id):
            raise ValueError("client_id is 16 to 64 letters, digits, '_' and '-': see new_client_id()")
        doc = PickupCreate(
            schema=SCHEMA,
            client_id=client_id,
            platform=platform,
            title_ids=ids,
            consoles=to,
            all=True if to is None else None,
        )
        return Call("POST", "/pickups", _model(PickupCreated), "pickups", body=doc.to_json(), statuses=(200, 201))

    @staticmethod
    def _pickup_path(pickup_id: str) -> str:
        if not pickup_id or len(pickup_id) > 512:
            raise ValueError("an id is 1 to 512 characters")
        return "/pickups/" + quote(pickup_id, safe="")

    def pickup_state(self, pickup_id: str, state: str, reason: str | None) -> Call[Pickup]:
        if not said_ok(state, reason):
            raise ValueError(f"a console does not say {state!r} with the reason {reason!r} (SPEC.md § 23.3)")
        body = PickupState(schema=SCHEMA, state=state, reason=reason).to_json()
        return Call("PUT", self._pickup_path(pickup_id) + "/state", _model(Pickup), "pickup", body=body)

    def pickup_withdraw(self, pickup_id: str) -> Call[None]:
        return self._deletion(self._pickup_path(pickup_id), "pickup")

    # Administration (SPEC.md § 5.7).

    def admin_users(self, page_size: int | None, cursor: str | None) -> Call[AdminUsers]:
        return Call("GET", "/admin/users", _model(AdminUsers), "accounts", _listing(page_size, cursor))

    def admin_create_user(self, name: str, scopes: Sequence[str], state: str | None) -> Call[AdminUser]:
        doc = AdminUserCreate(schema=SCHEMA, name=name, scopes=list(scopes), state=state).to_json()
        return Call("POST", "/admin/users", _model(AdminUser), "account", body=doc, statuses=(201,))

    def admin_update_user(self, name: str, state: str | None, scopes: Sequence[str] | None) -> Call[AdminUser]:
        if state is None and scopes is None:
            raise ValueError("change the state, the scopes, or both")
        doc = AdminUserUpdate(schema=SCHEMA, state=state, scopes=list(scopes) if scopes is not None else None)
        return Call("PATCH", "/admin/users/" + quote(name, safe=""), _model(AdminUser), "account", body=doc.to_json())

    def admin_devices(self, user: str | None, page_size: int | None, cursor: str | None) -> Call[AdminDevices]:
        query = _listing(page_size, cursor, user=user)
        return Call("GET", "/admin/devices", _model(AdminDevices), "devices", query)

    def admin_pairings(self, page_size: int | None, cursor: str | None) -> Call[AdminPairings]:
        return Call("GET", "/admin/pairings", _model(AdminPairings), "pairings", _listing(page_size, cursor))

    def admin_decide(
        self,
        pairing_id: str,
        decision: str,
        user: str | None,
        scopes: Sequence[str] | None,
        rating_cap: RatingCap | None,
    ) -> Call[None]:
        if decision not in ("approve", "refuse"):
            raise ValueError("decision is approve or refuse")
        doc = AdminPairingDecision(
            schema=SCHEMA,
            decision=decision,
            user=user,
            scopes=list(scopes) if scopes is not None else None,
            rating_cap=rating_cap,
        )
        return Call(
            "POST",
            "/admin/pairings/" + quote(pairing_id, safe=""),
            _reject,
            "pairing decision",
            body=doc.to_json(),
            statuses=(),
            empty_statuses=(204,),
            empty=_none,
        )

    def admin_requests(
        self, status: str | None, user: str | None, platform: str | None, page_size: int | None, cursor: str | None
    ) -> Call[AdminRequests]:
        query = _listing(page_size, cursor, status=status, user=user, platform=platform)
        return Call("GET", "/admin/requests", _model(AdminRequests), "requests", query)

    def admin_decide_request(self, request_id: str, decision: str, reason: str | None) -> Call[TitleRequest]:
        """POST a decision on an open request (SPEC.md § 11): `decline` (with a `reason`, if any) or `done`."""
        if decision not in ("decline", "done") or (reason is not None and decision != "decline"):
            raise ValueError("decision is decline (with a reason, if any) or done")
        doc = AdminRequestDecision(schema=SCHEMA, decision=decision, reason=reason)
        return Call(
            "POST",
            "/admin/requests/" + quote(request_id, safe=""),
            _model(TitleRequest),
            "request",
            body=doc.to_json(),
        )

    def admin_invitations(self, page_size: int | None, cursor: str | None) -> Call[Invitations]:
        return Call("GET", "/admin/invitations", _model(Invitations), "invitations", _listing(page_size, cursor))

    def admin_create_invitation(self, doc: InvitationCreate) -> Call[Invitation]:
        return Call("POST", "/admin/invitations", _model(Invitation), "invitation", body=doc.to_json(), statuses=(201,))

    def admin_delete_user(self, name: str, confirm: str) -> Call[None]:
        """DELETE an account (SPEC.md § 5.7): `confirm` repeats its name, as its user typed it."""
        if not name or len(name) > 64:
            raise ValueError("an account's name is 1 to 64 characters")
        return Call(
            "DELETE",
            "/admin/users/" + quote(name, safe=""),
            _reject,
            "account deletion",
            [("confirm", confirm)],
            statuses=(),
            empty_statuses=(204,),
            empty=_none,
        )

    # Events (SPEC.md § 18).

    def events_request(self, since: str | None, platform: str | None) -> Request:
        """The request that opens a stream (SPEC.md § 18.1): resumed after `since` with Last-Event-ID."""
        url = self.v1("/events")
        query = _platform(platform)
        if query:
            url += "?" + urlencode(query, quote_via=quote)
        headers = {"Accept": "text/event-stream", "Cache-Control": "no-store"}
        if since is not None:
            if not since or len(since) > 1024 or any(ord(c) < 32 for c in since):
                raise ValueError("an event id is a token of /v1/changes")
            headers["Last-Event-ID"] = since
        return self.prepare("GET", url, headers=headers)

    def wait_changes(self, since: str, wait: int, platform: str | None, timeout: float) -> Call[Changes]:
        """A long poll (SPEC.md § 18.3): the changes and events after `since`, answered as soon as one comes
        or after `wait` seconds (lowered to the server's `limits.wait`)."""
        if wait < 0:
            raise ValueError("wait is a number of seconds, from 0")
        limits = self.hello.limits if self.hello is not None else None
        if limits is not None and limits.wait is not None:
            wait = min(wait, limits.wait)
        query = [*_platform(platform), ("since", since), ("wait", str(wait))]
        return Call("GET", "/changes", _model(Changes), "long poll", query, timeout=timeout + wait)

    # Grants (SPEC.md § 19.3).

    def grant(self, sha256: str, platform: str | None) -> Call[Grant]:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("a file is named by its SHA-256, lower-case hex")
        return Call("GET", "/grants/sha256/" + sha256, _model(Grant), "grant", _platform(platform))

    # Permits, for when the server is away (SPEC.md § 27).

    def device_key(self) -> DeviceKey:
        """The key that the token is bound to; ValueError without one, which a permit needs."""
        key = getattr(self.pipeline.signer, "key", None)
        if not isinstance(key, DeviceKey):
            raise ValueError("a permit is for a device whose token is bound to its key: give the client its key")
        return key

    def permit_terms(self) -> tuple[str, bytes, HandshakeOffline] | None:
        """(the server's uid, its grant key, what its handshake says of permits); None when it gives no permit."""
        hello = self.hello
        key = grant_key(hello.peers.key) if hello is not None and hello.peers is not None else None
        if hello is None or key is None or hello.offline is None or not self.offers("offline"):
            return None
        return hello.uid, key, hello.offline

    def permit_due(self, kept: KeptPermit | None) -> bool:
        """Whether to ask for a permit: once a day at most (§ 27.6), and when the server or its key changed."""
        terms = self.permit_terms()
        if kept is None or terms is None or (kept.uid, kept.key) != terms[:2]:
            return True
        return not kept.good(self.now()) or not 0 <= self.now() - kept.asked < PERMIT_EVERY

    def permit(self, platform: str | None) -> Call[JSONObject]:
        return Call("GET", "/offline", _object, "permit", _platform(platform))

    def permit_files(self, answer: JSONObject, platform: str | None) -> Call[JSONObject]:
        """The list that a permit stands for, at the address that § 27.2 gives it."""
        files = answer.get("files")
        root = str(files.get("url")).split("?", maxsplit=1)[0].rsplit("/", 1)[-1] if isinstance(files, dict) else ""
        if not SHA256.match(root):
            raise DocumentError("a permit without the list it stands for")
        return Call("GET", "/offline/files/" + root, _object, "a permit's files", _platform(platform))

    def permit_known(self, answer: JSONObject, kept: KeptPermit | None) -> list[JSONValue] | None:
        """The list already kept, when the new permit stands for the same one."""
        terms = self.permit_terms()
        found = read_permit(answer.get("permit"), *terms[:2]) if terms is not None else None
        return [*kept.files] if kept is not None and found is not None and found.root == kept.root else None

    def permit_kept(self, answer: JSONObject, files: JSONValue) -> KeptPermit:
        """What is kept of a permit and its list, once checked (L-27.2-2); IntegrityError when they are not right."""
        from lantern.errors import IntegrityError

        terms = self.permit_terms()
        if terms is None:
            raise IntegrityError("the server gives no permits any more")
        uid, key, said = terms
        text, now = answer.get("permit"), self.now()
        device_key = self.device_key().public
        wrong = permit_problem(text, files, uid=uid, key=key, device_key=device_key, lifetime=said.lifetime, now=now)
        found = read_permit(text, uid, key)
        if wrong is not None or found is None:
            raise IntegrityError(f"{wrong}")
        listed = [str(f) for f in files] if isinstance(files, list) else []
        mirrors = read_mirrors(answer.get("mirrors"))
        return KeptPermit.of(str(text), found, key, listed, mirrors, peers=said.peers is True, asked=int(now))

    def withdrawn(self) -> Call[JSONValue]:
        return Call("GET", "/offline/withdrawn", lambda d: d, "what was withdrawn")

    def card(self, peer: str, spki: str) -> Call[OfflineCard]:
        body = OfflineCardRequest(schema=SCHEMA, peer=check_uid(peer), spki=spki).to_json()
        if not SHA256.match(spki):
            raise ValueError("spki is the SHA-256 of the certificate's key, in lower-case hex")
        return Call("PUT", "/offline/card", _model(OfflineCard), "card", body=body)

    def check_card(self, card: str, peer: str, spki: str) -> None:
        """IntegrityError for a card that no client would take."""
        from lantern.errors import IntegrityError

        terms = self.permit_terms()
        if terms is None or not vouched_for(
            card, uid=terms[0], key=terms[1], peer=peer, presented=spki, now=self.now()
        ):
            raise IntegrityError("the server's card is not one for this console")

    def card_drop(self) -> Call[None]:
        return self._deletion("/offline/card", "card")

    def check_grant(self, grant: Grant, sha256: str, size: int) -> None:
        """A grant the server gave, checked before it goes to a peer: of the file asked for, verifying by the
        handshake's `peers.key` for its uid, not expired by the server's clock. A grant that does not is
        refused (IntegrityError): a peer would refuse it too, and nothing else of the server goes to one."""
        from lantern.errors import IntegrityError

        hello = self.hello
        key = grant_key(hello.peers.key) if hello is not None and hello.peers is not None else None
        if hello is None or key is None:
            raise IntegrityError("the server gives no grant key (peers.key): it offers no grants")
        if grant.sha256 != sha256 or grant.size != size:
            raise IntegrityError(f"a grant for {grant.sha256[:16]}…, {grant.size} bytes: not the file asked for")
        found = read_grant(grant.grant, {hello.uid: key}, now=self.now())
        if found is None or found.sha256 != sha256 or found.size != size:
            raise IntegrityError("a grant that does not verify by peers.key, names another file, or expired")

    # Differential updates (SPEC.md § 22).

    def chunk_index(self, sha256: str, platform: str | None) -> Call[JSONObject]:
        """GET <base>/v1/chunks/sha256/{hex}: the index of a file, as the server wrote it."""
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("a file is named by its SHA-256, lower-case hex")
        return Call("GET", "/chunks/sha256/" + sha256, _object, "chunk index", _platform(platform))

    # Sync (SPEC.md § 20).

    def sync_overview(self) -> Call[Sync]:
        return Call("GET", "/sync", _model(Sync), "sync")

    def sync_read(
        self, collection: str, since: int | None, page_size: int | None, cursor: str | None
    ) -> Call[SyncCollection]:
        query = [("since", str(since))] if since is not None else []
        query += _listing(page_size, cursor)
        return Call("GET", "/sync/" + _collection(collection), _model(SyncCollection), "sync collection", query)

    def sync_write(
        self, collection: str, generation: str, items: Sequence[syncing.Item], if_match: str | None
    ) -> Call[SyncCollection]:
        if not 1 <= len(items) <= syncing.WRITE_LIMIT:
            raise ValueError(f"a write sends 1 to {syncing.WRITE_LIMIT} items")
        if len({i.key for i in items}) != len(items):
            raise ValueError("an item's key twice in one write")
        for i in items:
            if syncing.parse_updated(i.updated) is None:
                raise ValueError(f"{i.updated!r}: updated is a UTC time to the millisecond")
        doc = SyncWrite(schema=SCHEMA, generation=generation, items=[]).to_json()
        doc["items"] = [{k: v for k, v in i.to_json().items() if k != "rev"} for i in items]
        headers = {"If-Match": if_match} if if_match is not None else {}
        return Call(
            "PATCH", "/sync/" + _collection(collection), _model(SyncCollection), "sync write", body=doc, headers=headers
        )

    def sync_delete(self, collection: str | None) -> Call[None]:
        path = "/sync" + ("/" + _collection(collection) if collection is not None else "")
        return Call("DELETE", path, _reject, "sync deletion", statuses=(), empty_statuses=(204,), empty=_none)

    def _needs_platform(self, platform: str | None, what: str) -> None:
        if platform is None and self.platform is None:
            raise ValueError(f"{what} needs a platform (SPEC.md § 4.3)")

    def offers(self, family: str) -> bool:
        """Whether the handshake says the server offers `family` to this caller, in a schema this library reads."""
        if self.hello is None:
            raise LanternError("no handshake yet")
        level = self.hello.features.get(family, 0)
        return 0 < level <= KNOWN.get(family, SCHEMA)


def retry_signature(core: ClientCore, error: LanternError, request: Request, attempt: int) -> bool:
    """Whether a request refused for its signature is signed again (SPEC.md § 5.4, Annex B.2): once, after
    `signature_expired` with the server's Date taken, or after `signature_replayed` with a new nonce. Any other
    refusal asks the user to pair again."""
    if attempt > 0 or "Signature" not in request.headers:
        return False
    if isinstance(error, SignatureExpired):
        return core.adjust_clock(Headers(error.headers))
    return isinstance(error, SignatureReplayed)


def device_key_for(core: ClientCore, store: ServerStore | None) -> DeviceKey:
    """The key to pair with: the one `store` keeps for this server when it was made for it (same `uid`, then the
    same origin or pinned key: L-5.4-17, L-5.4-18), a new one otherwise."""
    if store is not None and core.hello is not None:
        kept = kept_key(store, core.hello.uid)
        if kept is not None and kept.serves(core.root + "/", core.last_spki):
            with contextlib.suppress(ValueError):
                return DeviceKey.from_b64(kept.key)
    return DeviceKey.generate()


def token_record(core: ClientCore, pairing: Pairing, token: PairingToken) -> ServerRecord:
    """What a client keeps of a server once paired (SPEC.md § 5.3): its uid, the key it pinned when no CA
    vouched for it, the token and the device key."""
    hello = core.hello
    if hello is None:
        raise LanternError("no handshake yet")
    return ServerRecord(
        uid=hello.uid,
        url=core.root + "/",
        token=token.token,
        name=hello.name,
        spki=pairing.spki,
        key=pairing.key.seed_b64() if pairing.key is not None and token.bound is not False else None,
        scopes=list(token.scopes),
        bound=bool(token.bound) and pairing.key is not None,
        rating_cap=token.rating_cap.to_json() if token.rating_cap is not None else None,
        paired=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )


def item_of(doc: SyncItem) -> syncing.Item:
    """A sync item as read (SPEC.md § 20.2)."""
    return syncing.Item(doc.key, doc.updated, doc.value, bool(doc.deleted), doc.rev)


#: The kinds of activity of this version (SPEC.md § 5.8); a later one may add others, which a reader skips.
ACTIVITY_KINDS = ("download", "save", "request", "signed_in", "signed_out")


def known_activity(page: AccountActivity) -> list[ActivityItem]:
    """The items of a page of a kind this library knows (L-5.8-10)."""
    return [i for i in page.items if i.kind in ACTIVITY_KINDS]


def events_of(changes: Changes) -> list[ServerEvent]:
    """The events of a long poll, read by the rules of SPEC.md § 18.1: one of a type this library does not
    know, or of a newer schema, skipped; ready and shutdown are a stream's alone."""
    out = []
    for e in changes.events or []:
        found = event_of(e.id, e.event, e.data.to_json())
        if found is not None and found.event not in ("ready", "shutdown"):
            out.append(found)
    return out


def what_fits(apps: Iterable[App], free: int) -> tuple[list[App], list[App]]:
    """The apps that fit in `free` bytes, and those that do not (SPEC.md § 6.3: the client decides): each
    compared by its `installed_size`, or its `size` without one."""
    fit: list[App] = []
    too_big: list[App] = []
    for app in apps:
        (fit if (app.installed_size or app.size) <= free else too_big).append(app)
    return fit, too_big


def next_cursor(seen: set[str], page_next: str | None, what: str) -> str | None:
    """The cursor of the next page, None after the last; refuses a server that gives one twice."""
    if page_next is None:
        return None
    if page_next in seen:
        raise UnexpectedResponse(f"{what}: the server gave the same cursor twice")
    seen.add(page_next)
    return page_next


def chunked(ids: Iterable[str]) -> list[list[str]]:
    """Title ids by requests of TITLES_AT_ONCE at most, each id once."""
    unique = list(dict.fromkeys(ids))
    return [unique[i : i + TITLES_AT_ONCE] for i in range(0, len(unique), TITLES_AT_ONCE)]


def merge_titles(parts: list[Titles]) -> Titles:
    if not parts:
        return Titles(schema=SCHEMA, titles=[], unknown=[])
    out = Titles(schema=SCHEMA, titles=[], unknown=[], extra=dict(parts[0].extra))
    for p in parts:
        out.titles += p.titles
        out.unknown += p.unknown
    return out


__all__ = [
    "JSON_DOCUMENT",
    "Call",
    "ClientCore",
    "Deprecation",
    "chunked",
    "events_of",
    "item_of",
    "merge_titles",
    "next_cursor",
    "retry_signature",
    "token_record",
    "what_fits",
]
