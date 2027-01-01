"""What the routes of `LanternApp` share: its constants, its route table and a few helpers."""

from __future__ import annotations

import base64
import binascii
import re
import threading
import unicodedata
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime
from typing import TypeVar

from lantern import ed25519, ratings
from lantern._base import JSONObject
from lantern._generated.models import (
    CheatSet,
    ClientApp,
    RatingCap,
)
from lantern.digest import digest_sha256, sha256_hex
from lantern.limits import NAME, printable
from lantern.server.accounts import Suspension, parse_time
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    caching_headers,
    not_found,
)
from lantern.server.library import Account

#: The scope each family needs (SPEC.md § 4.2); pairing needs none.
SCOPE_OF = {
    "library": "library",
    "files": "library",  # not a family of `features`: see LanternApp.serves_files()
    "titles": "library",
    "changes": "library",
    "homebrew": "library",
    "sections": "library",
    "cheats": "cheats",
    "cheats.write": "cheats.write",
    "saves": "saves",
    "encrypted_saves": "saves",
    "requests": "requests",
    "admin": "admin",
    "admin.messages": "admin",
    "admin.messages.image": "admin",
    "peers": "library",
    "deltas": "library",
    "sync": "sync.read",
    "sync.write": "sync.write",
    "account.read": "account",
    "messages": "messages",
    "app_backups": "app_backups",
    "telemetry": "account",
    "pickups": "pickups",
    "queue": "library",
    "companions": "library",
    "offline": "library",
    "groups": "groups",
}


class Underway:
    """What is being done with what the accounts have, so that what an account deleted leaves is erased after it.

    A request reads its token, then writes. An account deleted in between would leave what the request writes to
    whoever is given its name next (L-5.7-7). So the account goes first, which no request that starts later passes;
    then settle() waits for those that had started, and only then is what is kept of it erased."""

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._open: dict[object, int] = {}

    @contextmanager
    def work(self) -> Iterator[None]:
        """Something that reads whether an account is there, then writes for it. Nothing holds it back."""
        this = object()
        with self._changed:
            self._open[this] = threading.get_ident()
        try:
            yield
        finally:
            with self._changed:
                del self._open[this]
                self._changed.notify_all()

    def settle(self) -> None:
        """Returns once all the work open now, but this thread's own, has ended; what starts meanwhile is let be."""
        me = threading.get_ident()
        with self._changed:
            before = {this for this, thread in self._open.items() if thread != me}
            self._changed.wait_for(lambda: before.isdisjoint(self._open))


#: How long an invitation may live (SPEC.md § 5.5), and how many may wait at once.
INVITATION_DAYS = 30
INVITATIONS_LIMIT = 1000
APP_SORTS = ("name", "added", "release")
#: Browsers (SPEC.md § 2.5): what a preflight may ask for, and what a page may read of an answer.
CORS_METHODS = "GET, HEAD, POST, PUT, PATCH, DELETE"
CORS_HEADERS = (
    "Authorization",
    "Content-Type",
    "Content-Digest",
    "Signature",
    "Signature-Input",
    "Accept-Schema",
    "Lantern-Platform",
    "Lantern-Queue",
    "Lantern-Save-Kind",
    "Lantern-Save-Slot",
    "Lantern-Game-Version",
    "Lantern-Profile",
    "Lantern-Note",
    "Lantern-Save-Encryption",
    "Lantern-Save-Parents",
    "Lantern-Save-Sealed",
    "Lantern-App-Backup-Parts",
    "Lantern-App-Version",
    "Upload-Offset",
    "If-Match",
    "If-None-Match",
    "If-Range",
    "Range",
    "Last-Event-ID",
)
CORS_EXPOSED = (
    "Date",
    "ETag",
    "Content-Range",
    "Accept-Ranges",
    "Repr-Digest",
    "Retry-After",
    "WWW-Authenticate",
    "Accept-Signature",
    "Upload-Offset",
    "Upload-Length",
    "Lantern-Chunk-Size",
    "Allow",
    "Deprecation",
    "Sunset",
    "Link",
    "Lantern-Pace",
)
CORS_MAX_AGE = 600
#: What an address names by a SHA-256 never changes (SPEC.md § 14, L-14-5).
IMMUTABLE = "max-age=31536000, immutable"
#: The shortest `max-age` of Strict-Transport-Security (SPEC.md § 2, L-2-11): six months.
HSTS_MIN = 15552000
#: An origin as a browser writes it: a scheme, a host and a port, without a path.
ORIGIN = re.compile(r"^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?\Z|^https?://\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?\Z")
#: A cheat set's document: its text (1 MiB at most), escaped in JSON.
CHEAT_BODY = 3 << 20
#: A cheat set's source (SPEC.md § 10): a name of 1 to 64 letters, digits, spaces and . ' ( ) -.
CHEAT_SOURCE = re.compile(r"^[^\W_](?:[^\W_]|[ .'()-]){0,63}(?<! )\Z")
#: A line of a cheat set in Atmosphère's or Luma3DS's format: a [name], a {master}, or hex words (Annex A).
CHEAT_LINE = re.compile(r"^\s*(?:(?:\[[^\]]{0,255}\]|\{[^}]{0,255}\}|[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{8})*)\s*)?\Z")
CHEAT_HEX_FORMATS = ("atmosphere", "gateshark")
#: A save key's id (SPEC.md § 9.4, § 9.5).
KEY_ID = re.compile(r"^[0-9a-f]{16}\Z")
T = TypeVar("T")
#: The families that keep an account's own data: never offered without a token.
ACCOUNT_FAMILIES = (
    "admin",
    "admin.messages",
    "admin.messages.image",
    "messages.image",
    "sign_out",
    "sync",
    "sync.write",
    "saves",
    "encrypted_saves",
    "requests",
    "account",
    "account.read",
    "messages",
    "app_backups",
    "telemetry",
    "pickups",
    "offline",
    "groups",
)
Handler = Callable[[ServerRequest, Account, Sequence[str]], ServerResponse]


#: The longest reason of a suspension, in bytes of UTF-8 (SPEC.md § 5.11).
REASON_SIZE = 512
_TAG = re.compile(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*\Z")
_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")


def suspension_doc(kept: Suspension) -> JSONObject:
    """`account.suspension`: what the operator wrote for the one suspended to read, and no more."""
    doc: JSONObject = {"of": kept.of}
    for name, value in (("reason", kept.reason), ("language", kept.language), ("until", kept.until)):
        if value is not None:
            doc[name] = value
    return doc


def suspension_given(value: object) -> Suspension:
    """The `suspension` an administrator gives with `state: frozen`; 400 on another form (L-5.11-3)."""
    if not isinstance(value, dict):
        raise bad_request("suspension is an object (SPEC.md § 5.11).")
    reason, language, until = value.get("reason"), value.get("language"), value.get("until")
    messages = value.get("messages")
    if reason is not None and not (
        isinstance(reason, str)
        and reason.strip()
        and len(reason.encode("utf-8", "surrogatepass")) <= REASON_SIZE
        and not any(c != "\n" and unicodedata.category(c) in ("Cc", "Cs") for c in reason)
    ):
        raise bad_request(f"reason is a text of 1 to {REASON_SIZE} bytes, a line feed its only control character.")
    if language is not None and not (isinstance(language, str) and len(language) <= 35 and _TAG.match(language)):
        raise bad_request("language is a language tag.")
    if until is not None:
        lasting = isinstance(until, str) and _TIME.match(until) and parse_time(until) is not None
        if not lasting or Suspension(until=until).over():
            raise bad_request("until is a time to come, as 2026-12-07T00:00:00Z.")
    if messages is not None and not isinstance(messages, bool):
        raise bad_request("messages is true or false.")
    return Suspension(reason, language, until, messages is not False)


@dataclass(frozen=True)
class Route:
    pattern: tuple[str, ...]
    methods: tuple[str, ...]
    family: str
    handler: str


ROUTES = (
    Route(("apps",), ("GET", "HEAD"), "library", "apps"),
    Route(("apps", "missing"), ("POST",), "library", "missing"),
    Route(("files", "{}"), ("GET", "HEAD"), "files", "file"),
    Route(("changes",), ("GET", "HEAD"), "changes", "changes"),  # with wait, a long poll: family events
    Route(("events",), ("GET",), "events", "events"),
    Route(("queue",), ("GET", "HEAD", "DELETE"), "queue", "queue"),
    Route(("queue", "pass"), ("PUT",), "queue", "queue_pass"),
    Route(("companions",), ("GET", "HEAD"), "companions", "companions"),
    Route(("companions", "{}", "invitation"), ("POST",), "companions", "companion_invitation"),
    Route(("grants", "sha256", "{}"), ("GET", "HEAD"), "peers", "grant"),
    Route(("chunks", "sha256", "{}"), ("GET", "HEAD"), "deltas", "chunk_index"),
    Route(("sync",), ("GET", "HEAD"), "sync", "sync_overview"),
    Route(("sync",), ("DELETE",), "sync.write", "sync_erase"),
    Route(("sync", "{}"), ("GET", "HEAD"), "sync", "sync_read"),
    Route(("sync", "{}"), ("PATCH", "DELETE"), "sync.write", "sync_write"),
    Route(("media", "{}"), ("GET", "HEAD"), "titles", "media"),
    Route(("titles",), ("GET", "HEAD"), "titles", "titles"),
    Route(("titles", "changes"), ("GET", "HEAD"), "titles", "title_changes"),
    Route(("titles", "{}"), ("GET", "HEAD"), "titles", "title"),
    Route(("homebrew",), ("GET", "HEAD"), "homebrew", "homebrew_list"),
    Route(("homebrew", "updates"), ("POST",), "homebrew", "homebrew_updates"),
    Route(("homebrew", "{}"), ("GET", "HEAD"), "homebrew", "homebrew_entry"),
    Route(("sections",), ("GET", "HEAD"), "sections", "sections"),
    Route(("cheats",), ("GET", "HEAD"), "cheats", "cheats"),
    Route(("cheats",), ("POST",), "cheats.write", "cheat_post"),
    Route(("cheats", "{}"), ("GET", "HEAD"), "cheats", "cheat_text"),
    Route(("cheats", "{}"), ("PUT", "DELETE"), "cheats.write", "cheat_write"),
    Route(("saves",), ("GET", "HEAD"), "saves", "saves"),
    Route(("saves", "{}"), ("POST",), "saves", "save_post"),
    Route(("saves", "{}", "uploads"), ("POST",), "saves", "upload_open"),
    Route(("saves", "{}", "{}"), ("GET", "HEAD", "DELETE"), "saves", "save_one"),
    Route(("uploads", "{}"), ("HEAD", "PATCH", "DELETE"), "saves", "upload"),
    Route(("app-backups",), ("GET", "HEAD"), "app_backups", "app_backups"),
    Route(("app-backups", "{}"), ("POST",), "app_backups", "app_backup_post"),
    Route(("app-backups", "{}"), ("DELETE",), "app_backups", "app_backups_erase"),
    Route(("app-backups", "{}", "{}"), ("GET", "HEAD", "DELETE"), "app_backups", "app_backup_one"),
    Route(("telemetry",), ("GET", "HEAD", "DELETE"), "telemetry", "telemetry"),
    Route(("telemetry", "{}", "{}"), ("GET", "HEAD", "PUT", "DELETE"), "telemetry", "telemetry_one"),
    Route(("telemetry", "{}", "{}", "{}"), ("DELETE",), "telemetry", "telemetry_choice"),
    Route(("pickups",), ("GET", "HEAD", "POST"), "pickups", "pickups"),
    Route(("pickups", "consoles"), ("GET", "HEAD"), "pickups", "pickup_consoles"),
    Route(("pickups", "consoles", "current"), ("PUT",), "pickups", "pickup_accept"),
    Route(("pickups", "{}"), ("DELETE",), "pickups", "pickup_withdraw"),
    Route(("pickups", "{}", "state"), ("PUT",), "pickups", "pickup_state"),
    Route(("groups", "{}"), ("POST",), "groups", "group_exchange"),
    Route(("groups", "{}"), ("DELETE",), "groups", "group_erase"),
    Route(("groups", "{}", "devices", "current"), ("DELETE",), "groups", "group_leave"),
    Route(("offline",), ("GET", "HEAD"), "offline", "offline"),
    Route(("offline", "files", "{}"), ("GET", "HEAD"), "offline", "offline_files"),
    Route(("offline", "withdrawn"), ("GET", "HEAD"), "offline", "offline_withdrawn"),
    Route(("offline", "card"), ("PUT", "DELETE"), "offline", "offline_card"),
    Route(("requests",), ("GET", "HEAD", "POST"), "requests", "requests"),
    Route(("requests", "{}"), ("DELETE",), "requests", "request_delete"),
    Route(("server", "icon", "{}"), ("GET", "HEAD"), "icon", "server_icon"),
    Route(("account",), ("GET", "HEAD"), "account", "account"),
    Route(("account",), ("PATCH",), "messages", "account_update"),
    Route(("account", "devices"), ("GET", "HEAD"), "account.read", "account_devices"),
    Route(("account", "devices", "current"), ("PATCH",), "account", "account_device_update"),
    Route(("account", "devices", "current"), ("DELETE",), "sign_out", "account_sign_out"),
    Route(("account", "activity"), ("GET", "HEAD", "DELETE"), "account.read", "account_activity"),
    Route(("messages",), ("GET", "HEAD", "POST"), "messages", "messages"),
    Route(("messages", "read"), ("POST",), "messages", "messages_read"),
    Route(("messages", "{}"), ("DELETE",), "messages", "message_delete"),
    Route(("messages", "{}", "answer"), ("PUT",), "messages", "message_answer"),
    Route(("messages", "images", "{}"), ("GET", "HEAD"), "messages.image", "message_image"),
    Route(("admin", "messages"), ("GET", "HEAD", "POST"), "admin.messages", "admin_messages"),
    Route(("admin", "messages", "{}", "recipients"), ("GET", "HEAD"), "admin.messages", "admin_message_recipients"),
    Route(("admin", "messages", "images", "{}"), ("PUT",), "admin.messages.image", "admin_message_image"),
    Route(("pairing",), ("POST",), "pairing", "pair_start"),
    Route(("pairing", "{}"), ("GET",), "pairing", "pair_poll"),
    Route(("admin", "users"), ("GET", "HEAD", "POST"), "admin", "admin_users"),
    Route(("admin", "users", "{}"), ("PATCH", "DELETE"), "admin", "admin_user"),
    Route(("admin", "devices"), ("GET", "HEAD"), "admin", "admin_devices"),
    Route(("admin", "devices", "{}"), ("DELETE",), "admin", "admin_device"),
    Route(("admin", "pairings"), ("GET", "HEAD"), "admin", "admin_pairings"),
    Route(("admin", "pairings", "{}"), ("POST",), "admin", "admin_pairing"),
    Route(("admin", "requests"), ("GET", "HEAD"), "admin", "admin_requests"),
    Route(("admin", "requests", "{}"), ("POST",), "admin", "admin_request"),
    Route(("admin", "invitations"), ("GET", "HEAD", "POST"), "admin", "admin_invitations"),
    Route(("admin", "invitations", "{}"), ("DELETE",), "admin", "admin_invitation"),
)


def _epoch(text: str | None) -> int | None:
    if not text:
        return None
    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def _ordinal(text: str | None) -> int | None:
    if not text:
        return None
    try:
        return date.fromisoformat(text).toordinal()
    except ValueError:
        return None


def _cheat_key(c: CheatSet) -> tuple[str, str, str | None, str | None]:
    """What makes a cheat set the same as another (SPEC.md § 10): its platform, title, build and source."""
    return (c.platform, c.title_id, c.build_id, c.source)


def _no_content(request: ServerRequest) -> ServerResponse:
    headers = caching_headers(request)
    return ServerResponse(204, headers)


def _device_name(value: str) -> str:
    """A device's name as its user gives it (SPEC.md § 5.2, § 5.8), or 400."""
    name = value.strip()
    if not name or "\n" in name or printable(name, NAME) != name or len(value.encode()) > NAME:
        raise bad_request("device is the device's name, 512 bytes at most, without control characters.")
    return name


def _client_app(app: ClientApp | None) -> ClientApp | None:
    """What a client says of itself (SPEC.md § 5.2), or 400."""
    if app is None:
        return None
    for text in (app.name, app.version):
        if not text.strip() or "\n" in text or printable(text, NAME) != text:
            raise bad_request("app is {name, version}, two texts of 512 bytes at most, without control characters.")
    return ClientApp(name=app.name.strip(), version=app.version.strip())


def _cap(cap: RatingCap | None) -> RatingCap | None:
    if cap is None:
        return None
    problem = ratings.cap_problem(cap)
    if problem:
        raise bad_request(problem + " (SPEC.md § 5.6).")
    return cap


def _device_key(alg: str, public_key: str) -> bytes:
    """A device's public key from a pairing request (SPEC.md § 5.4): 400 unless it is an Ed25519 key that
    decodes canonically and is not of small order (L-5.4-12)."""
    try:
        public = base64.b64decode(public_key, validate=True)
    except (binascii.Error, ValueError):
        public = b""
    if alg != "ed25519" or not ed25519.is_public_key(public):
        raise bad_request("key is {alg: ed25519, public_key: the 32 bytes of an Ed25519 key, base64}.")
    return public


def encryption_field(text: str) -> tuple[str, str]:
    """(the scheme, the key id) a `Lantern-Save-Encryption` header gives (SPEC.md § 9.4), not checked yet."""
    scheme, _, params = text.partition(";")
    fields = dict(p.strip().partition("=")[::2] for p in params.split(";") if p.strip())
    return scheme.strip(), fields.get("key_id", "").strip()


def announced_digest(request: ServerRequest, section: str) -> str:
    """The SHA-256 the Content-Digest of a backup gives, lower-case hex: 400 without one this server reads."""
    header = request.header("Content-Digest")
    if header is None:
        raise bad_request(f"Content-Digest: sha-256=:<base64>: is required (SPEC.md {section}).")
    announced = digest_sha256(header)
    if announced is None:
        raise bad_request("Content-Digest gives no sha-256 this server reads.")
    return announced


def check_content_digest(request: ServerRequest) -> None:
    """A body against its Content-Digest (RFC 9530): 400 when it is not one this server reads, 422
    `digest_mismatch` when the body does not match it."""
    header = request.header("Content-Digest")
    if header is None:
        return
    announced = digest_sha256(header)
    if announced is None:
        raise bad_request("Content-Digest gives no sha-256 this server reads.")
    if announced != sha256_hex(request.body):
        raise ProblemError(
            422, "digest_mismatch", "The body does not match its Content-Digest.", title="Digest mismatch"
        )


def _one(found: list[T], what: str) -> T:
    """The one item found by id; 400 when several platforms have it (SPEC.md § 4.3)."""
    if not found:
        raise not_found(f"No such {what} on this server.")
    if len(found) > 1:
        raise bad_request("Several platforms have it: name one (Lantern-Platform).")
    return found[0]
