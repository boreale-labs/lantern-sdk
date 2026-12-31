"""The synchronous client: every route of draft 0.5."""

from __future__ import annotations

import contextlib
import functools
import ssl
import threading
import time
from collections.abc import Callable, Generator, Iterable, Iterator, Sequence
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import BinaryIO, TypeVar
from urllib.parse import quote

from lantern import _files, e2e
from lantern import sync as syncing
from lantern._base import LanternError
from lantern._generated.models import (
    AccountActivity,
    AccountDetails,
    AccountDevice,
    AccountDevices,
    ActivityItem,
    AdminDevice,
    AdminDevices,
    AdminMessageCreate,
    AdminMessageCreateImage,
    AdminMessageRecipients,
    AdminMessages,
    AdminPairing,
    AdminPairings,
    AdminRequests,
    AdminUser,
    AdminUsers,
    App,
    AppBackup,
    AppBackups,
    AppsPage,
    Changes,
    CheatSet,
    CheatSets,
    ChunksRef,
    ClientApp,
    Companion,
    CompanionInvitation,
    Encryption,
    Grant,
    GroupExchange,
    Handshake,
    HomebrewPage,
    InstalledApp,
    InstalledHomebrew,
    Invitation,
    InvitationCreate,
    Invitations,
    Maintenance,
    Message,
    MessageAction,
    MessageBlock,
    MessageImage,
    MessageRecipient,
    Messages,
    MessageSubject,
    Package,
    PairingToken,
    Pickup,
    PickupConsole,
    PickupConsoles,
    PickupCreated,
    Pickups,
    QueuePlace,
    RatingCap,
    Save,
    Saves,
    Sections,
    Sync,
    SyncCollection,
    Telemetry,
    TelemetryEntries,
    TelemetryEntry,
    Title,
    TitleChanges,
    TitleRequest,
    TitleRequests,
    Titles,
)
from lantern._generated.models import Homebrew as HomebrewEntry
from lantern.asks import PairingProgress
from lantern.canonical import canonical
from lantern.chunks import INDEX_LIMIT, Collector, Index, Piece, Seed, UnusableIndex, read_index
from lantern.client.auth import DeviceSigner, Pairing, check_pairing_code, invitation_link
from lantern.client.core import (
    ERROR_BODY,
    JSON_DOCUMENT,
    USER_AGENT,
    Call,
    ClientCore,
    PairingWaiting,
    UploadState,
    chunked,
    device_key_for,
    events_of,
    item_of,
    known_activity,
    merge_titles,
    next_cursor,
    retry_signature,
    signed_out_by,
    token_record,
)
from lantern.client.delta import (
    Assembly,
    DeltaReport,
    NothingShared,
    check_range,
    claim_leftover,
    has_leftover,
    range_headers,
)
from lantern.client.download import Verifier
from lantern.client.line import LOOK
from lantern.client.nearby import Nearby, NearHolder, card_request, holder_certificate, index_time, within
from lantern.client.reader import (
    PATIENCE,
    SILENCE,
    SLOWEST,
    FileReader,
    Later,
    MirrorMemory,
    Route,
    SlowSource,
    pace_of,
)
from lantern.client.shared import (
    SOURCE_FAILURES,
    SOURCES,
    Source,
    Span,
    delta_failure,
    delta_skip_reason,
    download_headers,
    group_window,
    mirror_sources,
    next_offset,
    opened_upload,
    part_path,
    peers_to_ask,
    range_request,
    read_peer_spki,
    resumed_upload,
    upload_request,
    whole_request,
)
from lantern.client.stdlib import StdlibTransport
from lantern.client.streams import EventStream
from lantern.client.transport import BearerToken, Credentials, Request, RequestSigner, Response, Transport
from lantern.digest import Sha256, sha256_file, sha256_hex
from lantern.discovery import FoundPeer
from lantern.errors import (
    Conflict,
    DocumentError,
    Gone,
    InMaintenance,
    IntegrityError,
    NotFound,
    PinMismatch,
    ProblemError,
    Queued,
    ServerError,
    SignatureExpired,
    SlowDown,
    TransportError,
    UnexpectedResponse,
)
from lantern.events import ServerEvent
from lantern.groups import SealedDocument
from lantern.http import Headers
from lantern.icon import icon_problem
from lantern.limits import CHEAT_SET, load_json
from lantern.line import CAN_WAIT, QUEUE_HEADER, RETRY, OnQueue
from lantern.messages import SEEN_AT_ONCE, message_image_problem
from lantern.offline import ASK_TIMEOUT, Asked, KeptPermit
from lantern.peer_trust import MemoryPeerPins, PeerChooser, PeerPins, VettedPeer, vet_peers
from lantern.pinning import ServerRecord, ServerStore
from lantern.signatures import DeviceKey
from lantern.system import NO_CALLBACK, OnSystem, check_min_system, ensure_system
from lantern.telemetry import Agreement, Plan, plan_of
from lantern.transfers import Heard, OnMaintenance, OnPace, Pace

T = TypeVar("T")
I = TypeVar("I")  # noqa: E741
Progress = Callable[[int, int], None]


class AppBackupReader:
    """What app_backup_reader() gives: random access to what a backup holds, fetched and opened chunk by chunk.
    Restore a part only once its digest, read from inside the backup, matches what was read (L-9.5-25)."""

    def __init__(self, client: LanternClient, url: str, sha256: str, chunks: e2e.AppBackupChunks) -> None:
        self._client, self._url, self._sha256, self._chunks = client, url, sha256, chunks
        self._opened = {chunks.count - 1: chunks.last}
        #: The bytes the backup holds.
        self.size = chunks.content_size

    def read(self, offset: int, length: int) -> bytes:
        """`length` bytes from `offset` of what the backup holds, fewer at its end; RefusedBackup when a chunk does
        not open, and nothing of the backup is then restored."""
        if offset < 0 or length < 0:
            raise ValueError("a negative offset or length")
        self._chunks.check_still_opens()
        end = min(self.size, offset + length)
        if offset >= end:
            return b""
        first, last = offset // e2e.CHUNK, (end - 1) // e2e.CHUNK
        index = first
        while index <= last:
            if index in self._opened:
                index += 1
                continue
            stop = index
            while stop + 1 <= last and stop + 1 not in self._opened:
                stop += 1
            size = self._chunks.size
            begin, finish = e2e.app_chunk_range(size, index)[0], e2e.app_chunk_range(size, stop)[1]
            sealed = self._client._fetch_range(self._url, begin, finish, size=size, sha256=self._sha256)
            for n in range(index, stop + 1):
                a, z = e2e.app_chunk_range(size, n)
                self._opened[n] = self._chunks.chunk(n, sealed[a - begin : z - begin + 1])
            index = stop + 1
        out = b"".join(self._opened[n] for n in range(first, last + 1))
        return out[offset - first * e2e.CHUNK : end - first * e2e.CHUNK]


class LanternClient:
    """A client of one Lantern server.

        with LanternClient("https://shelf.example.org/", platform="switch",
                           user_agent="MyShelf/1.0") as client:
            hello = client.handshake()
            for app in client.iter_apps(type="base"):
                ...

    `url` is the server's address (its origin, or any URL on it); the base
    path comes from the handshake unless `base` is given. `platform` is sent
    as Lantern-Platform on every call (SPEC.md § 4.3). `token` sets
    `Authorization: Bearer` (SPEC.md § 5.1), sent to the server's origin
    only; with `key`, the device key the token is bound to, every request
    is signed (SPEC.md § 5.4). `credentials` and `signer` take any other
    step of the request pipeline (lantern.client.transport). `transport`
    defaults to the standard library's, built with `verify` and `pin` (a
    LAN server's self-signed key, SPEC.md § 5.3). `LanternClient.paired()`
    makes a client of a server the device paired with.

    Errors: a server's error answer raises the lantern.ProblemError of its
    status (NotFound, Gone…); a document of a newer schema raises NewerSchema
    (treat it as absent); a malformed one, DocumentError; a download that is
    not what its document says, IntegrityError.
    """

    def __init__(
        self,
        url: str,
        *,
        user_agent: str = USER_AGENT,
        platform: str | None = None,
        token: str | None = None,
        key: DeviceKey | None = None,
        credentials: Credentials | None = None,
        signer: RequestSigner | None = None,
        transport: Transport | None = None,
        verify: bool = True,
        pin: str | None = None,
        accept_language: str | None = None,
        base: str | None = None,
        timeout: float = 30.0,
        mirror_transport: Transport | None = None,
        peer_transport: Transport | None = None,
        peer_pins: PeerPins | None = None,
        peer_chooser: PeerChooser | None = None,
        peer_links: bool = False,
        mirror_memory: MirrorMemory | None = None,
        on_pace: OnPace | None = None,
        patience: float = PATIENCE,
        on_maintenance: OnMaintenance | None = None,
        on_queue: OnQueue | None = None,
        sleep: Callable[[float], None] = time.sleep,
        holder_context: ssl.SSLContext | None = None,
    ) -> None:
        if token is not None and credentials is not None:
            raise ValueError("token or credentials, not both")
        if key is not None and signer is not None:
            raise ValueError("key or signer, not both")
        if transport is not None and (pin is not None or not verify):
            raise ValueError("verify and pin set the default transport: set them on the transport given")
        self.core = ClientCore(
            url,
            user_agent=user_agent,
            platform=platform,
            credentials=BearerToken(token) if token is not None else credentials,
            signer=signer,
            accept_language=accept_language,
            base=base,
        )
        if key is not None:
            self.core.pipeline.signer = DeviceSigner(key, self.core.now)
        self.transport: Transport = transport or StdlibTransport(verify=verify, pin=pin)
        self.timeout = timeout
        #: The address of the last upload left unfinished, to resume (upload_save(resume=…)).
        self.last_upload: str | None = None
        #: What the last download_delta() did: a differential update, or why the whole file was read.
        self.last_delta: DeltaReport | None = None
        #: The header of the last encrypted upload left unfinished, to resume it to the same bytes.
        self.last_header: bytes | None = None
        #: The tags of that upload's chunks, kept to refuse an archive that changes (L-9.4-10, L-9.4-11).
        self.last_tags: dict[int, bytes] | None = None
        #: What the user agreed to sync with this server (SPEC.md § 20.1): no call of /v1/sync without it.
        self.sync_consent: syncing.SyncConsent | None = None
        #: The transports of mirrors (CAs checked) and peers (whose certificate nobody pins, SPEC.md § 19.4):
        #: never the server's, which carry its pin, and never a credential.
        self.mirror_transport: Transport = mirror_transport or StdlibTransport()
        self.peer_transport: Transport = peer_transport or StdlibTransport(verify=False)
        #: What this console profile pinned of each peer (SPEC.md § 19.6), and who is asked when a peer's
        #: connection cannot be trusted: without a chooser, such a peer is refused (L-19.6-5).
        self.peer_pins: PeerPins = peer_pins if peer_pins is not None else MemoryPeerPins()
        self.peer_chooser = peer_chooser
        #: Whether this device's user opened or joined a link between two devices (SPEC.md § 19.8): its peers,
        #: at 169.254.0.0/16, are then asked too, over HTTPS alone. Off unless the app says so, for the time of
        #: the transfer its user chose (L-19.8-3); a peer that answers plain HTTP there is refused either way.
        self.peer_links = peer_links
        #: What was learnt of the mirrors its grants name (SPEC.md § 19.7): who lied, how fast each is.
        self.mirror_memory = mirror_memory or MirrorMemory()
        #: Hears what a server or a mirror says that slows a file (SPEC.md § 6.7), and each second of a wait it asked
        #: for: raising there stops the download. A wait of more than `patience` seconds in all, without a byte, is
        #: not waited for: the server's error is raised, with its `retry_after`.
        self.on_pace, self.patience, self.sleep = on_pace, patience, sleep
        #: Asked when a maintenance of the server (SPEC.md § 4.4) stops a file, and each time it is still there once
        #: its `retry` has passed: True waits, however long, and the file goes on from its last byte; False, or
        #: without one, raises InMaintenance, and the next call goes on from what is kept.
        self.on_maintenance = on_maintenance
        #: Asked when a server that serves so many devices at a time has a file wait (SPEC.md § 25), and each time it
        #: says anew where this one stands: True waits, however long, and the file begins or goes on by itself; False
        #: gives the place back and raises Queued. Without one the server is not told that this client can wait: it
        #: sends the bytes, slowly while others wait.
        self.on_queue = on_queue
        #: The CA store that vouches for a mirror before a permit goes to it (SPEC.md § 27.6), the system's by default.
        self.holder_context = holder_context
        self._asking = threading.Lock()
        self._pinned_transports: dict[str, Transport] = {}
        self._custom_peer_transport = peer_transport is not None

    @classmethod
    def paired(cls, record: ServerRecord, **options: object) -> LanternClient:
        """A client of a server the device paired with: its token, signed with its device key when bound,
        over its pinned key when no CA vouches for it (SPEC.md § 5.3, § 5.4)."""
        key = DeviceKey.from_b64(record.key) if record.key is not None else None
        if record.spki is not None and "transport" not in options:
            options["pin"] = record.spki
        return cls(record.url, token=record.token, key=key, **options)  # type: ignore[arg-type]

    def __enter__(self) -> LanternClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self.transport.close()
        self.mirror_transport.close()
        self.peer_transport.close()
        for pinned in self._pinned_transports.values():
            pinned.close()
        self._pinned_transports.clear()

    def set_token(self, token: str | None, key: DeviceKey | None = None) -> None:
        """Set or clear the token of later calls, and the device key it is bound to."""
        self.core.pipeline.credentials = BearerToken(token) if token is not None else None
        self.core.pipeline.signer = DeviceSigner(key, self.core.now) if key is not None else None
        self.core.keep_maintenance(None)  # what goes on during one is told to each caller
        self.core.line.said(None)

    @property
    def rating_cap(self) -> RatingCap | None:
        """The rating cap the token carries, as the last handshake showed it (SPEC.md § 5.6)."""
        return self.core.hello.account.rating_cap if self.core.hello is not None else None

    @property
    def hello(self) -> Handshake | None:
        """The last handshake read."""
        return self.core.hello

    # Plumbing.

    def _send(self, call: Call[T]) -> T:
        if not call.well_known and call.url is None and self.core.base is None:
            self.handshake()
        if not call.well_known:
            self._enter(self.core.family(self.core.address(call)))
        for attempt in range(2):
            request = self.core.request(call)
            with self.transport.send(request, timeout=call.timeout or self.timeout) as response:
                self.core.last_spki = response.spki
                ok = response.status in call.statuses
                body = response.read(JSON_DOCUMENT) if ok else _error_body(response)
                try:
                    return self.core.finish(call, response.status, response.headers, body)
                except LanternError as e:
                    if not retry_signature(self.core, e, request, attempt):
                        raise
        raise AssertionError("unreachable")

    def _pages(self, call: Call[I], items: Callable[[I], list[T]], cursor: Callable[[I], str | None]) -> Iterator[T]:
        seen: set[str] = set()
        while True:
            page = self._send(call)
            yield from items(page)
            following = next_cursor(seen, cursor(page), call.what)
            if following is None:
                return
            call = call.with_cursor(following)

    # The handshake (SPEC.md § 4.2).

    def handshake(self) -> Handshake:
        """GET /.well-known/lantern: the server, the caller's account and what it is offered."""
        return self._send(self.core.handshake())

    @property
    def maintenance(self) -> Maintenance | None:
        """The server's maintenance (SPEC.md § 4.4), planned or under way, as it last said; None without one. Its fields
        are checked: show `text` as plain text, and `end` as no promise. It is no error (L-4.4-15)."""
        return self.core.maintenance

    @property
    def handshake_due(self) -> float | None:
        """In how many seconds handshake() is to be called again because of a maintenance, by an app that shows it: 0
        when it is time, None when nothing asks for it. A call does it by itself."""
        return self.core.handshake_due()

    def _enter(self, family: str | None, seen: int | None = None) -> None:
        """Before a call of `family`: InMaintenance when it waits (L-4.4-16); the handshake first when it is time, once
        for all that waits (L-4.4-17). `seen`: the call waited since that reading, `core.maintenance_reads`."""
        if seen is None and self.core.holds(family) is None:
            return
        with self._asking:
            if self.core.maintenance_reads == seen or self.core.holds(family) == 0:
                self.handshake()
            if self.core.holds(family) is not None:
                raise self.core.in_maintenance()

    def _wait_over(self, sha256: str, url: str, error: InMaintenance) -> None:
        """Waits for the end of the maintenance that stopped a file, as `on_maintenance` says; `error` otherwise. A
        server that does not answer meanwhile is asked again later."""
        while self.on_maintenance is not None and self.on_maintenance(error.maintenance):
            seen, family, left = self.core.maintenance_reads, self.core.file_family(url), float(error.retry_after)
            late = self.core.holds(family) == 0  # it did not answer: a whole wait again
            while left > 0 and seen == self.core.maintenance_reads and (late or self.core.holds(family) != 0):
                self._heard(sha256, Source(url, None, {}), None, left)
                self.sleep(min(left, 1.0))  # an event may say meanwhile that it is over
                left -= 1.0
            try:
                return self._enter(family, seen)
            except InMaintenance as e:
                error = e
            except PinMismatch:
                raise
            except (TransportError, UnexpectedResponse, ServerError, SlowDown):
                pass
        raise error

    # The server's companions (SPEC.md § 26).

    def companions(self) -> list[Companion]:
        """The other servers of the same owner, where this account has a place (SPEC.md § 26.1), in the order advised:
        read it while all goes well, once a day at most, and keep it. What to offer of it: lantern.companions. Only a
        token bound to a device key hears of them; for a server that offers `companions`: NotFound otherwise."""
        return self._send(self.core.companions())

    def companion_invitation(self, uid: str) -> CompanionInvitation:
        """An invitation to the companion `uid`, for this device alone and an hour at most (SPEC.md § 26.2). Ask the
        user first (L-26.3-3), and send its code only to a server that `lantern.companions.may_redeem` takes. A
        ServerError with `retry_after` when the companion is away, TooManyRequests after ten in an hour."""
        return self._send(self.core.companion_invitation(uid))

    # The line for files (SPEC.md § 25).

    @property
    def place(self) -> QueuePlace | None:
        """Where this device stands in the line for the server's files, as the server last said; None when nothing makes
        it wait. Show `position` and `wait`, a hint in seconds, when they are there (Annex B.24)."""
        return self.core.line.place

    def queue_place(self) -> QueuePlace | None:
        """Asks where this device stands: `free`, `full` (a file asked now would wait, about `wait` seconds), `waiting`
        or `turn`; None when the server says it in a way this library does not know. It takes no place, and keeps the
        one there is (L-25.2-2). For a server that offers the family `queue`: NotFound otherwise."""
        place = self._send(self.core.queue_place())
        self.core.line.said(place)
        return place

    def leave_queue(self) -> None:
        """Gives this device's place, or its turn, back: its downloads were cancelled, or came from elsewhere
        (L-25.5-6)."""
        self._send(self.core.queue_leave())
        self.core.line.said(None)

    def use_queue_pass(self) -> QueuePlace | None:
        """Has this device's place go before the others, for one of the account's `passes`: only when its user just
        asked for it, for this wait (L-25.5-8). Nothing is used when it has priority already; Conflict without a place,
        or without a pass left."""
        place = self._send(self.core.queue_pass())
        self.core.line.said(place)
        return place

    def _queues(self, source: Source) -> bool:
        """Whether a file asked of `source` waits in the server's line as `on_queue` says."""
        return self.on_queue is not None and source.peer is None and self.core.file_family(source.url) is not None

    def _file_headers(self, url: str, headers: dict[str, str]) -> dict[str, str]:
        return headers | ({QUEUE_HEADER: CAN_WAIT} if self._queues(Source(url, None, {})) else {})

    def _wait_turn(self, who: object, sha256: str, url: str, *, near: bool = False) -> None:
        """Before the bytes of a file are asked of the server: waits until this device may ask (L-25.5-2), however long,
        `on_queue` told of each place it is given; Queued when it says to stop. One download asks for all (L-25.5-3):
        `who`, until the answer came or `core.line.release(who)`. `near`: others may give the file when the server
        no longer answers, which is raised then."""
        line, source, seen = self.core.line, Source(url, None, {}), -1
        if self.on_queue is None or not self._queues(source):
            return
        with line.waits():
            while (left := line.left(who)) is not None:
                place = line.place
                if place is not None and place.state == "waiting" and line.reads != seen:
                    seen = line.reads
                    if not self.on_queue(place):
                        if line.alone():
                            with contextlib.suppress(LanternError):
                                self.leave_queue()
                        raise self.core.not_waited(place)
                if left > 0:
                    self._heard(sha256, source, None, left)
                    self.sleep(min(left, LOOK))  # the event `turn` may come meanwhile
                    continue
                if line.told():
                    return
                try:
                    self.queue_place()
                except (InMaintenance, PinMismatch):
                    raise
                except (TransportError, ServerError, SlowDown) as e:
                    if near and not isinstance(e, SlowDown):
                        raise
                    line.put_off(min(3600, max(RETRY, getattr(e, "retry_after", None) or 0)))
                except (ProblemError, DocumentError, UnexpectedResponse):
                    return  # it does not say: the file's own answer will

    def offers(self, family: str) -> bool:
        """Whether the server offers `family` (`library`, `homebrew`…) to this caller, in a schema this
        library reads (the handshake is read first if it was not)."""
        if self.core.hello is None:
            self.handshake()
        return self.core.offers(family)

    # Library (SPEC.md § 6).

    def apps(
        self,
        *,
        platform: str | None = None,
        type: str | None = None,
        format: str | None = None,
        title_id: str | None = None,
        q: str | None = None,
        sort: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> AppsPage:
        """One page of apps; `next` is the cursor of the following page. `format` keeps the apps of one package
        format (an unknown format gives an empty list, SPEC.md § 6.2)."""
        return self._send(
            self.core.apps(
                platform=platform,
                type=type,
                format=format,
                title_id=title_id,
                q=q,
                sort=sort,
                page_size=page_size,
                cursor=cursor,
            )
        )

    def iter_apps(
        self,
        *,
        platform: str | None = None,
        type: str | None = None,
        format: str | None = None,
        title_id: str | None = None,
        q: str | None = None,
        sort: str | None = None,
        page_size: int | None = None,
    ) -> Iterator[App]:
        """Every app, page by page. An expired cursor raises Gone: read the list again from its start."""
        call = self.core.apps(
            platform=platform,
            type=type,
            format=format,
            title_id=title_id,
            q=q,
            sort=sort,
            page_size=page_size,
            cursor=None,
        )
        return self._pages(call, lambda p: p.items, lambda p: p.next)

    def missing(
        self,
        installed: Iterable[InstalledApp | tuple[str, int]],
        want: Iterable[str] = ("update", "dlc"),
        *,
        platform: str | None = None,
        formats: Iterable[str] | None = None,
        satisfies: Iterable[str] | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> AppsPage:
        """What the device is missing (SPEC.md § 6.3): `installed` as (app_id, version_code).

        `formats`: the package formats the device reads, `satisfies`: the `requires` tokens it provides; the
        server leaves out the apps the device cannot install. None sends no filter, an empty list filters out every
        app (none has no format). Whatever you install, check it with lantern.variants.install_decision: a client
        MUST NOT install a format or a token it does not know (L-6.1-3, L-6.1-4)."""
        return self._send(
            self.core.missing(
                installed,
                want,
                platform=platform,
                page_size=page_size,
                cursor=cursor,
                formats=formats,
                satisfies=satisfies,
            )
        )

    def iter_missing(
        self,
        installed: Iterable[InstalledApp | tuple[str, int]],
        want: Iterable[str] = ("update", "dlc"),
        *,
        platform: str | None = None,
        formats: Iterable[str] | None = None,
        satisfies: Iterable[str] | None = None,
        page_size: int | None = None,
    ) -> Iterator[App]:
        call = self.core.missing(
            list(installed),
            want,
            platform=platform,
            page_size=page_size,
            cursor=None,
            formats=formats,
            satisfies=satisfies,
        )
        return self._pages(call, lambda p: p.items, lambda p: p.next)

    def changes(self, since: str | None = None, *, platform: str | None = None) -> Changes:
        """The apps added and removed since a token (none, and the current token, without one).
        A token too old raises Gone: read the whole library again."""
        return self._send(self.core.changes(since, platform))

    def sections(self, *, platform: str | None = None) -> Sections:
        return self._send(self.core.sections(platform))

    # Events (SPEC.md § 18).

    def events(
        self,
        since: str | None = None,
        *,
        platform: str | None = None,
        reconnect: bool = True,
        sleep: Callable[[float], None] = time.sleep,
    ) -> EventStream:
        """The server's event stream (SPEC.md § 18.1), from `since` (an event id or a changes token: what
        was missed in between comes first), or from now. It connects again by itself after a cut, waiting
        the server's `retry` (lantern.client.streams); hold one per server at most (L-18.4-3)."""
        return EventStream(self, since, platform=platform, reconnect=reconnect, sleep=sleep)

    def wait_changes(self, since: str, wait: int = 60, *, platform: str | None = None) -> Changes:
        """A long poll (SPEC.md § 18.3): answered as soon as an event comes after `since`, or after `wait`
        seconds (lowered to the server's `limits.wait`); its `events` and its new `since`."""
        if self.core.base is None:
            self.handshake()
        changes = self._send(self.core.wait_changes(since, wait, platform, self.timeout))
        for event in events_of(changes):
            self.core.announced(event)
        return changes

    def poll_events(self, since: str, wait: int = 60, *, platform: str | None = None) -> tuple[list[ServerEvent], str]:
        """The events of a long poll, read by the rules of SPEC.md § 18.1 (one of a type this library does
        not know, or of a newer schema, is skipped), and the token to ask again with, at once."""
        changes = self.wait_changes(since, wait, platform=platform)
        return events_of(changes), changes.since

    # Grants, mirrors and peers (SPEC.md § 19).

    def grant(self, sha256: str, size: int, *, platform: str | None = None) -> Grant:
        """A grant for a file of the library (scope `library`), checked: of that file, verifying by the
        handshake's `peers.key`, not expired (IntegrityError otherwise). It goes to a peer, alone."""
        if self.core.hello is None:
            self.handshake()
        found = self._send(self.core.grant(sha256, platform))
        self.core.check_grant(found, sha256, size)
        return found

    def _side_transport(self, peer: bool, pin: str | None = None) -> Transport:
        """The transport of mirrors (certificates checked) or of peers (a console's own key: nothing but a
        grant goes there, SPEC.md § 19.4). With a `pin`, one that checks its connection's key against it before
        it sends a byte: a peer over HTTPS (§ 19.6), unless the caller gave a `peer_transport` of its own, and
        a grant's source whose server gave an `spki` (§ 19.7, L-19.7-6), whatever the caller gave."""
        if pin is None or (peer and self._custom_peer_transport):
            return self.peer_transport if peer else self.mirror_transport
        if pin not in self._pinned_transports:
            self._pinned_transports[pin] = StdlibTransport(pin=pin)
        return self._pinned_transports[pin]

    def vet_peers(self, peers: Sequence[FoundPeer]) -> list[VettedPeer]:
        """The peers a grant may go to (SPEC.md § 19.6): each one's state decided from its pin, its reply and
        the certificate its connection presents; a state that asks goes to `peer_chooser`, none refuses."""
        return vet_peers(peers, self.peer_pins, self.peer_chooser, lambda p: read_peer_spki(p, self.timeout))

    def _grant_or_none(self, file: App | Package, platform: str | None) -> Grant | None:
        try:
            return self.grant(file.sha256, file.size, platform=platform)
        except InMaintenance:
            raise
        except (LanternError, ValueError):
            return None

    def _renew(self, route: Route, platform: str | None) -> None:
        """Another grant for `route`; in maintenance, a server that gives none is asked again once it is over."""
        try:
            route.granted(self._grant_or_none(route.file, platform))
        except InMaintenance:
            route.withheld()

    def _route(
        self, file: App | Package, *, sources: bool, mirrors: bool, peers: Sequence[FoundPeer], platform: str | None
    ) -> Route:
        """Where the exact bytes of `file` are read (SPEC.md § 19): the sources its grant names (§ 19.7), its
        mirrors, 8 at most, 2 peers at most, plain HTTP only to a private network (L-19.2-1, L-19.4-6,
        L-19.5-2), and the server last. The grant is asked for once, for a server whose handshake offers them."""
        vetted = self.vet_peers(peers_to_ask(self.core.hello, peers, link=self.peer_links))
        if vetted and self.core.hello is None:
            self.handshake()
        hello = self.core.hello
        wanted = vetted or (sources and hello is not None and hello.peers is not None)
        route = Route(
            file,
            memory=self.mirror_memory,
            now=self.core.now,
            mirrors=mirror_sources(file, mirrors),
            peers=[v.peer for v in vetted],
            pins={v.peer.url: v.spki for v in vetted},
            named=sources,
            patience=self.patience,
        )
        if wanted:
            self._renew(route, platform)
        return route

    def download_from(
        self,
        file: App | Package,
        dest: str | Path,
        *,
        mirrors: bool = True,
        peers: Sequence[FoundPeer] = (),
        platform: str | None = None,
        progress: Progress | None = None,
        system: str | None = None,
        on_system: OnSystem | None = None,
        sources: bool = True,
    ) -> Path:
        """An app's or a package's file, from its mirrors and from peers first, then from the server
        (SPEC.md § 19): whatever gave the bytes, they are checked by the size and SHA-256 of the server's
        document before they are kept (L-19.1-1), and a source that gave more than the size, or bytes
        that fail the check, is left for the next (L-19.1-3). No token, signature or cookie goes to a
        mirror or a peer; a peer gets a grant, asked for once (L-19.1-2). Plain HTTP only to a private
        network's address (L-19.2-1, L-19.4-6); at most 2 peers are tried (L-19.5-2). With `system` (the device's
        system version, dotted), an app that asks for a newer one (`min_system`) is said so before anything is
        read, to `on_system(check)`, which returns False to stop (SystemTooOld); an exact version is refused
        when there is no `on_system` (L-6.1-8, L-6.1-9).

        With `sources`, and a server whose handshake offers grants, the mirrors that ask for a grant and that the
        server names for this file (§ 19.7) come first. The file is then read as ranges: each chunk checked by the
        server's index before it is kept, when the file has one, and what an interrupted call left at
        `<dest>.part` taken again. A source that lies, refuses, stalls or slows down is left for the next one, then
        for the server, from the last chunk checked, and nothing is raised (L-19.7-9 to L-19.7-11): only what the
        server itself answers is."""
        self._check_system(file, system, on_system)
        route = self._route(file, sources=sources, mirrors=mirrors, peers=peers, platform=platform)
        while route.unanswered and not route.sources() and self.core.holds("library") is not None:
            self._wait_over(file.sha256, file.file, self.core.in_maintenance())
            self._renew(route, platform)  # its mirrors spare a server that has just come back
        if file.size and route.named():
            try:
                return self._download_route(file, dest, route, platform, progress)
            except IntegrityError:  # its index does not agree with its document: the whole file, L-22.3-4
                return self.download(
                    file.file, dest, sha256=file.sha256, size=file.size, resume=False, progress=progress
                )
        for source in route.sources():
            try:
                return self._download_source(
                    source,
                    transport=self._side_transport(bool(source.peer), source.pin),
                    sha256=file.sha256,
                    size=file.size,
                    dest=dest,
                    progress=progress,
                )
            except SOURCE_FAILURES:
                continue
        left = part_path(dest).is_file()  # by an earlier call, of the server's bytes or of a source's
        try:
            return self.download(file.file, dest, sha256=file.sha256, size=file.size, progress=progress)
        except IntegrityError:
            if not left:
                raise
        return self.download(file.file, dest, sha256=file.sha256, size=file.size, progress=progress)

    def read_checked(
        self,
        file: App | Package,
        *,
        mirrors: bool = True,
        peers: Sequence[FoundPeer] = (),
        platform: str | None = None,
        sources: bool = True,
    ) -> Iterator[bytes]:
        """An app's or a package's file, a chunk at a time, for an installer that takes it as it comes (SPEC.md
        § 22.5): read from the sources download_from() reads, each chunk held whole and checked by the server's
        index before it is given (L-22.5-1, L-22.5-2); one that fails is taken from the next source (L-22.5-4).
        UnusableIndex, before anything is read, for a file without an index. IntegrityError at the end when the
        whole file is not its document's: what was installed is then undone, so make nothing final before the
        last chunk was given and the iteration ended (L-22.5-3)."""
        index = self._index(file)
        route = self._route(file, sources=sources, mirrors=mirrors, peers=peers, platform=platform)
        for body in self._read_route(FileReader(file, index, route), platform):
            if body is not None:
                yield body

    def _read_route(self, reader: FileReader, platform: str | None) -> Iterator[bytes | None]:
        """What the reader keeps, in the file's order; None when all given before is to be thrown away."""
        file, route = reader.file, reader.route
        while True:
            while not reader.finished:
                if route.needs_grant():
                    self._renew(route, platform)
                if wait := route.delay():
                    self._pause(file.sha256, route.current(), route.later, wait)
                source, start, end = reader.next()
                try:
                    if source.peer is not None and isinstance(route, Nearby):
                        asked = self._from_holder(route, source, start, end)
                    else:
                        asked = self._range(file=file, source=source, start=start, end=end, route=route)
                    with closing(asked) as blocks:
                        for data in blocks:
                            yield from reader.feed(data)
                            reader.mark()
                    reader.ended()
                except SOURCE_FAILURES as e:
                    if not self._goes_on(route, source, e, platform):
                        reader.failed(e)
            if reader.finish():
                return
            yield None

    def _goes_on(self, route: Route, source: Source, error: LanternError, platform: str | None) -> bool:
        """Whether a file goes on after `error`: the server's maintenance, which was waited for, or its line, in which
        the next range waits; or for one read while the server may be away, a clock that drifted meanwhile."""
        if isinstance(error, Queued) and self._queues(source):
            if error.left:
                raise error
            return True
        if isinstance(route, Nearby):
            if source.peer is not None or not isinstance(error, SignatureExpired) or not route.takes_the_time():
                return False
            return self.core.adjust_clock(Headers(error.headers))
        if source.peer is not None or not isinstance(error, InMaintenance):
            return False
        self._wait_over(route.file.sha256, source.url, error)
        route.begun = False
        if route.unanswered:
            self._renew(route, platform)
        return True

    def _download_route(
        self, file: App | Package, dest: str | Path, route: Route, platform: str | None, progress: Progress | None
    ) -> Path:
        """The file by `route`, through `<dest>.part`: what was checked chunk by chunk stays there for the next
        call when the server fails too, the rest is deleted."""
        try:
            index = self._route_index(file, route)
        except (LanternError, ValueError):
            index = None
        reader, part = FileReader(file, index, route), part_path(dest)
        kept = reader.resume(part)
        try:
            with _files.open_part(part, resume=kept > 0) as f:
                f.truncate(kept)
                for body in self._read_route(reader, platform):
                    if body is None:
                        f.seek(0)
                        f.truncate()
                        continue
                    f.write(body)
                    if progress is not None:
                        progress(reader.offset, file.size)
        except BaseException as e:
            if isinstance(e, IntegrityError) or (index is None and not isinstance(e, InMaintenance | Queued)):
                part.unlink(missing_ok=True)
            raise
        _files.commit_part(part, dest)
        return Path(dest)

    def _check_system(self, file: App | Package, system: str | None, on_system: OnSystem | None) -> None:
        """What a client does about `min_system` before it downloads (SPEC.md § 6.1, L-6.1-8, L-6.1-9)."""
        check = check_min_system(file, system)
        if check.decision != "ok":
            ensure_system(check, NO_CALLBACK if on_system is None else on_system(check))

    # Differential updates (SPEC.md § 22).

    def chunk_index(self, file: App | Package, *, timeout: float | None = None) -> Index:
        """The chunk index an app's or a package's `chunks` points at, read and checked before it is used
        (L-22.3-1): its bytes of the size and SHA-256 `chunks` gives, of schema 1 and of this file, a chunker
        this library knows, chunks within the limits. UnusableIndex otherwise (the whole file is then read)."""
        ref = file.chunks
        if ref is None:
            raise UnusableIndex("the document gives no chunk index for this file")
        if not 0 < ref.size <= INDEX_LIMIT:
            raise UnusableIndex(f"a chunk index of {ref.size} bytes")
        try:
            raw = self.fetch(ref.url, sha256=ref.sha256, size=ref.size, timeout=timeout)
        except IntegrityError as e:
            raise UnusableIndex(str(e)) from None
        return read_index(raw, sha256=file.sha256, size=file.size, ref=ref)

    def _index(self, file: App | Package) -> Index:
        """chunk_index(), a maintenance waited for as `on_maintenance` says."""
        while True:
            try:
                return self.chunk_index(file)
            except InMaintenance as e:
                self._wait_over(file.sha256, file.chunks.url if file.chunks is not None else file.file, e)

    def chunk_index_of(self, sha256: str, size: int, *, platform: str | None = None) -> Index:
        """The chunk index of the file of `sha256` and `size`, asked of the server by that SHA-256 alone
        (GET <base>/v1/chunks/sha256/{hex}, SPEC.md § 22.1): NotFound when the server has none for this
        caller; UnusableIndex when it fails the checks of read_index()."""
        doc = self._send(self.core.chunk_index(sha256, platform))
        return read_index(canonical(doc), sha256=sha256, size=size)

    def download_delta(
        self,
        file: App | Package,
        dest: str | Path,
        *,
        seeds: Sequence[Seed],
        mirrors: bool = True,
        peers: Sequence[FoundPeer] = (),
        platform: str | None = None,
        progress: Progress | None = None,
        system: str | None = None,
        on_system: OnSystem | None = None,
        sources: bool = True,
    ) -> Path:
        """An app's or a package's file put together from `seeds`, the bytes of an older version the caller
        holds (bytes, or the paths of files), and the ranges of the file they lack (SPEC.md § 22.3): the index
        is read and checked, each seed cut by its chunker, each chunk found there taken, the others read as
        ranges from the grant's sources, the mirrors, the peers and then the server (§ 19), each checked by its
        SHA-256 as it comes, then the whole file by the document's size and SHA-256 before `dest` exists. Never more
        written than the file's size, nor more read of a source than the range asked (L-22.3-3).

        An interrupted call (a kill, a hard network drop) leaves `<dest>.part`, a verified prefix of the file:
        the next call keeps it as `<dest>.seed`, one more seed (even with no `seeds` of the caller's), so the
        chunks already there are not read again; `last_delta.resumed` counts them.

        When the file has no index or no seed shares a chunk with it, or an index, a chunk, a seed or every
        source fails, the whole file is read as download_from() does (L-22.3-4); `last_delta` says which
        happened and how many bytes each way. `system` and `on_system` are asked before the index is read, as in
        download_from()."""
        self._check_system(file, system, on_system)
        report = self.last_delta = DeltaReport()
        part = part_path(dest)
        if file.chunks is None or not (seeds or has_leftover(dest)):
            report.reason = delta_skip_reason(file)
        else:
            try:
                return self._delta(
                    file,
                    dest,
                    part=part,
                    seeds=seeds,
                    mirrors=mirrors,
                    peers=peers,
                    platform=platform,
                    progress=progress,
                    report=report,
                    named=sources,
                )
            except (InMaintenance, Queued):  # what is there is a seed of the next call
                raise
            except (LanternError, ValueError, OSError) as e:
                part.unlink(missing_ok=True)
                self.last_delta = report = delta_failure(e)
        return self.download_from(
            file, dest, mirrors=mirrors, peers=peers, platform=platform, progress=progress, sources=sources
        )

    def _delta(
        self,
        file: App | Package,
        dest: str | Path,
        *,
        part: Path,
        seeds: Sequence[Seed],
        mirrors: bool,
        peers: Sequence[FoundPeer],
        platform: str | None,
        progress: Progress | None,
        report: DeltaReport,
        named: bool,
    ) -> Path:
        index = self._index(file)
        left = claim_leftover(dest)
        try:
            assembly = Assembly(file, index, [*seeds, left] if left else seeds, resumed=len(seeds) if left else None)
            assembly.report = report
            if not assembly.shares:
                raise NothingShared("no chunk of the seeds is in the file")
            route = self._route(file, sources=named, mirrors=mirrors, peers=peers, platform=platform)
            with _files.open_part(part, resume=False) as f:
                for read, group in assembly.groups:
                    if read:
                        self._read_group(
                            assembly=assembly, group=group, route=route, out=f, platform=platform, progress=progress
                        )
                        continue
                    for piece in group:
                        f.write(assembly.take(piece, assembly.seed(piece)))
                        if progress is not None:
                            progress(assembly.hasher.size, file.size)
            assembly.finish()
        finally:
            if left:
                left.unlink(missing_ok=True)
        _files.commit_part(Path(part), dest)
        report.used = True
        return Path(dest)

    def _read_group(
        self,
        *,
        assembly: Assembly,
        group: list[Piece],
        route: Route,
        out: BinaryIO,
        platform: str | None,
        progress: Progress | None,
    ) -> None:
        """The pieces one range holds, from the first source that gives them: a source that fails after some
        pieces were checked and written is left for the next, which is asked for the rest alone."""
        done, file = 0, route.file
        while done < len(group):
            if route.needs_grant():
                self._renew(route, platform)
            if wait := route.delay():
                self._pause(file.sha256, route.current(), route.later, wait)
            source, rest = route.current(), group[done:]
            collector = Collector(rest)
            start, end = group_window(rest)
            try:
                for data in self._range(file=file, source=source, start=start, end=end, route=route):
                    for piece, body in collector.feed(data):
                        out.write(assembly.take(piece, body))
                        assembly.report.read += piece.length
                        done += 1
                        route.later.came(source.url)
                        if progress is not None:
                            progress(assembly.hasher.size, file.size)
                collector.finish()
                assembly.report.ranges += 1
            except SOURCE_FAILURES as e:
                if not self._goes_on(route, source, e, platform):
                    route.failed(source, e)

    def _range(self, *, file: App | Package, source: Source, start: int, end: int, route: Route) -> Generator[bytes]:
        """The bytes `start` to `end` of the file at `source`, as they arrive: 206 of exactly that range
        (UnexpectedResponse for a source that answers otherwise, the whole file included), no more than the
        range (L-22.3-3). The server gets the client's credentials; a mirror or a peer, none, and is given up
        after 10 seconds of silence."""
        url, timeout, who = source.url, self.timeout, object()
        near = isinstance(route, Nearby)
        try:
            if source.peer is None:
                if not route.begun:
                    self._enter(self.core.file_family(url))
                self._wait_turn(who, file.sha256, url, near=near)
                if near:
                    timeout = min(timeout, SILENCE)  # then its permit is used (L-27.6-1)
                request = self.core.prepare(
                    "GET", self.core.url(url), headers=self._file_headers(url, range_headers(start, end))
                )
                transport = self.transport
            else:
                request = range_request(self.core.user_agent, url, source.headers, start, end)
                transport, timeout = self._side_transport(source.peer, source.pin), min(timeout, SILENCE)
            span = Span(url, start, end)
            with transport.send(request, timeout=timeout) as response:
                if response.status >= 400:
                    said = self.core.refusal if source.peer is None else self.core.error
                    raise said(url, response.status, response.headers, _error_body(response))
                if source.peer is None:
                    route.begun = True
                    self.core.line.served(who)
                self._heard(file.sha256, source, pace_of(response.headers, server=source.peer is None))
                check_range(
                    response.status,
                    response.headers,
                    start=start,
                    end=end,
                    size=file.size,
                    sha256=file.sha256,
                    what=url,
                )
                for chunk in response.iter_bytes():
                    span.add(chunk)
                    yield chunk
                span.finish()
        finally:
            self.core.line.release(who)

    def _download_source(
        self,
        source: Source,
        *,
        transport: Transport,
        sha256: str,
        size: int,
        dest: str | Path,
        progress: Progress | None,
    ) -> Path:
        """One mirror's or peer's file: a bare request (no credential, no signature), checked as it arrives,
        kept only once whole and right."""
        url = source.url
        request = whole_request(self.core.user_agent, url, source.headers)
        verifier = Verifier(sha256, size, url)
        target = Path(dest)
        part = part_path(target)
        hasher = Sha256()
        with transport.send(request, timeout=self.timeout) as response:
            if response.status != 200:
                raise self.core.error(url, response.status, response.headers, _error_body(response))
            self._heard(sha256, source, pace_of(response.headers, server=False))
            verifier.start(response.status, response.headers, 0)
            try:
                with _files.open_part(part, resume=False) as f:
                    for chunk in response.iter_bytes():
                        verifier.feed(hasher, chunk)
                        f.write(chunk)
                        if progress is not None:
                            progress(hasher.size, size)
                verifier.finish(hasher)
            except BaseException:
                part.unlink(missing_ok=True)
                raise
        _files.commit_part(part, target)
        return target

    # Sync (SPEC.md § 20), with the user's consent alone.

    def _consent(self, collection: str | None, *, write: bool) -> syncing.SyncConsent:
        """The consent a sync call needs (L-20.1-1, L-20.1-2): ConsentRequired, before anything is sent."""
        hello = self.core.hello or self.handshake()
        return syncing.consent_for(self.sync_consent, hello.uid, collection, write=write)

    def _generation(self, consent: syncing.SyncConsent, found: str) -> None:
        """Another generation than the one kept: the data was deleted since; consent and copy are dropped,
        and nothing is written back (L-20.3-2)."""
        if not syncing.same_generation(consent, found):
            self.sync_consent = None
            raise syncing.SyncReset(consent.generation, found)

    def sync(self) -> Sync:
        """GET /v1/sync: the generation, each collection's revision, and this device's id."""
        consent = self._consent(None, write=False)
        found = self._send(self.core.sync_overview())
        self._generation(consent, found.generation)
        return found

    def sync_items(
        self, collection: str, since: int | None = None, *, page_size: int | None = None
    ) -> tuple[list[syncing.Item], int]:
        """The items of a collection (every live one, or every change after the revision `since`, deletions
        included), page by page; and the collection's revision when its first page was read. Gone when the
        server keeps no deletions that far back: read the collection whole."""
        consent = self._consent(collection, write=False)
        call = self.core.sync_read(collection, since, page_size, None)
        items: list[syncing.Item] = []
        rev: int | None = None
        seen: set[str] = set()
        while True:
            page = self._send(call)
            self._generation(consent, page.generation)
            rev = page.rev if rev is None else rev
            items += [item_of(i) for i in page.items]
            following = next_cursor(seen, page.next, "sync")
            if following is None:
                consent.revs[collection] = rev
                return items, rev
            call = call.with_cursor(following)

    def sync_write(self, collection: str, items: Sequence[syncing.Item], *, if_match: bool = False) -> SyncCollection:
        """PATCH items (SPEC.md § 20.4), each merged by the server as § 20.4's rule says; the answer gives
        each as the server then keeps it. `if_match` makes the write all or nothing against the revision
        last read (PreconditionFailed when the collection changed since: read it again). `installed` needs
        the user's consent by name; a device writes its own item there only."""
        consent = self._consent(collection, write=True)
        if consent.generation is None:
            self.sync()
        assert consent.generation is not None
        tag = None
        if if_match:
            if collection not in consent.revs:
                raise ValueError("if_match needs the collection read first (sync_items())")
            tag = f'"{consent.generation}-{consent.revs[collection]}"'
        try:
            found = self._send(self.core.sync_write(collection, consent.generation, items, tag))
        except Conflict as e:
            self.sync_consent = None  # another generation: the data was deleted since (L-20.3-2)
            raise syncing.SyncReset(consent.generation, "?") from e
        self._generation(consent, found.generation)
        return found

    def delete_sync(self, collection: str | None = None) -> None:
        """Erases what the server keeps of a collection, or of every one (SPEC.md § 20.5), at the user's
        word: when they turn sync off, it is offered whatever the consent (L-20.1-3). The consent's
        generation is dropped: the next read gives a new one."""
        self._send(self.core.sync_delete(collection))
        if self.sync_consent is not None:
            self.sync_consent.generation = None
            self.sync_consent.revs.clear()

    # Encrypted saves (SPEC.md § 9.4).

    def save_encrypted(
        self,
        title_id: str,
        archive: bytes,
        key: e2e.SaveKey,
        *,
        kind: str | None = None,
        slot: str | None = None,
        game_version_code: int | None = None,
        profile: str | None = None,
        note: str | None = None,
        platform: str | None = None,
        parents: Sequence[str] | None = None,
        sealed: str | Callable[[str], str] | None = None,
    ) -> Save:
        """A backup encrypted on the device, in one request: its bytes and Content-Digest the encrypted
        ones, its key id in Lantern-Save-Encryption. `profile` and `note` stay in clear: leave them out
        unless the user wants them shown (L-9.4-6). The key never leaves the device (L-9.4-2).

        `parents` and `sealed` (§ 9.6): what the backup was made from, and what it says of itself. The sealed
        block names the SHA-256 of the encrypted bytes, made here: give `sealed` as a function of it, such as
        `lambda sha256: e2e.seal_block(key, platform, title_id, e2e.SaveBlock(sha256, parents, …))`."""
        data = e2e.encrypt(key, archive)
        if callable(sealed):
            sealed = sealed(sha256_hex(data))
        if self.core.hello is None:  # a server closed to new saves is sent nothing (L-9.1-5)
            self.handshake()
        return self._send(
            self.core.save_post(
                title_id,
                data,
                kind=kind,
                slot=slot,
                game_version_code=game_version_code,
                profile=profile,
                note=note,
                platform=platform,
                key_id=key.key_id,
                parents=parents,
                sealed=sealed,
            )
        )

    def upload_encrypted_save(
        self,
        title_id: str,
        archive: str | Path,
        key: e2e.SaveKey,
        *,
        kind: str | None = None,
        slot: str | None = None,
        game_version_code: int | None = None,
        profile: str | None = None,
        note: str | None = None,
        platform: str | None = None,
        parents: Sequence[str] | None = None,
        sealed: str | Callable[[str], str] | None = None,
        resume: str | None = None,
        header: bytes | None = None,
        progress: Progress | None = None,
    ) -> Save:
        """A backup of any size, encrypted on the device and sent by resumable upload (SPEC.md § 9.3,
        § 9.4), without an encrypted copy on disk: the encrypted bytes are made again from the archive and
        their header for each chunk. A new file key and nonce for each backup (L-9.4-3); to resume, give
        `resume` (self.last_upload) and `header` (self.last_header), which encrypt again to the same
        bytes. `parents` and `sealed` (§ 9.6) as save_encrypted() takes them; a resumed upload has its own already."""
        source = Path(archive)
        if resume is None:
            header = e2e.make_header(key)
        elif header is None:
            raise ValueError("resuming an encrypted upload needs the header it began with (self.last_header)")
        size = e2e.encrypted_size(source.stat().st_size)
        tags: dict[int, bytes] = {} if resume is None or self.last_tags is None else self.last_tags
        if resume is None:
            hasher = Sha256()
            for piece in e2e.iter_encrypted(key, source, header, tags=tags):
                hasher.update(piece)
            digest = hasher.hexdigest()
            if callable(sealed):
                sealed = sealed(digest)
            request = upload_request(
                size,
                digest,
                kind=kind,
                slot=slot,
                game_version_code=game_version_code,
                profile=profile,
                note=note,
                encryption=Encryption(scheme=e2e.SCHEME, key_id=key.key_id),
                parents=parents,
                sealed=sealed,
            )
            if self.core.hello is None:  # a server closed to new saves is sent nothing (L-9.1-5)
                self.handshake()
            address, chunk_size, offset = opened_upload(self._send(self.core.upload_open(title_id, request, platform)))
        else:
            address = resume
            offset, chunk_size = resumed_upload(self._send(self.core.upload_state(resume)))
        self.last_upload, self.last_header, self.last_tags = address, header, tags
        while True:
            chunk = bytearray()
            for piece in e2e.iter_encrypted(key, source, header, offset, tags):
                chunk += piece
                if len(chunk) >= chunk_size:
                    break
            result = self._send(self.core.upload_chunk(address, offset, bytes(chunk[:chunk_size])))
            if isinstance(result, Save):
                self.last_upload = self.last_header = self.last_tags = None
                if progress is not None:
                    progress(size, size)
                return result
            offset = next_offset(result, offset, size)
            if progress is not None:
                progress(offset, size)

    def download_encrypted_save(self, save: Save, key: e2e.SaveKey, dest: str | Path) -> Path:
        """A backup encrypted on the device: its bytes checked against its sha256, then decrypted into
        `dest` only when every chunk opens (RefusedBackup otherwise, and nothing is kept, L-9.4-1)."""
        if save.encryption is None or save.encryption.scheme != e2e.SCHEME:
            raise e2e.RefusedBackup("not a backup encrypted with lantern-save-e2e-1")
        if save.encryption.key_id != key.key_id:
            raise e2e.RefusedBackup(f"a backup of the key {save.encryption.key_id}, not of {key.key_id}")
        target = Path(dest)
        sealed = target.with_name(target.name + ".lne")
        try:
            self.download_save(save, sealed, resume=False)
            return e2e.decrypt_file(key, sealed, target)
        finally:
            sealed.unlink(missing_ok=True)

    # Titles (SPEC.md § 7).

    def title(self, title_id: str, *, platform: str | None = None) -> Title:
        return self._send(self.core.title(title_id, platform))

    def titles(self, ids: Iterable[str], *, platform: str | None = None) -> Titles:
        """Many titles at once: asked for by 100 at most per request, and put together."""
        return merge_titles([self._send(self.core.titles(part, platform)) for part in chunked(ids)])

    def title_changes(self, since: str | None = None, *, platform: str | None = None) -> TitleChanges:
        return self._send(self.core.title_changes(since, platform))

    def iter_title_changes(self, since: str | None = None, *, platform: str | None = None) -> Iterator[TitleChanges]:
        """Title changes until `more` is false; the last one's `since` is the next token."""
        while True:
            changes = self.title_changes(since, platform=platform)
            yield changes
            if not changes.more or changes.since == since:
                return
            since = changes.since

    # Homebrew (SPEC.md § 8).

    def homebrew(
        self,
        *,
        platform: str | None = None,
        q: str | None = None,
        kind: str | None = None,
        genre: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> HomebrewPage:
        """One page of entries, without their manifests (read an entry for them)."""
        return self._send(
            self.core.homebrew(platform=platform, q=q, kind=kind, genre=genre, page_size=page_size, cursor=cursor)
        )

    def iter_homebrew(
        self,
        *,
        platform: str | None = None,
        q: str | None = None,
        kind: str | None = None,
        genre: str | None = None,
        page_size: int | None = None,
    ) -> Iterator[HomebrewEntry]:
        call = self.core.homebrew(platform=platform, q=q, kind=kind, genre=genre, page_size=page_size, cursor=None)
        return self._pages(call, lambda p: p.items, lambda p: p.next)

    def homebrew_entry(self, homebrew_id: str, *, platform: str | None = None) -> HomebrewEntry:
        """An entry, with its manifests."""
        return self._send(self.core.homebrew_entry(homebrew_id, platform))

    def homebrew_updates(
        self,
        installed: Iterable[InstalledHomebrew | tuple[str, int]],
        *,
        platform: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> HomebrewPage:
        """The entries newer than what is installed: `installed` as (id, build)."""
        return self._send(self.core.homebrew_updates(installed, platform=platform, page_size=page_size, cursor=cursor))

    def iter_homebrew_updates(
        self,
        installed: Iterable[InstalledHomebrew | tuple[str, int]],
        *,
        platform: str | None = None,
        page_size: int | None = None,
    ) -> Iterator[HomebrewEntry]:
        call = self.core.homebrew_updates(list(installed), platform=platform, page_size=page_size, cursor=None)
        return self._pages(call, lambda p: p.items, lambda p: p.next)

    # Cheats (SPEC.md § 10).

    def cheats(
        self, *, title_id: str | None = None, build_id: str | None = None, platform: str | None = None
    ) -> CheatSets:
        return self._send(self.core.cheats(title_id=title_id, build_id=build_id, platform=platform))

    def cheat_text(self, cheat: CheatSet) -> str:
        """A set's text, checked against its size and SHA-256 (1 MiB at most)."""
        if cheat.size > CHEAT_SET:
            raise DocumentError(f"cheat set {cheat.id}: {cheat.size} bytes, above {CHEAT_SET}")
        if self.core.base is None:
            self.handshake()
        data = self.fetch(self.core.cheat_url(cheat.id), sha256=cheat.sha256, size=cheat.size)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise DocumentError(f"cheat set {cheat.id}: not UTF-8 text") from e

    # Pairing (SPEC.md § 5.2 to § 5.5).

    def pair(
        self,
        device: str,
        scopes: Sequence[str],
        *,
        key: DeviceKey | None | bool = True,
        invitation: str | None = None,
        app: ClientApp | None = None,
        agreed: Sequence[str] | None = None,
        agreed_services: Sequence[str] | None = None,
        store: ServerStore | None = None,
    ) -> Pairing:
        """Asks to pair: makes a device key (`key=True`, a new one; a DeviceKey
        given; or False for a bearer-only token), sends it with the device's
        name, the scopes asked for, an invitation's code when there is one and
        the app (`app`, its name and version, that the account's user will see),
        and gives what the device shows. The key of the server's connection is
        pinned from then on when no CA vouched for it.

        `store`: where the app keeps its servers. With `key=True`, the key it keeps for this server is sent again,
        so that a suspension is not lifted by pairing again (SPEC.md § 5.4, § 5.11); a new one is made for a
        server it has none for.

        `agreed`: where the server requires something (the handshake's `asks`, SPEC.md § 5.10), the required
        choices that its user accepted on the screen shown first, `lantern.asks.pairing_plan().agreed`. It is
        sent only to such a server; NotAgreed, and nothing sent, when a required use is not in it, or when the
        server requires a choice that this version does not know.

        `agreed_services`: where the server requires a service whose scope is asked for (§ 5.12), those that its
        user accepted, `lantern.asks.services_plan().agreed_services`; NotAgreed likewise."""
        if self.core.hello is None:
            self.handshake()
        if key is True:
            device_key: DeviceKey | None = device_key_for(self.core, store)
        else:
            device_key = key if isinstance(key, DeviceKey) else None
        call = self.core.pairing(
            device, scopes, device_key, invitation, app, agreed=agreed, agreed_services=agreed_services
        )
        doc = self._send(call)
        check_pairing_code(doc, self.core.root)
        spki = self.core.last_spki
        self._pin_seen(spki)
        poll = self.core.on_origin(doc.poll, "pairing poll")
        return Pairing(doc, device_key, spki, poll, interval=float(doc.interval))

    def _pin_seen(self, spki: str | None) -> None:
        """A key seen without a CA to vouch for it is the one polls and calls go over from then on (L-5.3-4)."""
        transport = self.transport
        if spki is not None and getattr(transport, "verify", True) is False and getattr(transport, "pin", 0) is None:
            transport.pin = spki  # type: ignore[attr-defined]

    def poll_pairing(self, pairing: Pairing) -> PairingToken | None:
        """One poll: the token's document once approved (then the client uses it), None while waiting.
        Gone when refused, expired or already collected."""
        signer = DeviceSigner(pairing.key, self.core.now) if pairing.key is not None else None
        try:
            answer = self._send(self.core.poll(pairing.poll_url, signer))
        except Gone as e:  # refused or expired when the server says which, ended otherwise (L-5.2-20)
            pairing.read(410, e.problem.to_json() if e.problem is not None else None)
            raise
        if isinstance(answer, PairingWaiting):
            pairing.read(202, answer.doc)
            return None
        pairing.read(200)
        self.set_token(answer.token, pairing.key if answer.bound is not False else None)
        return answer

    def wait_for_pairing(
        self,
        pairing: Pairing,
        *,
        store: ServerStore | None = None,
        sleep: Callable[[float], None] = time.sleep,
        on_progress: Callable[[PairingProgress], object] | None = None,
    ) -> ServerRecord:
        """Polls every `interval` until the user approves (or refuses: Gone), within the code's life; then
        keeps the server in `store` and gives its record. A 429 slows the polls down (RFC 8628 § 3.5).
        `on_progress` is told after each poll where the pairing stands and the seconds left (L-5.2-21), and at
        the end which one it was: `refused`, `expired`, or `ended` when the server did not say."""
        interval = pairing.interval
        while True:
            if pairing.expired:
                pairing.state = "expired"
                if on_progress is not None:
                    on_progress(pairing.progress)
                raise Gone(410)
            try:
                token = self.poll_pairing(pairing)
            except Gone:
                if on_progress is not None:
                    on_progress(pairing.progress)
                raise
            except SlowDown as e:
                interval = max(interval + 5, float(e.retry_after or 0))
                token = None
            except InMaintenance as e:  # the code lives on, if the server is back before it expires
                sleep(max(interval, float(e.retry_after)))
                continue
            if token is not None:
                self.handshake()
                record = token_record(self.core, pairing, token)
                if store is not None:
                    store.save(record)
                return record
            if on_progress is not None:
                on_progress(pairing.progress)
            sleep(interval)

    @classmethod
    def from_invitation(
        cls,
        link: str,
        device: str,
        scopes: Sequence[str],
        *,
        store: ServerStore | None = None,
        app: ClientApp | None = None,
        agreed: Sequence[str] | None = None,
        agreed_services: Sequence[str] | None = None,
        **options: object,
    ) -> tuple[LanternClient, ServerRecord]:
        """Redeems an invitation's link (SPEC.md § 5.5): the key it names is pinned without asking the user,
        and the pairing is approved at once."""
        found = invitation_link(link)
        if found.spki is not None and "transport" not in options:
            options["pin"] = found.spki
        client = cls(found.url, **options)  # type: ignore[arg-type]
        pairing = client.pair(
            device,
            scopes,
            invitation=found.code,
            app=app,
            agreed=agreed,
            agreed_services=agreed_services,
            store=store,
        )
        return client, client.wait_for_pairing(pairing, store=store, sleep=lambda s: time.sleep(min(s, 1.0)))

    # Saves (SPEC.md § 9).

    def saves(self, *, title_id: str | None = None, platform: str | None = None) -> Saves:
        """The account's backups, newest first per title."""
        return self._send(self.core.saves(title_id, platform))

    def save(
        self,
        title_id: str,
        data: bytes,
        *,
        kind: str | None = None,
        slot: str | None = None,
        game_version_code: int | None = None,
        profile: str | None = None,
        note: str | None = None,
        platform: str | None = None,
        parents: Sequence[str] | None = None,
        sealed: str | None = None,
    ) -> Save:
        """A save of at most limits.save_body bytes, in one request with its Content-Digest (SPEC.md § 9.2).
        `parents`: the save ids it was made from (§ 9.6): None says nothing of its line, an empty list that it
        starts one; `sealed` goes with an encrypted backup."""
        if self.core.hello is None:  # a server closed to new saves is sent nothing (L-9.1-5)
            self.handshake()
        return self._send(
            self.core.save_post(
                title_id,
                data,
                kind=kind,
                slot=slot,
                game_version_code=game_version_code,
                profile=profile,
                note=note,
                platform=platform,
                parents=parents,
                sealed=sealed,
            )
        )

    def upload_save(
        self,
        title_id: str,
        path: str | Path,
        *,
        kind: str | None = None,
        slot: str | None = None,
        game_version_code: int | None = None,
        profile: str | None = None,
        note: str | None = None,
        platform: str | None = None,
        parents: Sequence[str] | None = None,
        sealed: str | None = None,
        resume: str | None = None,
        progress: Progress | None = None,
    ) -> Save:
        """A save of any size, by resumable upload (SPEC.md § 9.3): opened, then sent in chunks of the
        server's `chunk_size`, each with its Content-Digest; `resume` is the address of an upload opened
        before, which goes on from where HEAD says. A lost connection raises TransportError: call again
        with the same `resume` (`self.last_upload`)."""
        source = Path(path)
        size = source.stat().st_size
        digest = sha256_file(source).hexdigest()
        if resume is None:
            request = upload_request(
                size,
                digest,
                kind=kind,
                slot=slot,
                game_version_code=game_version_code,
                profile=profile,
                note=note,
                parents=parents,
                sealed=sealed,
            )
            if self.core.hello is None:  # a server closed to new saves is sent nothing (L-9.1-5)
                self.handshake()
            address, chunk_size, offset = opened_upload(self._send(self.core.upload_open(title_id, request, platform)))
        else:
            address = resume
            offset, chunk_size = resumed_upload(self._send(self.core.upload_state(resume)))
        self.last_upload = address
        with source.open("rb") as f:
            while True:
                f.seek(offset)
                chunk = f.read(chunk_size)
                result = self._send(self.core.upload_chunk(address, offset, chunk))
                if isinstance(result, Save):
                    self.last_upload = None
                    if progress is not None:
                        progress(size, size)
                    return result
                offset = next_offset(result, offset, size)
                if progress is not None:
                    progress(offset, size)

    def upload_offset(self, upload: str) -> tuple[int, int | None]:
        """Where an upload stands: its Upload-Offset and Upload-Length (HEAD)."""
        state = self._send(self.core.upload_state(upload))
        return state.offset, state.length

    def upload_state(self, upload: str) -> UploadState:
        """Where an upload stands (HEAD, SPEC.md § 9.3): its Upload-Offset, Upload-Length and Lantern-Chunk-Size,
        the chunks to resume in (L-9.3-3); None for a header the server left out."""
        return self._send(self.core.upload_state(upload))

    def abandon_upload(self, upload: str) -> None:
        self._send(self.core.delete(upload, "upload"))

    def download_save(
        self, save: Save, dest: str | Path, *, resume: bool = True, progress: Progress | None = None
    ) -> Path:
        """A backup's archive, checked against its sha256."""
        if self.core.base is None:
            self.handshake()
        url = self.core.v1(self.core.save_path(save.title_id, save.save_id))
        return self.download(url, dest, sha256=save.sha256, size=save.size, resume=resume, progress=progress)

    def delete_save(self, save: Save) -> None:
        if self.core.base is None:
            self.handshake()
        self._send(self.core.delete(self.core.v1(self.core.save_path(save.title_id, save.save_id)), "save"))

    # An app's own backups (SPEC.md § 9.5).

    def app_backups(
        self,
        homebrew: str | None = None,
        *,
        platform: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> AppBackups:
        """The account's own backups of its apps, the newest first; with `homebrew`, its id, that one's."""
        return self._send(self.core.app_backups(homebrew, platform, page_size, cursor))

    def iter_app_backups(
        self, homebrew: str | None = None, *, platform: str | None = None, page_size: int | None = None
    ) -> Iterator[AppBackup]:
        return self._pages(
            self.core.app_backups(homebrew, platform, page_size, None), lambda p: p.items, lambda p: p.next
        )

    def saves_open(self) -> bool:
        """Whether a save may be sent here: False where the server does not offer saves, and where it is closed to
        new ones (offers("saves") is then True: those it has can still be read and erased, SPEC.md § 9.1)."""
        if self.core.hello is None:
            self.handshake()
        return self.core.saves_open()

    def app_backups_open(self) -> bool:
        """Whether an app may send its backups here: False where the server does not offer them, and where it is
        closed to new ones (offers("app_backups") is then True: those it has can still be read and erased)."""
        if self.core.hello is None:
            self.handshake()
        return self.core.app_backups_open()

    def app_backup_parts(self) -> str | None:
        """How the server asks what an app's backup holds: "optional" (offer it, nothing ticked), "proposed" (it may
        be ticked, saying the server proposes it), "required" (no backup without it here), or None (offer nothing).
        Where it asks, say that the server will read the kinds of data and the app's version, and name the kinds
        (L-9.5-27); ask again before the next backup once it asks more than when the user answered (L-9.5-29)."""
        if self.core.hello is None:
            self.handshake()
        return self.core.app_backup_parts()

    def send_app_backup(
        self,
        homebrew: str,
        sealed: bytes,
        *,
        platform: str | None = None,
        parts: Sequence[str] | None = None,
        app_version: str | None = None,
    ) -> AppBackup:
        """Sends an app's own backup, which `sealed = e2e.encrypt(key, content, homebrew=homebrew)` encrypted: this
        never takes the content nor the key. After a cut, send the same `sealed` again, never a new encryption of
        it: the server answers with the one it has (L-9.5-9). Nothing leaves when the server does not take it
        (app_backups_open(); LanternError), when `sealed` is not encrypted (RefusedBackup) or is above
        `limits.app_backup_size` (ValueError). An app asks its user before the first one, naming the server
        (L-9.5-12), and puts no token and no key in it (L-9.5-13).

        `parts` (ids of kinds of data, never a name, a count or a size) and `app_version` are given only once the
        user agreed for this server (L-9.5-26, L-9.5-30); they leave only when app_backup_parts() is not None. At
        "required", nothing is sent without them (LanternError). After a 403, the handshake is read again, the server
        perhaps asking more now."""
        if self.core.hello is None:
            self.handshake()
        call = self.core.app_backup_post(homebrew, sealed, platform, parts, app_version)
        try:
            return self._send(call)
        except ProblemError as e:
            if e.status == 403 and e.code == "forbidden":
                with contextlib.suppress(LanternError):
                    self.handshake()
            raise

    def open_app_backup(self, homebrew: str, backup: AppBackup, key: e2e.SaveKey) -> bytes:
        """What a backup of `homebrew` holds: its key's id compared before anything is downloaded, its bytes checked
        against its sha256, then decrypted whole; RefusedBackup otherwise, and nothing is given. An app asks its
        user before it replaces what the device holds (L-9.5-18)."""
        self.core.check_app_backup(homebrew, backup, key)
        if self.core.base is None:
            self.handshake()
        url = self.core.v1(self.core.app_backup_path(homebrew, backup.backup_id))
        return e2e.decrypt(key, self.fetch(url, sha256=backup.sha256, size=backup.size), homebrew=homebrew)

    def app_backup_reader(self, homebrew: str, backup: AppBackup, key: e2e.SaveKey) -> AppBackupReader:
        """A backup read in part, to restore one kind of data without the rest (SPEC.md § 9.5): the header and the
        last chunk are read by ranges and opened, RefusedBackup otherwise; read() then gives any bytes of what it
        holds, fetching the chunks that hold them."""
        self.core.check_app_backup(homebrew, backup, key)
        if self.core.base is None:
            self.handshake()
        url = self.core.v1(self.core.app_backup_path(homebrew, backup.backup_id))
        count = e2e.app_chunk_count(backup.size)
        start, end = e2e.app_chunk_range(backup.size, count - 1)
        if count == 1:
            whole = self._fetch_range(url, 0, end, size=backup.size, sha256=backup.sha256)
            head, last = whole[: e2e.HEADER], whole[e2e.HEADER :]
        else:
            head = self._fetch_range(url, 0, e2e.HEADER - 1, size=backup.size, sha256=backup.sha256)
            last = self._fetch_range(url, start, end, size=backup.size, sha256=backup.sha256)
        chunks = e2e.AppBackupChunks(key, head, backup.size, last, homebrew=homebrew)
        return AppBackupReader(self, url, backup.sha256, chunks)

    def _fetch_range(self, url: str, start: int, end: int, *, size: int, sha256: str) -> bytes:
        """The bytes `start` to `end` of the server's file at `url`, of `size` bytes, whole in memory."""
        self._enter(self.core.file_family(url))
        request = self.core.prepare("GET", self.core.url(url), headers=range_headers(start, end))
        with self.transport.send(request, timeout=self.timeout) as response:
            if response.status >= 400:
                raise self.core.refusal(url, response.status, response.headers, _error_body(response))
            check_range(response.status, response.headers, start=start, end=end, size=size, sha256=sha256, what=url)
            out = bytearray()
            for chunk in response.iter_bytes():
                out += chunk
                if len(out) > end - start + 1:
                    break
        if len(out) != end - start + 1:
            raise UnexpectedResponse(f"{url}: {len(out)} bytes for bytes={start}-{end}", 206)
        return bytes(out)

    def delete_app_backup(self, backup: AppBackup) -> None:
        self._send(self.core.app_backups_erase(backup.homebrew, backup.backup_id, backup.platform))

    def delete_app_backups(self, homebrew: str, *, platform: str | None = None) -> None:
        """Erases every backup the account has of a homebrew, from every device: on `platform`, the client's own,
        or on all when neither is given. No error when there was none."""
        self._send(self.core.app_backups_erase(homebrew, None, platform))

    # Cheats, written (SPEC.md § 10).

    def create_cheat(
        self,
        platform: str,
        title_id: str,
        text: str,
        *,
        build_id: str | None = None,
        source: str | None = None,
        note: str | None = None,
    ) -> CheatSet:
        """A new set (scope cheats.write): 201 and the set; Conflict when the same one exists (replace it)."""
        doc = self.core.cheat_write(platform, title_id, text, build_id=build_id, source=source, note=note)
        return self._send(self.core.cheat_create(doc))

    def replace_cheat(
        self,
        cheat_id: str,
        platform: str,
        title_id: str,
        text: str,
        *,
        build_id: str | None = None,
        source: str | None = None,
        note: str | None = None,
    ) -> None:
        doc = self.core.cheat_write(platform, title_id, text, build_id=build_id, source=source, note=note)
        self._send(self.core.cheat_replace(cheat_id, doc))

    def delete_cheat(self, cheat_id: str) -> None:
        if self.core.base is None:
            self.handshake()
        self._send(self.core.delete(self.core.cheat_url(cheat_id), "cheat set"))

    # Requests (SPEC.md § 11).

    def requests(self, *, platform: str | None = None) -> TitleRequests:
        return self._send(self.core.requests(platform))

    def request_title(self, title_id: str, *, platform: str | None = None) -> TitleRequest:
        """Asks for a title: the new request, or the open one for the same title."""
        return self._send(self.core.request_create(title_id, platform))

    def withdraw_request(self, request_id: str) -> None:
        if self.core.base is None:
            self.handshake()
        self._send(self.core.delete(self.core.v1("/requests/" + _segment(request_id)), "request"))

    # One's own account (SPEC.md § 5.8).

    def account(self) -> AccountDetails:
        """The account this device is of, and the device itself (SPEC.md § 5.8): for any active token, with the
        counts and the scopes its scopes let it read."""
        return self._send(self.core.account())

    def account_devices(self, *, page_size: int | None = None, cursor: str | None = None) -> AccountDevices:
        """The account's devices, the last paired first; `current` is true on this one alone (scope account)."""
        return self._send(self.core.account_devices(page_size, cursor))

    def iter_account_devices(self, *, page_size: int | None = None) -> Iterator[AccountDevice]:
        return self._pages(self.core.account_devices(page_size, None), lambda p: p.items, lambda p: p.next)

    def update_current_device(self, *, device: str | None = None, app: ClientApp | None = None) -> AccountDevice:
        """Renames this device (`device`), says which app it runs now (`app`), or both; its token stays."""
        return self._send(self.core.account_update_device(device, app))

    def sign_out(self) -> bool:
        """Signs this device out: asks the server to revoke its token, then forgets the token and the key here,
        whatever the answer and even without one (L-5.8-8). Whatever `features.account` says, the server is asked.
        True when no access is left on the server; False when it may still exist: tell the user, and where to
        remove it (L-5.8-9). Erase the ServerRecord too: the store is the app's own."""
        try:
            if self.core.holds("account") is not None:  # the user asks: look again before it is given up
                self.handshake()
            self._send(self.core.account_sign_out())
        except LanternError as e:
            return signed_out_by(e)
        finally:
            self.set_token(None)
        return True

    def account_activity(self, *, page_size: int | None = None, cursor: str | None = None) -> AccountActivity:
        """What the account's devices did, the newest first, for `limits.activity_days` days (scope account). Skip an
        item whose `kind` is not known (L-5.8-10); iter_account_activity() does."""
        return self._send(self.core.account_activity(page_size, cursor))

    def iter_account_activity(self, *, page_size: int | None = None) -> Iterator[ActivityItem]:
        """Every item of the activity of a kind this library knows (L-5.8-10)."""
        return self._pages(self.core.account_activity(page_size, None), known_activity, lambda p: p.next)

    def erase_activity(self) -> None:
        """Erases the account's activity, of every device, at once."""
        self._send(self.core.account_erase_activity())

    # Telemetry (SPEC.md § 5.10): what this console says of itself, once its user agreed; lantern.telemetry says what to
    # ask them and makes the document.

    def telemetry(self, *, page_size: int | None = None, cursor: str | None = None) -> TelemetryEntries:
        """What the server keeps of the account's consoles, the last received first (scope account)."""
        return self._send(self.core.telemetry(page_size, cursor))

    def iter_telemetry(self, *, page_size: int | None = None) -> Iterator[TelemetryEntry]:
        return self._pages(self.core.telemetry(page_size, None), lambda p: p.items, lambda p: p.next)

    def telemetry_entry(self, console: str, homebrew: str) -> TelemetryEntry:
        """What the server keeps of a console for an app, its document in `telemetry`; NotFound when there is none."""
        return self._send(self.core.telemetry_entry(console, homebrew))

    def plan_telemetry(self, agreed: Agreement | None = None) -> Plan:
        """What to ask the user and what may be sent, by what this server announces and the agreement the app kept."""
        if self.core.hello is None:
            self.handshake()
        assert self.core.hello is not None
        return plan_of(self.core.hello, agreed)

    def send_telemetry(
        self, console: str, homebrew: str, document: Telemetry, agreed: Agreement, *, platform: str | None = None
    ) -> TelemetryEntry:
        """Sends a document that `telemetry.document()` made, in place of the last one: once a day at most, unless its
        user changed a choice (L-5.10-24). Nothing leaves when the server does not announce telemetry, or for more
        than `agreed` holds (LanternError), nor above `limits.telemetry_size` (ValueError).

        Keep `agreed.taking(entry)`: what its user stopped elsewhere is their choice here too. Gone says that they
        stopped it all: keep `agreed.ended()`, and do not ask again (L-5.10-32)."""
        if self.core.hello is None:
            self.handshake()
        return self._send(self.core.telemetry_put(console, homebrew, document, agreed, platform))

    def stop_telemetry(
        self, console: str | None = None, homebrew: str | None = None, choice: str | None = None
    ) -> None:
        """Stops telemetry, and erases what the server kept: a use or a section of a console for an app (`choice`;
        NotFound without such an entry), all of it, or, with no argument, every console and app of the account. Send
        nothing before it was said to the server (L-5.10-12)."""
        self._send(self.core.telemetry_stop(console, homebrew, choice))

    # Messages (SPEC.md § 5.9). Show `body` and `author` as plain text, open no address they hold unless the user
    # asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23).

    def messages(self, *, page_size: int | None = None, cursor: str | None = None) -> Messages:
        """The account's conversation with the administrators and their announcements, the newest first, with the
        count of those not read (scope messages)."""
        return self._send(self.core.messages(page_size, cursor))

    def iter_messages(self, *, page_size: int | None = None) -> Iterator[Message]:
        return self._pages(self.core.messages(page_size, None), lambda p: p.items, lambda p: p.next)

    def send_message(
        self,
        body: str,
        *,
        client_id: str,
        language: str | None = None,
        reply_to: str | None = None,
        subject: MessageSubject | None = None,
    ) -> Message:
        """Writes to the administrators. `client_id` is drawn once per message, with new_client_id(): after a cut,
        send again with the same one, and the server keeps one message (L-5.9-8). Conflict (409) when it is
        another message's; SlowDown (429) past the server's limits. A `body` above `limits.message_size` bytes of
        UTF-8 is a ValueError once the handshake is read, TooLarge (413) otherwise."""
        return self._send(self.core.message_send(body, client_id, language, reply_to, subject))

    def mark_messages_read(self, up_to: str) -> None:
        """Marks as read the message `up_to` and all before it, on every device of the account."""
        self._send(self.core.messages_read(up_to))

    def answer_message(self, message_id: str, choice: str) -> None:
        """Sends the choice its user picked among those of a message's button `answer`, in place of the one before, for
        the whole account; the message then gives it as `chosen`. Say before the press that the administrators see it,
        with the account's name. Nothing else tells the server that a button was pressed (L-5.9-47)."""
        self._send(self.core.message_answer(message_id, choice))

    def message_image(self, image: MessageImage) -> bytes | None:
        """A message's image, checked before anything decodes it: from this server's origin alone, no redirect followed,
        its size, its SHA-256, its type and its dimensions as said (L-5.9-38). None when anything differs: show the
        message without it, and no error."""
        if self.core.base is None:
            self.handshake()
        request = self.core.message_image_request(image)
        data = self._image(request, image.size) if request is not None else None
        return data if data is not None and message_image_problem(image, data) is None else None

    def share_views(self, share: bool) -> AccountDetails:
        """Says whether the account agrees to tell which messages it saw (`views` in account(), `false` at first).
        Ask its user as for telemetry, naming it, and take no other agreement for it (L-5.9-54, L-5.9-55). `False`
        erases what the server kept. Forbidden (403) for `True` on a server without `limits.message_views`."""
        return self._send(self.core.account_update(share))

    def say_seen(self, message_ids: Iterable[str]) -> bool:
        """Says that these messages were seen: their whole text was on the screen, opened and read to its end, or in a
        poster; never one that was a notice, a banner, a line of the list, or that was seen before its user agreed
        (L-5.9-52, L-5.9-56). The account's `views` is read again first: False when it does not share them, and nothing
        was sent; erase those you kept."""
        ids = list(dict.fromkeys(message_ids))
        if ids and not self.account().views:
            return False
        for at in range(0, len(ids), SEEN_AT_ONCE):
            self._send(self.core.messages_read(seen=ids[at : at + SEEN_AT_ONCE]))
        return True

    def remove_message(self, message_id: str) -> None:
        """Removes a message from the account's view, on every device; the administrators keep theirs."""
        self._send(self.core.message_remove(message_id))

    def admin_messages(
        self, *, user: str | None = None, page_size: int | None = None, cursor: str | None = None
    ) -> AdminMessages:
        """Every conversation and the announcements, the newest first, or the conversation of `user` alone (scope
        admin)."""
        return self._send(self.core.admin_messages(user, page_size, cursor))

    def iter_admin_messages(self, *, user: str | None = None, page_size: int | None = None) -> Iterator[Message]:
        return self._pages(self.core.admin_messages(user, page_size, None), lambda p: p.items, lambda p: p.next)

    def send_admin_message(
        self,
        body: str,
        *,
        client_id: str,
        user: str | None = None,
        everyone: bool = False,
        language: str | None = None,
        reply_to: str | None = None,
        subject: MessageSubject | None = None,
        level: str | None = None,
        expires: str | None = None,
        author: str | None = None,
        display: str | None = None,
        rich: Sequence[MessageBlock] | None = None,
        image: str | None = None,
        actions: Sequence[MessageAction] | None = None,
    ) -> Message:
        """Writes as the administrators (scope admin) to the account `user`, or to `everyone`. `level` is `info`,
        `important` or `quiet`, `expires` the RFC 3339 time it goes, `author` the name it is signed with. `client_id` as
        in send_message().

        `display` (the most it is shown), `rich` (the same text in blocks, `body` being its plain_rich()), `image` (what
        keep_message_image() gave) and `actions` (1 to 3 buttons) go only to a server that announces them in `limits`:
        LanternError otherwise, and nothing is sent (L-5.9-27). `body` says everything: older clients show it alone."""
        doc = AdminMessageCreate(
            schema=1,
            client_id=client_id,
            body=body,
            user=user,
            everyone=True if everyone else None,
            language=language,
            reply_to=reply_to,
            subject=subject,
            level=level,
            expires=expires,
            author=author,
            display=display,
            rich=list(rich) if rich is not None else None,
            image=AdminMessageCreateImage(sha256=image) if image is not None else None,
            actions=list(actions) if actions is not None else None,
        )
        if self.core.hello is None and self.core.more_than_a_text(doc):
            self.handshake()
        return self._send(self.core.admin_message_send(doc))

    def keep_message_image(self, data: bytes) -> str:
        """Sends an image for the messages to come (scope admin), and gives its SHA-256, by which send_admin_message()
        names it: a PNG or a JPEG, not animated, of 64x64 to 1280x720 pixels, `limits.message_image` bytes at most. The
        server keeps it for a day at least."""
        if self.core.hello is None:
            self.handshake()
        sha256, call = self.core.admin_message_image(data)
        self._send(call)
        return sha256

    def admin_message_recipients(
        self, message_id: str, *, page_size: int | None = None, cursor: str | None = None
    ) -> AdminMessageRecipients:
        """Whom a message of the server went to, by name, with their answers (scope admin). `views` false says that the
        account does not share what it saw, never that it did not see the message (L-5.9-59)."""
        return self._send(self.core.admin_message_recipients(message_id, page_size, cursor))

    def iter_admin_message_recipients(
        self, message_id: str, *, page_size: int | None = None
    ) -> Iterator[MessageRecipient]:
        call = self.core.admin_message_recipients(message_id, page_size, None)
        return self._pages(call, lambda p: p.items, lambda p: p.next)

    # Games left for a console (SPEC.md § 23): lantern.pickups says what a console does with one.

    def pickup_consoles(
        self, *, platform: str | None = None, page_size: int | None = None, cursor: str | None = None
    ) -> PickupConsoles:
        """The account's consoles that said what they do with a game left for them (scopes pickups and library). One
        whose `accept` is `none` takes none; show `last_used`: a console takes a game at its next visit (L-23.2-6)."""
        return self._send(self.core.pickup_consoles(platform, page_size, cursor))

    def iter_pickup_consoles(
        self, *, platform: str | None = None, page_size: int | None = None
    ) -> Iterator[PickupConsole]:
        return self._pages(self.core.pickup_consoles(platform, page_size, None), lambda p: p.items, lambda p: p.next)

    def say_what_pickups_do(self, accept: str, *, platform: str | None = None) -> PickupConsole:
        """Says what this console does with a game left for it: `none`, `ask` (where a client starts, L-23.1-1) or
        `auto`, which only its user chooses, on this console, told that the server learns what becomes of each game
        (L-23.1-2, L-23.1-3). It needs a platform, this client's or this one. Forbidden (403) for `auto` with a rating
        cap. Once its user stops, say `none` as soon as the server answers (L-23.4-6)."""
        return self._send(self.core.pickup_accept(accept, platform))

    def pickups(
        self,
        *,
        console: str | None = None,
        state: str | None = None,
        platform: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> Pickups:
        """The games left for the account's consoles, the newest first: of one `console` (its id, or `current` for this
        one), in one `state` (or `open`). A console reads `console="current", state="open"` and acts on no other
        (L-23.4-1): when it opens, when it wakes and at the event `pickup`."""
        return self._send(self.core.pickups(console, state, platform, page_size, cursor))

    def iter_pickups(
        self,
        *,
        console: str | None = None,
        state: str | None = None,
        platform: str | None = None,
        page_size: int | None = None,
    ) -> Iterator[Pickup]:
        return self._pages(
            self.core.pickups(console, state, platform, page_size, None), lambda p: p.items, lambda p: p.next
        )

    def leave_pickups(
        self, platform: str, title_ids: Iterable[str], consoles: Iterable[str] | None = None, *, client_id: str
    ) -> PickupCreated:
        """Leaves 1 to 8 games for 1 to 32 consoles (their ids), or for all that take one when `consoles` is None.
        `items` are those left, `refused` the others with why: nothing is raised for them. `client_id` is drawn once per
        press, with new_client_id(): after a cut, send again with the same one, and the games are left once."""
        return self._send(self.core.pickup_leave(platform, title_ids, consoles, client_id))

    def say_pickup(self, pickup_id: str, state: str, reason: str | None = None) -> Pickup:
        """Says what became of a game left for this console: `seen`, `queued`, `installed`, `declined`, or `failed` with
        one of lantern.pickups.FAILURES. Conflict (409) for a step its state does not allow; NotFound (404) once
        withdrawn."""
        return self._send(self.core.pickup_state(pickup_id, state, reason))

    def withdraw_pickup(self, pickup_id: str) -> None:
        """Withdraws a game left for a console, whatever its state, from any device of the account."""
        self._send(self.core.pickup_withdraw(pickup_id))

    # One account's devices together (SPEC.md § 28): lantern.groups seals what is sent and reads what comes.

    def group_exchange(
        self, homebrew: str, documents: Sequence[SealedDocument] = (), *, since: str | None = None
    ) -> GroupExchange:
        """Sends what changed of this device's documents and takes the others' (scope groups). Not before its user
        turned it on for this server (L-28-3), and `since` is what an earlier answer gave. An error says whether
        the service is withdrawn or the server out of reach: lantern.groups.read_answer()."""
        return self._send(self.core.group_exchange(homebrew, documents, since))

    def group_leave(self, homebrew: str) -> None:
        """Erases what this device keeps in the group, as when its user turns the service off (L-28-38)."""
        self._send(self.core.group_erase(homebrew, every_device=False))

    def group_erase(self, homebrew: str) -> None:
        """Erases what every device of the account keeps in the group."""
        self._send(self.core.group_erase(homebrew, every_device=True))

    # Permits, for when the server is away (SPEC.md § 27).

    def permit(self, kept: KeptPermit | None = None, *, platform: str | None = None) -> KeptPermit | None:
        """What to keep for when the server is away: its permit for this device, whose token is bound to its key, with
        the list of files that it stands for and the mirrors that take it (§ 27.1, § 27.2). Call it when an app starts
        and gets its catalogue, with what is `kept`, which comes back unchanged for a day; the list is read again only
        when it changed. None when the server gives no permits (any more): erase what is kept. Erase it too when this
        or any other call raises an error for which lantern.offline.erases() is true, when the user signs out, and when
        they remove the server (L-27.6-2); keep it when the server is only away."""
        if self.core.hello is None or self.core.permit_due(kept):
            self.handshake()
        if self.core.permit_terms() is None:
            return None
        if kept is not None and not self.core.permit_due(kept):
            return kept
        self.core.device_key()
        for last in (False, True):  # the library may change between the two answers (L-27.2-2)
            answer = self._send(self.core.permit(platform))
            files = self.core.permit_known(answer, kept)
            try:
                if files is None:
                    found = self._send(self.core.permit_files(answer, platform)).get("files")
                    files = found if isinstance(found, list) else []
                return self.core.permit_kept(answer, files)
            except (NotFound, IntegrityError):
                if last:
                    raise
        raise AssertionError("unreachable")

    def ask_withdrawn(self) -> Asked:
        """What a lantern.offline.Holder asks its server (§ 27.3). It never raises, nor waits much over 10 seconds."""
        call = self.core.withdrawn()
        until = time.monotonic() + ASK_TIMEOUT
        try:
            for attempt in range(2):
                if self.core.base is None:
                    self._send(replace(self.core.handshake(), timeout=ASK_TIMEOUT))
                request = self.core.request(call)
                with self.transport.send(request, timeout=ASK_TIMEOUT) as response:
                    date = self.core.date(response.headers)
                    if response.status != 200:
                        error = self.core.error(call.what, response.status, response.headers, _error_body(response))
                        if retry_signature(self.core, error, request, attempt):
                            continue
                        return response.status, None, date
                    raw = bytearray()
                    for chunk in response.iter_bytes():
                        raw += chunk
                        if len(raw) > JSON_DOCUMENT or time.monotonic() > until:
                            return None, None, None
                    return 200, load_json(bytes(raw), where=call.what), date
        except ProblemError as e:
            return e.status, None, None
        except DocumentError:
            return 200, None, None
        except LanternError:
            pass
        return None, None, None

    def share_card(self, peer: str, spki: str) -> str:
        """The card of this console, which shares: its server's word that the peer `peer` (its uid, § 19.5) shows the
        certificate `spki` (§ 27.5). Ask once a day while it shares. Forbidden when the server lets no console give
        files on a permit, Conflict when the peer's uid has another device's card: stop serving then (L-27.5-9)."""
        if self.core.hello is None:
            self.handshake()
        found = self._send(replace(self.core.card(peer, spki), timeout=ASK_TIMEOUT)).card
        self.core.check_card(found, peer, spki)
        return found

    def drop_card(self) -> None:
        """Tells the server that this console shares no more."""
        self._send(self.core.card_drop())

    def _nearby(self, file: App | Package, kept: KeptPermit | None, peers: Sequence[FoundPeer]) -> Nearby:
        return Nearby(
            file,
            kept,
            self.core.device_key(),
            memory=self.mirror_memory,
            now=self.core.now,
            peers=peers,
            patience=self.patience,
            link=self.peer_links,
        )

    def download_without_server(
        self,
        file: App | Package,
        dest: str | Path,
        kept: KeptPermit | None,
        *,
        peers: Sequence[FoundPeer] = (),
        progress: Progress | None = None,
    ) -> Path:
        """An app's or a package's file while the server may be away (§ 27.6). `file` is of the catalogue kept, and what
        comes is checked against it, whoever gives it (L-27.6-4, L-27.6-7); `kept` is what permit() gave. The server is
        asked first, and the permit used only when it cannot be reached, is silent for 10 seconds or answers 5xx
        (L-27.6-1): then the permit's mirrors, then the consoles among `peers` (lantern.discovery) that the server
        vouches for, without a question to the user. The server is tried again each minute, and goes on with the file.
        An interrupted call leaves what it checked at `<dest>.part`, as download_from() does. Raises the server's own
        error when nobody else gives the file."""
        return self._download_route(file, dest, self._nearby(file, kept, peers), None, progress)

    def read_without_server(
        self, file: App | Package, kept: KeptPermit | None, *, peers: Sequence[FoundPeer] = ()
    ) -> Iterator[bytes]:
        """The same, a chunk at a time, for an installer, as read_checked() gives it (§ 22.5): each chunk is checked by
        the index, whoever gave the index too. UnusableIndex, before anything is read, for a file without one."""
        route = self._nearby(file, kept, peers)
        index = self._route_index(file, route)
        if index is None:
            raise UnusableIndex("nobody gave a chunk index for this file")
        for body in self._read_route(FileReader(file, index, route), None):
            if body is not None:
                yield body

    def _route_index(self, file: App | Package, route: Route) -> Index | None:
        """The chunk index of a file read by `route`, None when nobody gives it: the whole is checked at the end."""
        ref = file.chunks
        if ref is None or not isinstance(route, Nearby):
            return self.chunk_index(file) if ref is not None else None
        if not 0 < ref.size <= INDEX_LIMIT:
            return None
        while (source := route.current()).peer is None:
            try:
                return self.chunk_index(file, timeout=SILENCE)
            except UnusableIndex:
                return None
            except SOURCE_FAILURES as e:
                if isinstance(e, ProblemError) and e.status == 404:
                    return None
                if not self._goes_on(route, source, e, None):
                    route.failed(source, e)
                if wait := route.delay():
                    self._pause(file.sha256, source, route.later, wait)
        for source in route.sources():
            try:
                self._meet(route, source)
                raw = within(
                    index_time(ref.size),
                    functools.partial(self._index_of, route, source, ref),
                    lambda: SlowSource("its chunk index came too slowly", SLOWEST),
                )
                return read_index(raw, sha256=file.sha256, size=file.size, ref=ref)
            except SOURCE_FAILURES as e:
                if not (isinstance(e, ProblemError) and e.status in (404, 429) and route.holder(source).met):
                    route.failed(source, e)  # a holder without the index may hold the file
        return None

    def _index_of(self, route: Nearby, source: Source, ref: ChunksRef) -> bytes:
        verifier, hasher, raw = Verifier(ref.sha256, ref.size, source.url), Sha256(), bytearray()
        with closing(self._from_holder(route, source)) as blocks:
            for data in blocks:
                verifier.feed(hasher, data)
                raw += data
        verifier.finish(hasher)
        return bytes(raw)

    def _meet(self, route: Nearby, source: Source) -> Transport:
        """The transport to a holder, which goes to the certificate that it shows alone (L-27.6-3, L-27.6-8); the first
        time, that certificate is checked, and a console's card read over it (L-27.5-7)."""
        holder = route.holder(source)
        if not holder.met:
            seen, card = within(
                SILENCE,
                functools.partial(self._shown, route, holder),
                lambda: TransportError(f"{holder.base}: nothing whole within {SILENCE:.0f} seconds"),
            )
            route.meets(source, seen, card)
        return self._side_transport(False, holder.presented)

    def _shown(self, route: Nearby, holder: NearHolder) -> tuple[str | None, object]:
        """The certificate that a holder shows, and a console's card."""
        seen = holder_certificate(holder, SILENCE, self.holder_context)
        if holder.peer is None or route.kept is None:
            return seen, None
        request = card_request(holder, self.core.user_agent, route.kept.uid)
        with self._side_transport(False, seen).send(request, timeout=SILENCE) as response:
            if response.status != 200:
                raise self.core.error("card", response.status, response.headers, _error_body(response))
            doc = load_json(response.read(ERROR_BODY), where="card")
        return seen, doc.get("card") if isinstance(doc, dict) else None

    def _from_holder(self, route: Nearby, source: Source, start: int | None = None, end: int = 0) -> Generator[bytes]:
        """The bytes `start` to `end` of the route's file, or its chunk index without them, asked of a holder on the
        permit; signed once more by the holder's time when that is why it refused (L-27.6-5)."""
        transport, agent = self._meet(route, source), self.core.user_agent
        for again in (False, True):
            request = route.index_request(source, agent) if start is None else route.request(source, agent, start, end)
            with transport.send(request, timeout=SILENCE) as response:
                if response.status >= 300 or (start is None and response.status != 200):
                    if route.signs_again(source, response.status, self.core.date(response.headers), again):
                        continue
                    raise self.core.error(source.url, response.status, response.headers, _error_body(response))
                if start is not None:
                    self._heard(route.file.sha256, source, pace_of(response.headers, server=False))
                    check_range(
                        response.status,
                        response.headers,
                        start=start,
                        end=end,
                        size=route.file.size,
                        sha256=route.file.sha256,
                        what=source.url,
                    )
                yield from response.iter_bytes()
                return

    # Administration (SPEC.md § 5.7, scope admin).

    def admin_users(self, *, page_size: int | None = None, cursor: str | None = None) -> AdminUsers:
        return self._send(self.core.admin_users(page_size, cursor))

    def iter_admin_users(self, *, page_size: int | None = None) -> Iterator[AdminUser]:
        return self._pages(self.core.admin_users(page_size, None), lambda p: p.items, lambda p: p.next)

    def create_user(self, name: str, scopes: Sequence[str], *, state: str | None = None) -> AdminUser:
        return self._send(self.core.admin_create_user(name, scopes, state))

    def update_user(self, name: str, *, state: str | None = None, scopes: Sequence[str] | None = None) -> AdminUser:
        return self._send(self.core.admin_update_user(name, state, scopes))

    def admin_devices(
        self, *, user: str | None = None, page_size: int | None = None, cursor: str | None = None
    ) -> AdminDevices:
        return self._send(self.core.admin_devices(user, page_size, cursor))

    def iter_admin_devices(self, *, user: str | None = None, page_size: int | None = None) -> Iterator[AdminDevice]:
        return self._pages(self.core.admin_devices(user, page_size, None), lambda p: p.items, lambda p: p.next)

    def revoke_device(self, device_id: str) -> None:
        if self.core.base is None:
            self.handshake()
        self._send(self.core.delete(self.core.v1("/admin/devices/" + _segment(device_id)), "device"))

    def admin_pairings(self, *, page_size: int | None = None, cursor: str | None = None) -> AdminPairings:
        """The pairings waiting: show each one's code next to the short fingerprint of the server's key as this
        app pinned it (SPEC.md § 5.7, L-5.7-5)."""
        return self._send(self.core.admin_pairings(page_size, cursor))

    def iter_admin_pairings(self, *, page_size: int | None = None) -> Iterator[AdminPairing]:
        return self._pages(self.core.admin_pairings(page_size, None), lambda p: p.items, lambda p: p.next)

    def admin_requests(
        self,
        *,
        status: str | None = None,
        user: str | None = None,
        platform: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> AdminRequests:
        """Every account's requests, newest first (SPEC.md § 11), filtered by status, user and platform."""
        return self._send(self.core.admin_requests(status, user, platform, page_size, cursor))

    def decline_request(self, request_id: str, reason: str | None = None) -> TitleRequest:
        """Declines an open request, with the words its requester will read (SPEC.md § 11); 409 once decided."""
        return self._send(self.core.admin_decide_request(request_id, "decline", reason))

    def complete_request(self, request_id: str) -> TitleRequest:
        """Marks an open request done (SPEC.md § 11); 409 once decided."""
        return self._send(self.core.admin_decide_request(request_id, "done", None))

    def approve_pairing(
        self,
        pairing_id: str,
        *,
        user: str | None = None,
        scopes: Sequence[str] | None = None,
        rating_cap: RatingCap | None = None,
    ) -> None:
        self._send(self.core.admin_decide(pairing_id, "approve", user, scopes, rating_cap))

    def delete_user(self, name: str, *, confirm: str) -> None:
        """Deletes an account, at once and whole (SPEC.md § 5.7): its devices, invitations, pairings waiting,
        backups, requests and sync data. `confirm` is the name as the admin typed it again: a slip of the
        finger deletes nothing (400); one's own account cannot be (409). It cannot be undone."""
        self._send(self.core.admin_delete_user(name, confirm))

    def refuse_pairing(self, pairing_id: str) -> None:
        self._send(self.core.admin_decide(pairing_id, "refuse", None, None, None))

    def admin_invitations(self, *, page_size: int | None = None, cursor: str | None = None) -> Invitations:
        return self._send(self.core.admin_invitations(page_size, cursor))

    def iter_admin_invitations(self, *, page_size: int | None = None) -> Iterator[Invitation]:
        return self._pages(self.core.admin_invitations(page_size, None), lambda p: p.items, lambda p: p.next)

    def create_invitation(
        self,
        user: str,
        scopes: Sequence[str],
        *,
        expires: str,
        devices: int = 1,
        rating_cap: RatingCap | None = None,
        note: str | None = None,
    ) -> Invitation:
        doc = InvitationCreate(
            schema=1,
            user=user,
            scopes=list(scopes),
            expires=expires,
            devices=devices,
            rating_cap=rating_cap,
            note=note,
        )
        return self._send(self.core.admin_create_invitation(doc))

    def revoke_invitation(self, invitation_id: str) -> None:
        if self.core.base is None:
            self.handshake()
        self._send(self.core.delete(self.core.v1("/admin/invitations/" + _segment(invitation_id)), "invitation"))

    # Files (SPEC.md § 6.6).

    def server_icon(self) -> bytes | None:
        """The server's icon (SPEC.md § 4.2, `about.icon`), checked before anything decodes it: its size, its SHA-256,
        a PNG or a JPEG that is not animated and is as said (L-4.2-13, L-4.2-15). None when the server has none, or
        one that fails: show something of your own, and no error. Asked without a token. It proves nothing of who
        the server is: never show it as a sign of trust."""
        if self.core.hello is None:
            self.handshake()
        asked = self.core.icon_request()
        if asked is None:
            return None
        icon, request = asked
        data = self._image(request, icon.size)
        return data if data is not None and icon_problem(icon, data) is None else None

    def _image(self, request: Request, size: int) -> bytes | None:
        """The bytes of an image a document describes, `size` at most, no redirect followed; None for any failure."""
        try:
            self._enter(self.core.family(request.url))
            with self.transport.send(request, timeout=self.timeout) as response:
                if response.status != 200:
                    return None
                data = bytearray()
                for chunk in response.iter_bytes():
                    data += chunk
                    if len(data) > size:
                        return None
        except LanternError:
            return None
        return bytes(data)

    def fetch(self, url: str, *, sha256: str, size: int, timeout: float | None = None) -> bytes:
        """A small file, whole in memory, checked against its SHA-256 and size."""
        verifier = Verifier(sha256, size, url)
        self._enter(self.core.file_family(url))
        request = self.core.prepare("GET", self.core.url(url), headers={"Accept": "*/*"})
        with self.transport.send(request, timeout=min(timeout or self.timeout, self.timeout)) as response:
            if response.status != 200:
                raise self.core.refusal(url, response.status, response.headers, _error_body(response))
            verifier.start(response.status, response.headers, 0)
            hasher = Sha256()
            out = bytearray()
            for chunk in response.iter_bytes():
                verifier.feed(hasher, chunk)
                out += chunk
        verifier.finish(hasher)
        return bytes(out)

    def download(
        self,
        url: str,
        dest: str | Path,
        *,
        sha256: str,
        size: int,
        resume: bool = True,
        progress: Progress | None = None,
    ) -> Path:
        """Download a file to `dest`, through `dest` + ".part": resumed with a
        Range from what that file already holds, hashed as it arrives, and
        renamed to `dest` only once its size and SHA-256 are right. A file
        that is not raises IntegrityError, and its part is deleted; a cut
        connection raises TransportError and keeps the part for the next try."""
        later, who = Later(self.patience), object()
        while True:
            try:
                self._enter(self.core.file_family(url))
                self._wait_turn(who, sha256, url)
                return self._download(url, dest, sha256=sha256, size=size, resume=resume, progress=progress, who=who)
            except InMaintenance as e:
                self._wait_over(sha256, url, e)
                continue
            except ProblemError as e:
                if isinstance(e, Queued) and not e.left and self._queues(Source(url, None, {})):
                    continue
                wait = None if isinstance(e, Queued) and e.left else later.holds(url, e, server=True)
                if wait is None:
                    raise
            finally:
                self.core.line.release(who)
            self._pause(sha256, Source(url, None, {}), later, wait)

    def _pause(self, sha256: str, source: Source, later: Later, seconds: float) -> None:
        """Waits as `source` asked, `on_pace` told of it every second."""
        while seconds > 0:
            self._heard(sha256, source, later.pace(source.url), seconds)
            step = min(seconds, 1.0) if self.on_pace is not None else seconds
            self.sleep(step)
            seconds -= step

    def _heard(self, sha256: str, source: Source, pace: Pace | None, wait: float = 0.0) -> None:
        if self.on_pace is not None:
            self.on_pace(Heard(sha256, SOURCES[source.peer], pace, wait))

    def _download(
        self,
        url: str,
        dest: str | Path,
        *,
        sha256: str,
        size: int,
        resume: bool,
        progress: Progress | None,
        who: object,
    ) -> Path:
        verifier = Verifier(sha256, size, url)
        target = Path(dest)
        part = part_path(target)
        for _ in range(3):
            offset = part.stat().st_size if resume and part.exists() else 0
            if offset > size:
                part.unlink()
                offset = 0
            hasher = sha256_file(part, offset) if offset else Sha256()
            if offset == size:
                if not part.exists():  # an empty file: nothing was ever written, nothing to resume
                    _files.open_part(part, resume=True).close()
                try:
                    verifier.finish(hasher)
                except IntegrityError:
                    part.unlink()
                    continue
                _files.commit_part(part, target)
                return target
            request = self.core.prepare(
                "GET", self.core.url(url), headers=self._file_headers(url, download_headers(offset))
            )
            with self.transport.send(request, timeout=self.timeout) as response:
                if response.status == 416 and offset:
                    part.unlink()
                    continue
                if response.status not in (200, 206):
                    raise self.core.refusal(url, response.status, response.headers, _error_body(response))
                self.core.line.served(who)
                self._heard(sha256, Source(url, None, {}), pace_of(response.headers, server=True))
                start = verifier.start(response.status, response.headers, offset)
                if start == 0:
                    hasher = Sha256()
                try:
                    with _files.open_part(part, resume=bool(start)) as f:
                        for chunk in response.iter_bytes():
                            verifier.feed(hasher, chunk)
                            f.write(chunk)
                            if progress is not None:
                                progress(hasher.size, size)
                except IntegrityError:
                    part.unlink(missing_ok=True)
                    raise
            try:
                verifier.finish(hasher)
            except IntegrityError:
                part.unlink(missing_ok=True)
                raise
            _files.commit_part(part, target)
            return target
        raise LanternError(f"{url}: the download could not be resumed")

    def download_app(
        self,
        app: App,
        dest: str | Path,
        *,
        resume: bool = True,
        progress: Progress | None = None,
        system: str | None = None,
        on_system: OnSystem | None = None,
    ) -> Path:
        """An app's file, checked against its sha256 (SPEC.md § 6.1, § 6.6). With `system`, the device's system
        version, an app whose `min_system` is above it is said so before the download (`on_system`), and an exact
        version is refused when nothing says to go on (SystemTooOld; L-6.1-8, L-6.1-9)."""
        self._check_system(app, system, on_system)
        return self.download(app.file, dest, sha256=app.sha256, size=app.size, resume=resume, progress=progress)

    def download_package(
        self, package: Package, dest: str | Path, *, resume: bool = True, progress: Progress | None = None
    ) -> Path:
        """A homebrew package, checked against its sha256 (SPEC.md § 8.2)."""
        return self.download(
            package.file, dest, sha256=package.sha256, size=package.size, resume=resume, progress=progress
        )


def _segment(value: str) -> str:
    if not value or len(value) > 128:
        raise ValueError("an id is 1 to 128 characters")
    return quote(value, safe="")


def _error_body(response: Response) -> bytes:
    try:
        return response.read(ERROR_BODY)
    except DocumentError:
        return b""
