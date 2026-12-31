"""The asynchronous client, over httpx (the `httpx` extra): the same calls as
LanternClient, awaited."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import ssl
import time
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Iterable, Sequence
from contextlib import aclosing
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
from lantern.client.auth import DeviceSigner, Pairing, check_pairing_code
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
from lantern.client.nearby import Nearby, NearHolder, card_request, holder_certificate, index_time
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
from lantern.client.streams import AsyncEventStream
from lantern.client.transport import (
    AsyncResponse,
    AsyncTransport,
    BearerToken,
    Credentials,
    Request,
    RequestSigner,
)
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
from lantern.peer_trust import (
    MemoryPeerPins,
    PeerChoice,
    PeerChooser,
    PeerPins,
    PeerQuestion,
    VettedPeer,
    question_for,
    vet_peer,
)
from lantern.pinning import ServerRecord, ServerStore
from lantern.signatures import DeviceKey
from lantern.system import NO_CALLBACK, OnSystem, check_min_system, ensure_system
from lantern.telemetry import Agreement, Plan, plan_of
from lantern.transfers import Heard, OnMaintenance, OnPace, Pace

T = TypeVar("T")
I = TypeVar("I")  # noqa: E741
Progress = Callable[[int, int], None]


def _answer(choice: PeerChoice) -> PeerChooser:
    """A chooser that gives the answer already awaited."""
    return lambda _question: choice


class AsyncAppBackupReader:
    """What app_backup_reader() gives: random access to what a backup holds, fetched and opened chunk by chunk.
    Restore a part only once its digest, read from inside the backup, matches what was read (L-9.5-25)."""

    def __init__(self, client: AsyncLanternClient, url: str, sha256: str, chunks: e2e.AppBackupChunks) -> None:
        self._client, self._url, self._sha256, self._chunks = client, url, sha256, chunks
        self._opened = {chunks.count - 1: chunks.last}
        #: The bytes the backup holds.
        self.size = chunks.content_size

    async def read(self, offset: int, length: int) -> bytes:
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
            sealed = await self._client._fetch_range(self._url, begin, finish, size=size, sha256=self._sha256)
            for n in range(index, stop + 1):
                a, z = e2e.app_chunk_range(size, n)
                self._opened[n] = self._chunks.chunk(n, sealed[a - begin : z - begin + 1])
            index = stop + 1
        out = b"".join(self._opened[n] for n in range(first, last + 1))
        return out[offset - first * e2e.CHUNK : end - first * e2e.CHUNK]


class AsyncLanternClient:
    """LanternClient's calls, async. `transport` defaults to
    lantern.client.httpx_transport.AsyncHttpxTransport (the `httpx` extra).

        async with AsyncLanternClient("https://shelf.example.org/", platform="switch") as client:
            async for app in client.iter_apps():
                ...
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
        transport: AsyncTransport | None = None,
        mirror_transport: AsyncTransport | None = None,
        peer_transport: AsyncTransport | None = None,
        peer_pins: PeerPins | None = None,
        peer_chooser: PeerChooser | Callable[[PeerQuestion], Awaitable[PeerChoice]] | None = None,
        peer_links: bool = False,
        verify: bool = True,
        pin: str | None = None,
        accept_language: str | None = None,
        base: str | None = None,
        timeout: float = 30.0,
        mirror_memory: MirrorMemory | None = None,
        on_pace: OnPace | None = None,
        patience: float = PATIENCE,
        on_maintenance: OnMaintenance | None = None,
        on_queue: OnQueue | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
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
        if transport is None:
            from lantern.client.httpx_transport import AsyncHttpxTransport

            transport = AsyncHttpxTransport(verify=verify, pin=pin)
        self.transport: AsyncTransport = transport
        # For download_from(): made when first needed, and closed with the client when it made them
        self._mirror_transport = mirror_transport
        self._peer_transport = peer_transport
        self._own_side_transports: list[AsyncTransport] = []
        #: What this console profile pinned of each peer (SPEC.md § 19.6) and who is asked when a peer's
        #: connection cannot be trusted (an async or a sync callable; none: refuse, L-19.6-5).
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
        self.on_maintenance, self.on_queue = on_maintenance, on_queue
        #: The CA store that vouches for a mirror before a permit goes to it (SPEC.md § 27.6), the system's by default.
        self.holder_context = holder_context
        self._asking = asyncio.Lock()
        self._pinned_transports: dict[str, AsyncTransport] = {}
        self.timeout = timeout
        self.last_upload: str | None = None
        #: What the last download_delta() did: a differential update, or why the whole file was read.
        self.last_delta: DeltaReport | None = None
        self.last_header: bytes | None = None
        #: The tags of that upload's chunks, kept to refuse an archive that changes (L-9.4-10, L-9.4-11).
        self.last_tags: dict[int, bytes] | None = None
        #: What the user agreed to sync with this server (SPEC.md § 20.1): no call of /v1/sync without it.
        self.sync_consent: syncing.SyncConsent | None = None

    @classmethod
    def paired(cls, record: ServerRecord, **options: object) -> AsyncLanternClient:
        """A client of a server the device paired with (LanternClient.paired())."""
        key = DeviceKey.from_b64(record.key) if record.key is not None else None
        if record.spki is not None and "transport" not in options:
            options["pin"] = record.spki
        return cls(record.url, token=record.token, key=key, **options)  # type: ignore[arg-type]

    async def __aenter__(self) -> AsyncLanternClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def close(self) -> None:
        await self.transport.close()
        for side in self._own_side_transports:
            await side.close()
        self._own_side_transports.clear()
        self._pinned_transports.clear()

    def _side_transport(self, peer: bool, pin: str | None = None) -> AsyncTransport:
        """The transport of mirrors (certificates checked) or of peers (a console's own key: nothing but a
        grant goes there, SPEC.md § 19.4), the app's or one made on first use. With a `pin`, one that trusts
        only the certificate carrying it: a peer over HTTPS (§ 19.6), unless the app gave a `peer_transport`, and
        a grant's source whose server gave an `spki` (§ 19.7, L-19.7-6), whatever the app gave."""
        given = self._peer_transport if peer else self._mirror_transport
        if given is not None and (peer or pin is None):
            return given
        from lantern.client.httpx_transport import AsyncHttpxTransport

        if pin is not None:
            if pin not in self._pinned_transports:
                self._pinned_transports[pin] = AsyncHttpxTransport(pin=pin)
                self._own_side_transports.append(self._pinned_transports[pin])
            return self._pinned_transports[pin]
        made = AsyncHttpxTransport(verify=not peer)
        self._own_side_transports.append(made)
        if peer:
            self._peer_transport = made
        else:
            self._mirror_transport = made
        return made

    def set_token(self, token: str | None, key: DeviceKey | None = None) -> None:
        self.core.pipeline.credentials = BearerToken(token) if token is not None else None
        self.core.pipeline.signer = DeviceSigner(key, self.core.now) if key is not None else None
        self.core.keep_maintenance(None)  # what goes on during one is told to each caller
        self.core.line.said(None)

    @property
    def rating_cap(self) -> RatingCap | None:
        return self.core.hello.account.rating_cap if self.core.hello is not None else None

    @property
    def hello(self) -> Handshake | None:
        return self.core.hello

    async def _send(self, call: Call[T]) -> T:
        if not call.well_known and call.url is None and self.core.base is None:
            await self.handshake()
        if not call.well_known:
            await self._enter(self.core.family(self.core.address(call)))
        for attempt in range(2):
            request = self.core.request(call)
            async with await self.transport.send(request, timeout=call.timeout or self.timeout) as response:
                self.core.last_spki = response.spki
                ok = response.status in call.statuses
                body = await response.read(JSON_DOCUMENT) if ok else await _error_body(response)
                try:
                    return self.core.finish(call, response.status, response.headers, body)
                except LanternError as e:
                    if not retry_signature(self.core, e, request, attempt):
                        raise
        raise AssertionError("unreachable")

    async def _pages(
        self, call: Call[I], items: Callable[[I], list[T]], cursor: Callable[[I], str | None]
    ) -> AsyncIterator[T]:
        seen: set[str] = set()
        while True:
            page = await self._send(call)
            for item in items(page):
                yield item
            following = next_cursor(seen, cursor(page), call.what)
            if following is None:
                return
            call = call.with_cursor(following)

    async def handshake(self) -> Handshake:
        return await self._send(self.core.handshake())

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

    async def _enter(self, family: str | None, seen: int | None = None) -> None:
        """Before a call of `family`: InMaintenance when it waits (L-4.4-16); the handshake first when it is time, once
        for all that waits (L-4.4-17). `seen`: the call waited since that reading, `core.maintenance_reads`."""
        if seen is None and self.core.holds(family) is None:
            return
        async with self._asking:
            if self.core.maintenance_reads == seen or self.core.holds(family) == 0:
                await self.handshake()
            if self.core.holds(family) is not None:
                raise self.core.in_maintenance()

    async def _wait_over(self, sha256: str, url: str, error: InMaintenance) -> None:
        """LanternClient._wait_over(), awaited."""
        while self.on_maintenance is not None and self.on_maintenance(error.maintenance):
            seen, family, left = self.core.maintenance_reads, self.core.file_family(url), float(error.retry_after)
            late = self.core.holds(family) == 0  # it did not answer: a whole wait again
            while left > 0 and seen == self.core.maintenance_reads and (late or self.core.holds(family) != 0):
                self._heard(sha256, Source(url, None, {}), None, left)
                await self.sleep(min(left, 1.0))  # an event may say meanwhile that it is over
                left -= 1.0
            try:
                return await self._enter(family, seen)
            except InMaintenance as e:
                error = e
            except PinMismatch:
                raise
            except (TransportError, UnexpectedResponse, ServerError, SlowDown):
                pass
        raise error

    # The server's companions (SPEC.md § 26).

    async def companions(self) -> list[Companion]:
        """LanternClient.companions(), awaited."""
        return await self._send(self.core.companions())

    async def companion_invitation(self, uid: str) -> CompanionInvitation:
        """LanternClient.companion_invitation(), awaited."""
        return await self._send(self.core.companion_invitation(uid))

    # The line for files (SPEC.md § 25).

    @property
    def place(self) -> QueuePlace | None:
        """Where this device stands in the line for the server's files, as the server last said; None when nothing makes
        it wait. Show `position` and `wait`, a hint in seconds, when they are there (Annex B.24)."""
        return self.core.line.place

    async def queue_place(self) -> QueuePlace | None:
        """LanternClient.queue_place(), awaited."""
        place = await self._send(self.core.queue_place())
        self.core.line.said(place)
        return place

    async def leave_queue(self) -> None:
        """LanternClient.leave_queue(), awaited."""
        await self._send(self.core.queue_leave())
        self.core.line.said(None)

    async def use_queue_pass(self) -> QueuePlace | None:
        """LanternClient.use_queue_pass(), awaited."""
        place = await self._send(self.core.queue_pass())
        self.core.line.said(place)
        return place

    def _queues(self, source: Source) -> bool:
        """Whether a file asked of `source` waits in the server's line as `on_queue` says."""
        return self.on_queue is not None and source.peer is None and self.core.file_family(source.url) is not None

    def _file_headers(self, url: str, headers: dict[str, str]) -> dict[str, str]:
        return headers | ({QUEUE_HEADER: CAN_WAIT} if self._queues(Source(url, None, {})) else {})

    async def _wait_turn(self, who: object, sha256: str, url: str, *, near: bool = False) -> None:
        """LanternClient._wait_turn(), awaited."""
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
                                await self.leave_queue()
                        raise self.core.not_waited(place)
                if left > 0:
                    self._heard(sha256, source, None, left)
                    await self.sleep(min(left, LOOK))  # the event `turn` may come meanwhile
                    continue
                if line.told():
                    return
                try:
                    await self.queue_place()
                except (InMaintenance, PinMismatch):
                    raise
                except (TransportError, ServerError, SlowDown) as e:
                    if near and not isinstance(e, SlowDown):
                        raise
                    line.put_off(min(3600, max(RETRY, getattr(e, "retry_after", None) or 0)))
                except (ProblemError, DocumentError, UnexpectedResponse):
                    return  # it does not say: the file's own answer will

    async def offers(self, family: str) -> bool:
        if self.core.hello is None:
            await self.handshake()
        return self.core.offers(family)

    async def apps(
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
        return await self._send(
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
    ) -> AsyncIterator[App]:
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

    async def missing(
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
        return await self._send(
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
    ) -> AsyncIterator[App]:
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

    async def changes(self, since: str | None = None, *, platform: str | None = None) -> Changes:
        return await self._send(self.core.changes(since, platform))

    # Events (SPEC.md § 18).

    def events(
        self,
        since: str | None = None,
        *,
        platform: str | None = None,
        reconnect: bool = True,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> AsyncEventStream:
        """LanternClient.events(), as an async iterator: `async for event in client.events(): …`."""
        return AsyncEventStream(self, since, platform=platform, reconnect=reconnect, sleep=sleep)

    async def wait_changes(self, since: str, wait: int = 60, *, platform: str | None = None) -> Changes:
        if self.core.base is None:
            await self.handshake()
        changes = await self._send(self.core.wait_changes(since, wait, platform, self.timeout))
        for event in events_of(changes):
            self.core.announced(event)
        return changes

    async def poll_events(
        self, since: str, wait: int = 60, *, platform: str | None = None
    ) -> tuple[list[ServerEvent], str]:
        changes = await self.wait_changes(since, wait, platform=platform)
        return events_of(changes), changes.since

    # Grants (SPEC.md § 19.3).

    async def grant(self, sha256: str, size: int, *, platform: str | None = None) -> Grant:
        if self.core.hello is None:
            await self.handshake()
        found = await self._send(self.core.grant(sha256, platform))
        self.core.check_grant(found, sha256, size)
        return found

    # Sync (SPEC.md § 20), with the user's consent alone.

    async def _consent(self, collection: str | None, *, write: bool) -> syncing.SyncConsent:
        hello = self.core.hello or await self.handshake()
        return syncing.consent_for(self.sync_consent, hello.uid, collection, write=write)

    def _generation(self, consent: syncing.SyncConsent, found: str) -> None:
        if not syncing.same_generation(consent, found):
            self.sync_consent = None
            raise syncing.SyncReset(consent.generation, found)

    async def sync(self) -> Sync:
        consent = await self._consent(None, write=False)
        found = await self._send(self.core.sync_overview())
        self._generation(consent, found.generation)
        return found

    async def sync_items(
        self, collection: str, since: int | None = None, *, page_size: int | None = None
    ) -> tuple[list[syncing.Item], int]:
        consent = await self._consent(collection, write=False)
        call = self.core.sync_read(collection, since, page_size, None)
        items: list[syncing.Item] = []
        rev: int | None = None
        seen: set[str] = set()
        while True:
            page = await self._send(call)
            self._generation(consent, page.generation)
            rev = page.rev if rev is None else rev
            items += [item_of(i) for i in page.items]
            following = next_cursor(seen, page.next, "sync")
            if following is None:
                consent.revs[collection] = rev
                return items, rev
            call = call.with_cursor(following)

    async def sync_write(
        self, collection: str, items: Sequence[syncing.Item], *, if_match: bool = False
    ) -> SyncCollection:
        consent = await self._consent(collection, write=True)
        if consent.generation is None:
            await self.sync()
        assert consent.generation is not None
        tag = None
        if if_match:
            if collection not in consent.revs:
                raise ValueError("if_match needs the collection read first (sync_items())")
            tag = f'"{consent.generation}-{consent.revs[collection]}"'
        try:
            found = await self._send(self.core.sync_write(collection, consent.generation, items, tag))
        except Conflict as e:
            self.sync_consent = None
            raise syncing.SyncReset(consent.generation, "?") from e
        self._generation(consent, found.generation)
        return found

    async def delete_sync(self, collection: str | None = None) -> None:
        await self._send(self.core.sync_delete(collection))
        if self.sync_consent is not None:
            self.sync_consent.generation = None
            self.sync_consent.revs.clear()

    async def sections(self, *, platform: str | None = None) -> Sections:
        return await self._send(self.core.sections(platform))

    async def title(self, title_id: str, *, platform: str | None = None) -> Title:
        return await self._send(self.core.title(title_id, platform))

    async def titles(self, ids: Iterable[str], *, platform: str | None = None) -> Titles:
        return merge_titles([await self._send(self.core.titles(part, platform)) for part in chunked(ids)])

    async def title_changes(self, since: str | None = None, *, platform: str | None = None) -> TitleChanges:
        return await self._send(self.core.title_changes(since, platform))

    async def homebrew(
        self,
        *,
        platform: str | None = None,
        q: str | None = None,
        kind: str | None = None,
        genre: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> HomebrewPage:
        return await self._send(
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
    ) -> AsyncIterator[HomebrewEntry]:
        call = self.core.homebrew(platform=platform, q=q, kind=kind, genre=genre, page_size=page_size, cursor=None)
        return self._pages(call, lambda p: p.items, lambda p: p.next)

    async def homebrew_entry(self, homebrew_id: str, *, platform: str | None = None) -> HomebrewEntry:
        return await self._send(self.core.homebrew_entry(homebrew_id, platform))

    async def homebrew_updates(
        self,
        installed: Iterable[InstalledHomebrew | tuple[str, int]],
        *,
        platform: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> HomebrewPage:
        return await self._send(
            self.core.homebrew_updates(installed, platform=platform, page_size=page_size, cursor=cursor)
        )

    def iter_homebrew_updates(
        self,
        installed: Iterable[InstalledHomebrew | tuple[str, int]],
        *,
        platform: str | None = None,
        page_size: int | None = None,
    ) -> AsyncIterator[HomebrewEntry]:
        call = self.core.homebrew_updates(list(installed), platform=platform, page_size=page_size, cursor=None)
        return self._pages(call, lambda p: p.items, lambda p: p.next)

    async def cheats(
        self, *, title_id: str | None = None, build_id: str | None = None, platform: str | None = None
    ) -> CheatSets:
        return await self._send(self.core.cheats(title_id=title_id, build_id=build_id, platform=platform))

    async def cheat_text(self, cheat: CheatSet) -> str:
        if cheat.size > CHEAT_SET:
            raise DocumentError(f"cheat set {cheat.id}: {cheat.size} bytes, above {CHEAT_SET}")
        if self.core.base is None:
            await self.handshake()
        data = await self.fetch(self.core.cheat_url(cheat.id), sha256=cheat.sha256, size=cheat.size)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise DocumentError(f"cheat set {cheat.id}: not UTF-8 text") from e

    # Pairing (SPEC.md § 5.2 to § 5.5).

    async def pair(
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
        """LanternClient.pair(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        if key is True:
            device_key: DeviceKey | None = device_key_for(self.core, store)
        else:
            device_key = key if isinstance(key, DeviceKey) else None
        call = self.core.pairing(
            device, scopes, device_key, invitation, app, agreed=agreed, agreed_services=agreed_services
        )
        doc = await self._send(call)
        check_pairing_code(doc, self.core.root)
        spki = self.core.last_spki
        transport = self.transport
        if spki is not None and getattr(transport, "verify", True) is False and getattr(transport, "pin", 0) is None:
            transport.pin = spki  # type: ignore[attr-defined]
        poll = self.core.on_origin(doc.poll, "pairing poll")
        return Pairing(doc, device_key, spki, poll, interval=float(doc.interval))

    async def poll_pairing(self, pairing: Pairing) -> PairingToken | None:
        signer = DeviceSigner(pairing.key, self.core.now) if pairing.key is not None else None
        try:
            answer = await self._send(self.core.poll(pairing.poll_url, signer))
        except Gone as e:  # refused or expired when the server says which, ended otherwise (L-5.2-20)
            pairing.read(410, e.problem.to_json() if e.problem is not None else None)
            raise
        if isinstance(answer, PairingWaiting):
            pairing.read(202, answer.doc)
            return None
        pairing.read(200)
        self.set_token(answer.token, pairing.key if answer.bound is not False else None)
        return answer

    async def wait_for_pairing(
        self,
        pairing: Pairing,
        *,
        store: ServerStore | None = None,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
        on_progress: Callable[[PairingProgress], object] | None = None,
    ) -> ServerRecord:
        """LanternClient.wait_for_pairing(), awaited."""
        interval = pairing.interval
        while True:
            if pairing.expired:
                pairing.state = "expired"
                if on_progress is not None:
                    on_progress(pairing.progress)
                raise Gone(410)
            try:
                token = await self.poll_pairing(pairing)
            except Gone:
                if on_progress is not None:
                    on_progress(pairing.progress)
                raise
            except SlowDown as e:
                interval = max(interval + 5, float(e.retry_after or 0))
                token = None
            except InMaintenance as e:  # the code lives on, if the server is back before it expires
                await sleep(max(interval, float(e.retry_after)))
                continue
            if token is not None:
                await self.handshake()
                record = token_record(self.core, pairing, token)
                if store is not None:
                    store.save(record)
                return record
            if on_progress is not None:
                on_progress(pairing.progress)
            await sleep(interval)

    # Saves (SPEC.md § 9).

    async def saves(self, *, title_id: str | None = None, platform: str | None = None) -> Saves:
        return await self._send(self.core.saves(title_id, platform))

    async def save(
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
        if self.core.hello is None:  # a server closed to new saves is sent nothing (L-9.1-5)
            await self.handshake()
        return await self._send(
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

    async def upload_save(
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
        """LanternClient.upload_save(), awaited; the file is read from a worker thread."""
        source = Path(path)
        size = (await asyncio.to_thread(source.stat)).st_size
        digest = (await asyncio.to_thread(sha256_file, source)).hexdigest()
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
            opened = await self._send(self.core.upload_open(title_id, request, platform))
            address, chunk_size, offset = opened_upload(opened)
        else:
            address = resume
            offset, chunk_size = resumed_upload(await self._send(self.core.upload_state(resume)))
        self.last_upload = address
        while True:
            chunk = await asyncio.to_thread(_read_at, source, offset, chunk_size)
            result = await self._send(self.core.upload_chunk(address, offset, chunk))
            if isinstance(result, Save):
                self.last_upload = None
                if progress is not None:
                    progress(size, size)
                return result
            offset = next_offset(result, offset, size)
            if progress is not None:
                progress(offset, size)

    async def save_encrypted(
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
        """LanternClient.save_encrypted(), awaited."""
        data = await asyncio.to_thread(e2e.encrypt, key, archive)
        if callable(sealed):
            sealed = sealed(sha256_hex(data))
        if self.core.hello is None:  # a server closed to new saves is sent nothing (L-9.1-5)
            await self.handshake()
        return await self._send(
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

    async def upload_encrypted_save(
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
        """LanternClient.upload_encrypted_save(), awaited; the encryption runs in a worker thread."""
        source = Path(archive)
        if resume is None:
            header = e2e.make_header(key)
        elif header is None:
            raise ValueError("resuming an encrypted upload needs the header it began with (self.last_header)")
        size = e2e.encrypted_size((await asyncio.to_thread(source.stat)).st_size)
        tags: dict[int, bytes] = {} if resume is None or self.last_tags is None else self.last_tags
        if resume is None:
            digest = await asyncio.to_thread(_encrypted_digest, key, source, header, tags)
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
            opened = await self._send(self.core.upload_open(title_id, request, platform))
            address, chunk_size, offset = opened_upload(opened)
        else:
            address = resume
            offset, chunk_size = resumed_upload(await self._send(self.core.upload_state(resume)))
        self.last_upload, self.last_header, self.last_tags = address, header, tags
        while True:
            chunk = await asyncio.to_thread(_encrypted_at, key, source, header, offset, chunk_size, tags=tags)
            result = await self._send(self.core.upload_chunk(address, offset, chunk))
            if isinstance(result, Save):
                self.last_upload = self.last_header = self.last_tags = None
                if progress is not None:
                    progress(size, size)
                return result
            offset = next_offset(result, offset, size)
            if progress is not None:
                progress(offset, size)

    async def download_encrypted_save(self, save: Save, key: e2e.SaveKey, dest: str | Path) -> Path:
        """LanternClient.download_encrypted_save(), awaited."""
        if save.encryption is None or save.encryption.scheme != e2e.SCHEME:
            raise e2e.RefusedBackup("not a backup encrypted with lantern-save-e2e-1")
        if save.encryption.key_id != key.key_id:
            raise e2e.RefusedBackup(f"a backup of the key {save.encryption.key_id}, not of {key.key_id}")
        target = Path(dest)
        sealed = target.with_name(target.name + ".lne")
        try:
            await self.download_save(save, sealed, resume=False)
            return await asyncio.to_thread(e2e.decrypt_file, key, sealed, target)
        finally:
            sealed.unlink(missing_ok=True)

    async def upload_offset(self, upload: str) -> tuple[int, int | None]:
        state = await self._send(self.core.upload_state(upload))
        return state.offset, state.length

    async def upload_state(self, upload: str) -> UploadState:
        """LanternClient.upload_state(), awaited."""
        return await self._send(self.core.upload_state(upload))

    async def abandon_upload(self, upload: str) -> None:
        await self._send(self.core.delete(upload, "upload"))

    async def download_save(
        self, save: Save, dest: str | Path, *, resume: bool = True, progress: Progress | None = None
    ) -> Path:
        if self.core.base is None:
            await self.handshake()
        url = self.core.v1(self.core.save_path(save.title_id, save.save_id))
        return await self.download(url, dest, sha256=save.sha256, size=save.size, resume=resume, progress=progress)

    async def delete_save(self, save: Save) -> None:
        if self.core.base is None:
            await self.handshake()
        await self._send(self.core.delete(self.core.v1(self.core.save_path(save.title_id, save.save_id)), "save"))

    # An app's own backups (SPEC.md § 9.5).

    async def app_backups(
        self,
        homebrew: str | None = None,
        *,
        platform: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> AppBackups:
        """LanternClient.app_backups(), awaited."""
        return await self._send(self.core.app_backups(homebrew, platform, page_size, cursor))

    def iter_app_backups(
        self, homebrew: str | None = None, *, platform: str | None = None, page_size: int | None = None
    ) -> AsyncIterator[AppBackup]:
        return self._pages(
            self.core.app_backups(homebrew, platform, page_size, None), lambda p: p.items, lambda p: p.next
        )

    async def saves_open(self) -> bool:
        """LanternClient.saves_open(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        return self.core.saves_open()

    async def app_backups_open(self) -> bool:
        """LanternClient.app_backups_open(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        return self.core.app_backups_open()

    async def app_backup_parts(self) -> str | None:
        """How the server asks what an app's backup holds: "optional" (offer it, nothing ticked), "proposed" (it may
        be ticked, saying the server proposes it), "required" (no backup without it here), or None (offer nothing).
        Where it asks, say that the server will read the kinds of data and the app's version, and name the kinds
        (L-9.5-27); ask again before the next backup once it asks more than when the user answered (L-9.5-29)."""
        if self.core.hello is None:
            await self.handshake()
        return self.core.app_backup_parts()

    async def send_app_backup(
        self,
        homebrew: str,
        sealed: bytes,
        *,
        platform: str | None = None,
        parts: Sequence[str] | None = None,
        app_version: str | None = None,
    ) -> AppBackup:
        """LanternClient.send_app_backup(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        call = self.core.app_backup_post(homebrew, sealed, platform, parts, app_version)
        try:
            return await self._send(call)
        except ProblemError as e:
            if e.status == 403 and e.code == "forbidden":
                with contextlib.suppress(LanternError):
                    await self.handshake()
            raise

    async def open_app_backup(self, homebrew: str, backup: AppBackup, key: e2e.SaveKey) -> bytes:
        """LanternClient.open_app_backup(), awaited; decrypted in a worker thread."""
        self.core.check_app_backup(homebrew, backup, key)
        if self.core.base is None:
            await self.handshake()
        url = self.core.v1(self.core.app_backup_path(homebrew, backup.backup_id))
        sealed = await self.fetch(url, sha256=backup.sha256, size=backup.size)
        return await asyncio.to_thread(e2e.decrypt, key, sealed, homebrew=homebrew)

    async def app_backup_reader(self, homebrew: str, backup: AppBackup, key: e2e.SaveKey) -> AsyncAppBackupReader:
        """A backup read in part, to restore one kind of data without the rest (SPEC.md § 9.5): the header and the
        last chunk are read by ranges and opened, RefusedBackup otherwise; read() then gives any bytes of what it
        holds, fetching the chunks that hold them."""
        self.core.check_app_backup(homebrew, backup, key)
        if self.core.base is None:
            await self.handshake()
        url = self.core.v1(self.core.app_backup_path(homebrew, backup.backup_id))
        count = e2e.app_chunk_count(backup.size)
        start, end = e2e.app_chunk_range(backup.size, count - 1)
        if count == 1:
            whole = await self._fetch_range(url, 0, end, size=backup.size, sha256=backup.sha256)
            head, last = whole[: e2e.HEADER], whole[e2e.HEADER :]
        else:
            head = await self._fetch_range(url, 0, e2e.HEADER - 1, size=backup.size, sha256=backup.sha256)
            last = await self._fetch_range(url, start, end, size=backup.size, sha256=backup.sha256)
        chunks = e2e.AppBackupChunks(key, head, backup.size, last, homebrew=homebrew)
        return AsyncAppBackupReader(self, url, backup.sha256, chunks)

    async def _fetch_range(self, url: str, start: int, end: int, *, size: int, sha256: str) -> bytes:
        """The bytes `start` to `end` of the server's file at `url`, of `size` bytes, whole in memory."""
        await self._enter(self.core.file_family(url))
        request = self.core.prepare("GET", self.core.url(url), headers=range_headers(start, end))
        async with await self.transport.send(request, timeout=self.timeout) as response:
            if response.status >= 400:
                raise self.core.refusal(url, response.status, response.headers, await _error_body(response))
            check_range(response.status, response.headers, start=start, end=end, size=size, sha256=sha256, what=url)
            out = bytearray()
            async for chunk in response.iter_bytes():
                out += chunk
                if len(out) > end - start + 1:
                    break
        if len(out) != end - start + 1:
            raise UnexpectedResponse(f"{url}: {len(out)} bytes for bytes={start}-{end}", 206)
        return bytes(out)

    async def delete_app_backup(self, backup: AppBackup) -> None:
        await self._send(self.core.app_backups_erase(backup.homebrew, backup.backup_id, backup.platform))

    async def delete_app_backups(self, homebrew: str, *, platform: str | None = None) -> None:
        """LanternClient.delete_app_backups(), awaited."""
        await self._send(self.core.app_backups_erase(homebrew, None, platform))

    # Cheats, written (SPEC.md § 10).

    async def create_cheat(
        self,
        platform: str,
        title_id: str,
        text: str,
        *,
        build_id: str | None = None,
        source: str | None = None,
        note: str | None = None,
    ) -> CheatSet:
        doc = self.core.cheat_write(platform, title_id, text, build_id=build_id, source=source, note=note)
        return await self._send(self.core.cheat_create(doc))

    async def replace_cheat(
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
        await self._send(self.core.cheat_replace(cheat_id, doc))

    async def delete_cheat(self, cheat_id: str) -> None:
        if self.core.base is None:
            await self.handshake()
        await self._send(self.core.delete(self.core.cheat_url(cheat_id), "cheat set"))

    # Requests (SPEC.md § 11).

    async def requests(self, *, platform: str | None = None) -> TitleRequests:
        return await self._send(self.core.requests(platform))

    async def request_title(self, title_id: str, *, platform: str | None = None) -> TitleRequest:
        return await self._send(self.core.request_create(title_id, platform))

    async def withdraw_request(self, request_id: str) -> None:
        if self.core.base is None:
            await self.handshake()
        await self._send(self.core.delete(self.core.v1("/requests/" + _segment(request_id)), "request"))

    # One's own account (SPEC.md § 5.8).

    async def account(self) -> AccountDetails:
        """LanternClient.account(), awaited."""
        return await self._send(self.core.account())

    async def account_devices(self, *, page_size: int | None = None, cursor: str | None = None) -> AccountDevices:
        """LanternClient.account_devices(), awaited."""
        return await self._send(self.core.account_devices(page_size, cursor))

    def iter_account_devices(self, *, page_size: int | None = None) -> AsyncIterator[AccountDevice]:
        return self._pages(self.core.account_devices(page_size, None), lambda p: p.items, lambda p: p.next)

    async def update_current_device(self, *, device: str | None = None, app: ClientApp | None = None) -> AccountDevice:
        """LanternClient.update_current_device(), awaited."""
        return await self._send(self.core.account_update_device(device, app))

    async def sign_out(self) -> bool:
        """LanternClient.sign_out(), awaited."""
        try:
            if self.core.holds("account") is not None:  # the user asks: look again before it is given up
                await self.handshake()
            await self._send(self.core.account_sign_out())
        except LanternError as e:
            return signed_out_by(e)
        finally:
            self.set_token(None)
        return True

    async def account_activity(self, *, page_size: int | None = None, cursor: str | None = None) -> AccountActivity:
        """LanternClient.account_activity(), awaited."""
        return await self._send(self.core.account_activity(page_size, cursor))

    def iter_account_activity(self, *, page_size: int | None = None) -> AsyncIterator[ActivityItem]:
        """Every item of the activity of a kind this library knows (L-5.8-10)."""
        return self._pages(self.core.account_activity(page_size, None), known_activity, lambda p: p.next)

    async def erase_activity(self) -> None:
        """LanternClient.erase_activity(), awaited."""
        await self._send(self.core.account_erase_activity())

    # Telemetry (SPEC.md § 5.10): what this console says of itself, once its user agreed; lantern.telemetry says what to
    # ask them and makes the document.

    async def telemetry(self, *, page_size: int | None = None, cursor: str | None = None) -> TelemetryEntries:
        """LanternClient.telemetry(), awaited."""
        return await self._send(self.core.telemetry(page_size, cursor))

    def iter_telemetry(self, *, page_size: int | None = None) -> AsyncIterator[TelemetryEntry]:
        return self._pages(self.core.telemetry(page_size, None), lambda p: p.items, lambda p: p.next)

    async def telemetry_entry(self, console: str, homebrew: str) -> TelemetryEntry:
        """LanternClient.telemetry_entry(), awaited."""
        return await self._send(self.core.telemetry_entry(console, homebrew))

    async def plan_telemetry(self, agreed: Agreement | None = None) -> Plan:
        """LanternClient.plan_telemetry(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        assert self.core.hello is not None
        return plan_of(self.core.hello, agreed)

    async def send_telemetry(
        self, console: str, homebrew: str, document: Telemetry, agreed: Agreement, *, platform: str | None = None
    ) -> TelemetryEntry:
        """LanternClient.send_telemetry(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        return await self._send(self.core.telemetry_put(console, homebrew, document, agreed, platform))

    async def stop_telemetry(
        self, console: str | None = None, homebrew: str | None = None, choice: str | None = None
    ) -> None:
        """LanternClient.stop_telemetry(), awaited."""
        await self._send(self.core.telemetry_stop(console, homebrew, choice))

    # Messages (SPEC.md § 5.9). Show `body` and `author` as plain text, open no address they hold unless the user
    # asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23).

    async def messages(self, *, page_size: int | None = None, cursor: str | None = None) -> Messages:
        """LanternClient.messages(), awaited."""
        return await self._send(self.core.messages(page_size, cursor))

    def iter_messages(self, *, page_size: int | None = None) -> AsyncIterator[Message]:
        return self._pages(self.core.messages(page_size, None), lambda p: p.items, lambda p: p.next)

    async def send_message(
        self,
        body: str,
        *,
        client_id: str,
        language: str | None = None,
        reply_to: str | None = None,
        subject: MessageSubject | None = None,
    ) -> Message:
        """LanternClient.send_message(), awaited."""
        return await self._send(self.core.message_send(body, client_id, language, reply_to, subject))

    async def mark_messages_read(self, up_to: str) -> None:
        """LanternClient.mark_messages_read(), awaited."""
        await self._send(self.core.messages_read(up_to))

    async def answer_message(self, message_id: str, choice: str) -> None:
        """LanternClient.answer_message(), awaited."""
        await self._send(self.core.message_answer(message_id, choice))

    async def message_image(self, image: MessageImage) -> bytes | None:
        """LanternClient.message_image(), awaited."""
        if self.core.base is None:
            await self.handshake()
        request = self.core.message_image_request(image)
        data = await self._image(request, image.size) if request is not None else None
        return data if data is not None and message_image_problem(image, data) is None else None

    async def share_views(self, share: bool) -> AccountDetails:
        """LanternClient.share_views(), awaited."""
        return await self._send(self.core.account_update(share))

    async def say_seen(self, message_ids: Iterable[str]) -> bool:
        """LanternClient.say_seen(), awaited."""
        ids = list(dict.fromkeys(message_ids))
        if ids and not (await self.account()).views:
            return False
        for at in range(0, len(ids), SEEN_AT_ONCE):
            await self._send(self.core.messages_read(seen=ids[at : at + SEEN_AT_ONCE]))
        return True

    async def remove_message(self, message_id: str) -> None:
        """LanternClient.remove_message(), awaited."""
        await self._send(self.core.message_remove(message_id))

    async def admin_messages(
        self, *, user: str | None = None, page_size: int | None = None, cursor: str | None = None
    ) -> AdminMessages:
        """LanternClient.admin_messages(), awaited."""
        return await self._send(self.core.admin_messages(user, page_size, cursor))

    def iter_admin_messages(self, *, user: str | None = None, page_size: int | None = None) -> AsyncIterator[Message]:
        return self._pages(self.core.admin_messages(user, page_size, None), lambda p: p.items, lambda p: p.next)

    async def send_admin_message(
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
        """LanternClient.send_admin_message(), awaited."""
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
            await self.handshake()
        return await self._send(self.core.admin_message_send(doc))

    async def keep_message_image(self, data: bytes) -> str:
        """LanternClient.keep_message_image(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        sha256, call = self.core.admin_message_image(data)
        await self._send(call)
        return sha256

    async def admin_message_recipients(
        self, message_id: str, *, page_size: int | None = None, cursor: str | None = None
    ) -> AdminMessageRecipients:
        """LanternClient.admin_message_recipients(), awaited."""
        return await self._send(self.core.admin_message_recipients(message_id, page_size, cursor))

    def iter_admin_message_recipients(
        self, message_id: str, *, page_size: int | None = None
    ) -> AsyncIterator[MessageRecipient]:
        call = self.core.admin_message_recipients(message_id, page_size, None)
        return self._pages(call, lambda p: p.items, lambda p: p.next)

    # Games left for a console (SPEC.md § 23): lantern.pickups says what a console does with one.

    async def pickup_consoles(
        self, *, platform: str | None = None, page_size: int | None = None, cursor: str | None = None
    ) -> PickupConsoles:
        """LanternClient.pickup_consoles(), awaited."""
        return await self._send(self.core.pickup_consoles(platform, page_size, cursor))

    def iter_pickup_consoles(
        self, *, platform: str | None = None, page_size: int | None = None
    ) -> AsyncIterator[PickupConsole]:
        return self._pages(self.core.pickup_consoles(platform, page_size, None), lambda p: p.items, lambda p: p.next)

    async def say_what_pickups_do(self, accept: str, *, platform: str | None = None) -> PickupConsole:
        """LanternClient.say_what_pickups_do(), awaited."""
        return await self._send(self.core.pickup_accept(accept, platform))

    async def pickups(
        self,
        *,
        console: str | None = None,
        state: str | None = None,
        platform: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> Pickups:
        """LanternClient.pickups(), awaited."""
        return await self._send(self.core.pickups(console, state, platform, page_size, cursor))

    def iter_pickups(
        self,
        *,
        console: str | None = None,
        state: str | None = None,
        platform: str | None = None,
        page_size: int | None = None,
    ) -> AsyncIterator[Pickup]:
        return self._pages(
            self.core.pickups(console, state, platform, page_size, None), lambda p: p.items, lambda p: p.next
        )

    async def leave_pickups(
        self, platform: str, title_ids: Iterable[str], consoles: Iterable[str] | None = None, *, client_id: str
    ) -> PickupCreated:
        """LanternClient.leave_pickups(), awaited."""
        return await self._send(self.core.pickup_leave(platform, title_ids, consoles, client_id))

    async def say_pickup(self, pickup_id: str, state: str, reason: str | None = None) -> Pickup:
        """LanternClient.say_pickup(), awaited."""
        return await self._send(self.core.pickup_state(pickup_id, state, reason))

    async def withdraw_pickup(self, pickup_id: str) -> None:
        """LanternClient.withdraw_pickup(), awaited."""
        await self._send(self.core.pickup_withdraw(pickup_id))

    # One account's devices together (SPEC.md § 28): lantern.groups seals what is sent and reads what comes.

    async def group_exchange(
        self, homebrew: str, documents: Sequence[SealedDocument] = (), *, since: str | None = None
    ) -> GroupExchange:
        """Sends what changed of this device's documents and takes the others' (scope groups). Not before its user
        turned it on for this server (L-28-3), and `since` is what an earlier answer gave. An error says whether
        the service is withdrawn or the server out of reach: lantern.groups.read_answer()."""
        return await self._send(self.core.group_exchange(homebrew, documents, since))

    async def group_leave(self, homebrew: str) -> None:
        """Erases what this device keeps in the group, as when its user turns the service off (L-28-38)."""
        await self._send(self.core.group_erase(homebrew, every_device=False))

    async def group_erase(self, homebrew: str) -> None:
        """Erases what every device of the account keeps in the group."""
        await self._send(self.core.group_erase(homebrew, every_device=True))

    # Permits, for when the server is away (SPEC.md § 27).

    async def permit(self, kept: KeptPermit | None = None, *, platform: str | None = None) -> KeptPermit | None:
        """LanternClient.permit(), awaited."""
        if self.core.hello is None or self.core.permit_due(kept):
            await self.handshake()
        if self.core.permit_terms() is None:
            return None
        if kept is not None and not self.core.permit_due(kept):
            return kept
        self.core.device_key()
        for last in (False, True):  # the library may change between the two answers (L-27.2-2)
            answer = await self._send(self.core.permit(platform))
            files = self.core.permit_known(answer, kept)
            try:
                if files is None:
                    found = (await self._send(self.core.permit_files(answer, platform))).get("files")
                    files = found if isinstance(found, list) else []
                return self.core.permit_kept(answer, files)
            except (NotFound, IntegrityError):
                if last:
                    raise
        raise AssertionError("unreachable")

    async def ask_withdrawn(self) -> Asked:
        """LanternClient.ask_withdrawn(), awaited."""
        call = self.core.withdrawn()
        until = time.monotonic() + ASK_TIMEOUT
        try:
            for attempt in range(2):
                if self.core.base is None:
                    await self._send(replace(self.core.handshake(), timeout=ASK_TIMEOUT))
                request = self.core.request(call)
                async with await self.transport.send(request, timeout=ASK_TIMEOUT) as response:
                    date = self.core.date(response.headers)
                    if response.status != 200:
                        error = self.core.error(
                            call.what, response.status, response.headers, await _error_body(response)
                        )
                        if retry_signature(self.core, error, request, attempt):
                            continue
                        return response.status, None, date
                    raw = bytearray()
                    async for chunk in response.iter_bytes():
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

    async def share_card(self, peer: str, spki: str) -> str:
        """LanternClient.share_card(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        found = (await self._send(replace(self.core.card(peer, spki), timeout=ASK_TIMEOUT))).card
        self.core.check_card(found, peer, spki)
        return found

    async def drop_card(self) -> None:
        """LanternClient.drop_card(), awaited."""
        await self._send(self.core.card_drop())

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

    async def download_without_server(
        self,
        file: App | Package,
        dest: str | Path,
        kept: KeptPermit | None,
        *,
        peers: Sequence[FoundPeer] = (),
        progress: Progress | None = None,
    ) -> Path:
        """LanternClient.download_without_server(), awaited."""
        return await self._download_route(file, dest, self._nearby(file, kept, peers), None, progress)

    async def read_without_server(
        self, file: App | Package, kept: KeptPermit | None, *, peers: Sequence[FoundPeer] = ()
    ) -> AsyncGenerator[bytes]:
        """LanternClient.read_without_server(), awaited."""
        route = self._nearby(file, kept, peers)
        index = await self._route_index(file, route)
        if index is None:
            raise UnusableIndex("nobody gave a chunk index for this file")
        async with aclosing(self._read_route(FileReader(file, index, route), None)) as bodies:
            async for body in bodies:
                if body is not None:
                    yield body

    async def _route_index(self, file: App | Package, route: Route) -> Index | None:
        """LanternClient._route_index(), awaited."""
        ref = file.chunks
        if ref is None or not isinstance(route, Nearby):
            return await self.chunk_index(file) if ref is not None else None
        if not 0 < ref.size <= INDEX_LIMIT:
            return None
        while (source := route.current()).peer is None:
            try:
                return await self.chunk_index(file, timeout=SILENCE)
            except UnusableIndex:
                return None
            except SOURCE_FAILURES as e:
                if isinstance(e, ProblemError) and e.status == 404:
                    return None
                if not await self._goes_on(route, source, e, None):
                    route.failed(source, e)
                if wait := route.delay():
                    await self._pause(file.sha256, source, route.later, wait)
        for source in route.sources():
            try:
                await self._meet(route, source)
                try:
                    async with asyncio.timeout(index_time(ref.size)):
                        raw = await self._index_of(route, source, ref)
                except TimeoutError:
                    raise SlowSource("its chunk index came too slowly", SLOWEST) from None
                return read_index(raw, sha256=file.sha256, size=file.size, ref=ref)
            except SOURCE_FAILURES as e:
                if not (isinstance(e, ProblemError) and e.status in (404, 429) and route.holder(source).met):
                    route.failed(source, e)  # a holder without the index may hold the file
        return None

    async def _index_of(self, route: Nearby, source: Source, ref: ChunksRef) -> bytes:
        verifier, hasher, raw = Verifier(ref.sha256, ref.size, source.url), Sha256(), bytearray()
        async with aclosing(self._from_holder(route, source)) as blocks:
            async for data in blocks:
                verifier.feed(hasher, data)
                raw += data
        verifier.finish(hasher)
        return bytes(raw)

    async def _meet(self, route: Nearby, source: Source) -> AsyncTransport:
        """LanternClient._meet(), awaited."""
        holder = route.holder(source)
        if not holder.met:
            try:
                async with asyncio.timeout(SILENCE):
                    seen, card = await self._shown(route, holder)
            except TimeoutError:
                raise TransportError(f"{holder.base}: nothing whole within {SILENCE:.0f} seconds") from None
            route.meets(source, seen, card)
        return self._side_transport(False, holder.presented)

    async def _shown(self, route: Nearby, holder: NearHolder) -> tuple[str | None, object]:
        """LanternClient._shown(), awaited."""
        seen = await asyncio.to_thread(holder_certificate, holder, SILENCE, self.holder_context)
        if holder.peer is None or route.kept is None:
            return seen, None
        request = card_request(holder, self.core.user_agent, route.kept.uid)
        async with await self._side_transport(False, seen).send(request, timeout=SILENCE) as response:
            if response.status != 200:
                raise self.core.error("card", response.status, response.headers, await _error_body(response))
            doc = load_json(await response.read(ERROR_BODY), where="card")
        return seen, doc.get("card") if isinstance(doc, dict) else None

    async def _from_holder(
        self, route: Nearby, source: Source, start: int | None = None, end: int = 0
    ) -> AsyncGenerator[bytes]:
        """LanternClient._from_holder(), awaited."""
        transport, agent = await self._meet(route, source), self.core.user_agent
        for again in (False, True):
            request = route.index_request(source, agent) if start is None else route.request(source, agent, start, end)
            async with await transport.send(request, timeout=SILENCE) as response:
                if response.status >= 300 or (start is None and response.status != 200):
                    if route.signs_again(source, response.status, self.core.date(response.headers), again):
                        continue
                    raise self.core.error(source.url, response.status, response.headers, await _error_body(response))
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
                async for chunk in response.iter_bytes():
                    yield chunk
                return

    # Administration (SPEC.md § 5.7, scope admin).

    async def admin_users(self, *, page_size: int | None = None, cursor: str | None = None) -> AdminUsers:
        return await self._send(self.core.admin_users(page_size, cursor))

    def iter_admin_users(self, *, page_size: int | None = None) -> AsyncIterator[AdminUser]:
        return self._pages(self.core.admin_users(page_size, None), lambda p: p.items, lambda p: p.next)

    async def create_user(self, name: str, scopes: Sequence[str], *, state: str | None = None) -> AdminUser:
        return await self._send(self.core.admin_create_user(name, scopes, state))

    async def update_user(
        self, name: str, *, state: str | None = None, scopes: Sequence[str] | None = None
    ) -> AdminUser:
        return await self._send(self.core.admin_update_user(name, state, scopes))

    async def admin_devices(
        self, *, user: str | None = None, page_size: int | None = None, cursor: str | None = None
    ) -> AdminDevices:
        return await self._send(self.core.admin_devices(user, page_size, cursor))

    def iter_admin_devices(
        self, *, user: str | None = None, page_size: int | None = None
    ) -> AsyncIterator[AdminDevice]:
        return self._pages(self.core.admin_devices(user, page_size, None), lambda p: p.items, lambda p: p.next)

    async def revoke_device(self, device_id: str) -> None:
        if self.core.base is None:
            await self.handshake()
        await self._send(self.core.delete(self.core.v1("/admin/devices/" + _segment(device_id)), "device"))

    async def admin_pairings(self, *, page_size: int | None = None, cursor: str | None = None) -> AdminPairings:
        return await self._send(self.core.admin_pairings(page_size, cursor))

    def iter_admin_pairings(self, *, page_size: int | None = None) -> AsyncIterator[AdminPairing]:
        return self._pages(self.core.admin_pairings(page_size, None), lambda p: p.items, lambda p: p.next)

    async def admin_requests(
        self,
        *,
        status: str | None = None,
        user: str | None = None,
        platform: str | None = None,
        page_size: int | None = None,
        cursor: str | None = None,
    ) -> AdminRequests:
        """Every account's requests, newest first (SPEC.md § 11), filtered by status, user and platform."""
        return await self._send(self.core.admin_requests(status, user, platform, page_size, cursor))

    async def decline_request(self, request_id: str, reason: str | None = None) -> TitleRequest:
        """Declines an open request, with the words its requester will read (SPEC.md § 11); 409 once decided."""
        return await self._send(self.core.admin_decide_request(request_id, "decline", reason))

    async def complete_request(self, request_id: str) -> TitleRequest:
        """Marks an open request done (SPEC.md § 11); 409 once decided."""
        return await self._send(self.core.admin_decide_request(request_id, "done", None))

    async def approve_pairing(
        self,
        pairing_id: str,
        *,
        user: str | None = None,
        scopes: Sequence[str] | None = None,
        rating_cap: RatingCap | None = None,
    ) -> None:
        await self._send(self.core.admin_decide(pairing_id, "approve", user, scopes, rating_cap))

    async def delete_user(self, name: str, *, confirm: str) -> None:
        """LanternClient.delete_user(), awaited."""
        await self._send(self.core.admin_delete_user(name, confirm))

    async def refuse_pairing(self, pairing_id: str) -> None:
        await self._send(self.core.admin_decide(pairing_id, "refuse", None, None, None))

    async def admin_invitations(self, *, page_size: int | None = None, cursor: str | None = None) -> Invitations:
        return await self._send(self.core.admin_invitations(page_size, cursor))

    def iter_admin_invitations(self, *, page_size: int | None = None) -> AsyncIterator[Invitation]:
        return self._pages(self.core.admin_invitations(page_size, None), lambda p: p.items, lambda p: p.next)

    async def create_invitation(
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
            schema=1, user=user, scopes=list(scopes), expires=expires, devices=devices, rating_cap=rating_cap, note=note
        )
        return await self._send(self.core.admin_create_invitation(doc))

    async def revoke_invitation(self, invitation_id: str) -> None:
        if self.core.base is None:
            await self.handshake()
        await self._send(self.core.delete(self.core.v1("/admin/invitations/" + _segment(invitation_id)), "invitation"))

    async def server_icon(self) -> bytes | None:
        """LanternClient.server_icon(), awaited."""
        if self.core.hello is None:
            await self.handshake()
        asked = self.core.icon_request()
        if asked is None:
            return None
        icon, request = asked
        data = await self._image(request, icon.size)
        return data if data is not None and icon_problem(icon, data) is None else None

    async def _image(self, request: Request, size: int) -> bytes | None:
        """The bytes of an image a document describes, `size` at most, no redirect followed; None for any failure."""
        try:
            await self._enter(self.core.family(request.url))
            async with await self.transport.send(request, timeout=self.timeout) as response:
                if response.status != 200:
                    return None
                data = bytearray()
                async for chunk in response.iter_bytes():
                    data += chunk
                    if len(data) > size:
                        return None
        except LanternError:
            return None
        return bytes(data)

    async def fetch(self, url: str, *, sha256: str, size: int, timeout: float | None = None) -> bytes:
        verifier = Verifier(sha256, size, url)
        await self._enter(self.core.file_family(url))
        request = self.core.prepare("GET", self.core.url(url), headers={"Accept": "*/*"})
        limit = min(timeout or self.timeout, self.timeout)
        async with await self.transport.send(request, timeout=limit) as response:
            if response.status != 200:
                raise self.core.refusal(url, response.status, response.headers, await _error_body(response))
            verifier.start(response.status, response.headers, 0)
            hasher = Sha256()
            out = bytearray()
            async for chunk in response.iter_bytes():
                verifier.feed(hasher, chunk)
                out += chunk
        verifier.finish(hasher)
        return bytes(out)

    async def download(
        self,
        url: str,
        dest: str | Path,
        *,
        sha256: str,
        size: int,
        resume: bool = True,
        progress: Progress | None = None,
    ) -> Path:
        """LanternClient.download(), awaited; the file is written from a worker thread."""
        later, who = Later(self.patience), object()
        while True:
            try:
                await self._enter(self.core.file_family(url))
                await self._wait_turn(who, sha256, url)
                return await self._download(
                    url, dest, sha256=sha256, size=size, resume=resume, progress=progress, who=who
                )
            except InMaintenance as e:
                await self._wait_over(sha256, url, e)
                continue
            except ProblemError as e:
                if isinstance(e, Queued) and not e.left and self._queues(Source(url, None, {})):
                    continue
                wait = None if isinstance(e, Queued) and e.left else later.holds(url, e, server=True)
                if wait is None:
                    raise
            finally:
                self.core.line.release(who)
            await self._pause(sha256, Source(url, None, {}), later, wait)

    async def _pause(self, sha256: str, source: Source, later: Later, seconds: float) -> None:
        """Waits as `source` asked, `on_pace` told of it every second."""
        while seconds > 0:
            self._heard(sha256, source, later.pace(source.url), seconds)
            step = min(seconds, 1.0) if self.on_pace is not None else seconds
            await self.sleep(step)
            seconds -= step

    def _heard(self, sha256: str, source: Source, pace: Pace | None, wait: float = 0.0) -> None:
        if self.on_pace is not None:
            self.on_pace(Heard(sha256, SOURCES[source.peer], pace, wait))

    async def _download(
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
            offset = await asyncio.to_thread(_part_size, part, resume)
            if offset > size:
                await asyncio.to_thread(part.unlink)
                offset = 0
            hasher = await asyncio.to_thread(sha256_file, part, offset) if offset else Sha256()
            if offset == size:
                if not await asyncio.to_thread(part.exists):  # an empty file: nothing was ever written
                    await asyncio.to_thread(lambda: _files.open_part(part, resume=True).close())
                try:
                    verifier.finish(hasher)
                except IntegrityError:
                    await asyncio.to_thread(part.unlink)
                    continue
                await asyncio.to_thread(_files.commit_part, part, target)
                return target
            request = self.core.prepare(
                "GET", self.core.url(url), headers=self._file_headers(url, download_headers(offset))
            )
            async with await self.transport.send(request, timeout=self.timeout) as response:
                if response.status == 416 and offset:
                    await asyncio.to_thread(part.unlink)
                    continue
                if response.status not in (200, 206):
                    raise self.core.refusal(url, response.status, response.headers, await _error_body(response))
                self.core.line.served(who)
                self._heard(sha256, Source(url, None, {}), pace_of(response.headers, server=True))
                start = verifier.start(response.status, response.headers, offset)
                if start == 0:
                    hasher = Sha256()
                f = await asyncio.to_thread(_open, part, "ab" if start else "wb")
                try:
                    async for chunk in response.iter_bytes():
                        verifier.feed(hasher, chunk)
                        await asyncio.to_thread(f.write, chunk)
                        if progress is not None:
                            progress(hasher.size, size)
                except IntegrityError:
                    await asyncio.to_thread(f.close)
                    await asyncio.to_thread(part.unlink, missing_ok=True)
                    raise
                finally:
                    if not f.closed:
                        await asyncio.to_thread(f.close)
            try:
                verifier.finish(hasher)
            except IntegrityError:
                await asyncio.to_thread(part.unlink, missing_ok=True)
                raise
            await asyncio.to_thread(_files.commit_part, part, target)
            return target
        raise LanternError(f"{url}: the download could not be resumed")

    async def _grant_or_none(self, file: App | Package, platform: str | None) -> Grant | None:
        try:
            return await self.grant(file.sha256, file.size, platform=platform)
        except InMaintenance:
            raise
        except (LanternError, ValueError):
            return None

    async def _renew(self, route: Route, platform: str | None) -> None:
        """Another grant for `route`; in maintenance, a server that gives none is asked again once it is over."""
        try:
            route.granted(await self._grant_or_none(route.file, platform))
        except InMaintenance:
            route.withheld()

    async def _route(
        self, file: App | Package, *, sources: bool, mirrors: bool, peers: Sequence[FoundPeer], platform: str | None
    ) -> Route:
        """LanternClient._route(), awaited: the grant's sources, the mirrors, the peers, the server last."""
        vetted = await self.vet_peers(peers_to_ask(self.core.hello, peers, link=self.peer_links))
        if vetted and self.core.hello is None:
            await self.handshake()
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
            await self._renew(route, platform)
        return route

    async def vet_peers(self, peers: Sequence[FoundPeer]) -> list[VettedPeer]:
        """LanternClient.vet_peers(), awaited: the peers a grant may go to (SPEC.md § 19.6). Certificates are
        read off the event loop's thread; `peer_chooser` may be a coroutine function. A peer that cannot be
        reached is left out; no chooser refuses what asks (L-19.6-5)."""
        out: list[VettedPeer] = []
        for peer in peers:
            presented: str | None = None
            if peer.tls:
                try:
                    presented = await asyncio.to_thread(read_peer_spki, peer, self.timeout)
                except TransportError:
                    continue
            choice: PeerChoice = "refuse"
            question = question_for(peer, presented, self.peer_pins)
            if question is not None and self.peer_chooser is not None:
                answer = self.peer_chooser(question)
                choice = await answer if inspect.isawaitable(answer) else answer
            vetted = vet_peer(peer, presented, self.peer_pins, _answer(choice))
            if vetted is not None:
                out.append(vetted)
        return out

    async def download_from(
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
        """LanternClient.download_from(), awaited: an app's or a package's file from its mirrors and from
        peers first, then from the server (SPEC.md § 19), checked by the size and SHA-256 of the server's
        document before it is kept (L-19.1-1); a source that gives more, or bytes that fail the check, is
        left for the next (L-19.1-3). No token, signature or cookie goes to a mirror or a peer; a peer gets
        a grant, asked for once (L-19.1-2). Plain HTTP only to a private network's address (L-19.2-1,
        L-19.4-6); at most 2 peers are tried (L-19.5-2). `system` and `on_system` (a function or a coroutine
        function) say before anything is read that the device is below the app's `min_system` (L-6.1-8, L-6.1-9).
        With `sources`, the mirrors the file's grant names come first (§ 19.7), read as ranges, each chunk checked
        by the server's index, and left for the next one, then for the server, without anything raised."""
        await self._check_system(file, system, on_system)
        route = await self._route(file, sources=sources, mirrors=mirrors, peers=peers, platform=platform)
        while route.unanswered and not route.sources() and self.core.holds("library") is not None:
            await self._wait_over(file.sha256, file.file, self.core.in_maintenance())
            await self._renew(route, platform)  # its mirrors spare a server that has just come back
        if file.size and route.named():
            try:
                return await self._download_route(file, dest, route, platform, progress)
            except IntegrityError:  # its index does not agree with its document: the whole file, L-22.3-4
                return await self.download(
                    file.file, dest, sha256=file.sha256, size=file.size, resume=False, progress=progress
                )
        for source in route.sources():
            try:
                return await self._download_source(
                    source,
                    transport=self._side_transport(bool(source.peer), source.pin),
                    sha256=file.sha256,
                    size=file.size,
                    dest=dest,
                    progress=progress,
                )
            except SOURCE_FAILURES:
                continue
        left = await asyncio.to_thread(part_path(dest).is_file)  # by an earlier call, of whatever source
        try:
            return await self.download(file.file, dest, sha256=file.sha256, size=file.size, progress=progress)
        except IntegrityError:
            if not left:
                raise
        return await self.download(file.file, dest, sha256=file.sha256, size=file.size, progress=progress)

    async def read_checked(
        self,
        file: App | Package,
        *,
        mirrors: bool = True,
        peers: Sequence[FoundPeer] = (),
        platform: str | None = None,
        sources: bool = True,
    ) -> AsyncGenerator[bytes]:
        """LanternClient.read_checked(), awaited: a file a chunk at a time for an installer (SPEC.md § 22.5),
        each checked by the server's index before it is given; IntegrityError at the end when the whole is not
        the document's (L-22.5-1 to L-22.5-4)."""
        index = await self._index(file)
        route = await self._route(file, sources=sources, mirrors=mirrors, peers=peers, platform=platform)
        async with aclosing(self._read_route(FileReader(file, index, route), platform)) as bodies:
            async for body in bodies:
                if body is not None:
                    yield body

    async def _read_route(self, reader: FileReader, platform: str | None) -> AsyncGenerator[bytes | None]:
        """LanternClient._read_route(), awaited."""
        file, route = reader.file, reader.route
        while True:
            while not reader.finished:
                if route.needs_grant():
                    await self._renew(route, platform)
                if wait := route.delay():
                    await self._pause(file.sha256, route.current(), route.later, wait)
                source, start, end = reader.next()
                try:
                    if source.peer is not None and isinstance(route, Nearby):
                        blocks = self._from_holder(route, source, start, end)
                    else:
                        blocks = self._range(file=file, source=source, start=start, end=end, route=route)
                    async with aclosing(blocks):
                        async for data in blocks:
                            for body in reader.feed(data):
                                yield body
                            reader.mark()
                    reader.ended()
                except SOURCE_FAILURES as e:
                    if not await self._goes_on(route, source, e, platform):
                        reader.failed(e)
            if reader.finish():
                return
            yield None

    async def _goes_on(self, route: Route, source: Source, error: LanternError, platform: str | None) -> bool:
        """LanternClient._goes_on(), awaited."""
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
        await self._wait_over(route.file.sha256, source.url, error)
        route.begun = False
        if route.unanswered:
            await self._renew(route, platform)
        return True

    async def _download_route(
        self, file: App | Package, dest: str | Path, route: Route, platform: str | None, progress: Progress | None
    ) -> Path:
        """LanternClient._download_route(), awaited."""
        try:
            index = await self._route_index(file, route)
        except (LanternError, ValueError):
            index = None
        reader, part = FileReader(file, index, route), part_path(dest)
        kept = await asyncio.to_thread(reader.resume, part)
        f = await asyncio.to_thread(_open, part, "ab" if kept else "wb")
        try:
            try:
                await asyncio.to_thread(f.truncate, kept)
                async with aclosing(self._read_route(reader, platform)) as bodies:
                    async for body in bodies:
                        if body is None:
                            f.seek(0)
                            await asyncio.to_thread(f.truncate)
                            continue
                        await asyncio.to_thread(f.write, body)
                        if progress is not None:
                            progress(reader.offset, file.size)
            finally:
                await asyncio.to_thread(f.close)
        except BaseException as e:
            if isinstance(e, IntegrityError) or (index is None and not isinstance(e, InMaintenance | Queued)):
                await asyncio.to_thread(part.unlink, missing_ok=True)
            raise
        await asyncio.to_thread(_files.commit_part, part, dest)
        return Path(dest)

    async def _check_system(self, file: App | Package, system: str | None, on_system: OnSystem | None) -> None:
        """What a client does about `min_system` before it downloads (SPEC.md § 6.1, L-6.1-8, L-6.1-9)."""
        check = check_min_system(file, system)
        if check.decision != "ok":
            answer = NO_CALLBACK if on_system is None else on_system(check)
            ensure_system(check, await answer if inspect.isawaitable(answer) else answer)

    # Differential updates (SPEC.md § 22).

    async def chunk_index(self, file: App | Package, *, timeout: float | None = None) -> Index:
        """LanternClient.chunk_index(), awaited."""
        ref = file.chunks
        if ref is None:
            raise UnusableIndex("the document gives no chunk index for this file")
        if not 0 < ref.size <= INDEX_LIMIT:
            raise UnusableIndex(f"a chunk index of {ref.size} bytes")
        try:
            raw = await self.fetch(ref.url, sha256=ref.sha256, size=ref.size, timeout=timeout)
        except IntegrityError as e:
            raise UnusableIndex(str(e)) from None
        return read_index(raw, sha256=file.sha256, size=file.size, ref=ref)

    async def _index(self, file: App | Package) -> Index:
        """chunk_index(), a maintenance waited for as `on_maintenance` says."""
        while True:
            try:
                return await self.chunk_index(file)
            except InMaintenance as e:
                await self._wait_over(file.sha256, file.chunks.url if file.chunks is not None else file.file, e)

    async def chunk_index_of(self, sha256: str, size: int, *, platform: str | None = None) -> Index:
        """LanternClient.chunk_index_of(), awaited."""
        doc = await self._send(self.core.chunk_index(sha256, platform))
        return read_index(canonical(doc), sha256=sha256, size=size)

    async def download_delta(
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
        """LanternClient.download_delta(), awaited: an app's or a package's file put together from `seeds`
        (bytes, or the paths of files) and the ranges of the file they lack (SPEC.md § 22.3), each chunk and
        then the whole file checked before `dest` exists; the whole file is read, as download_from() does,
        when anything fails (L-22.3-4). What an interrupted call left (`<dest>.part`) is one more seed, as in
        LanternClient.download_delta(). The seeds are cut, and written pieces are read, in a worker thread.
        `system` and `on_system` are asked before the index is read, as in download_from()."""
        await self._check_system(file, system, on_system)
        report = self.last_delta = DeltaReport()
        part = part_path(dest)
        seeded = bool(seeds) or await asyncio.to_thread(has_leftover, dest)
        if file.chunks is None or not seeded:
            report.reason = delta_skip_reason(file)
        else:
            try:
                return await self._delta(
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
                await asyncio.to_thread(part.unlink, missing_ok=True)
                self.last_delta = delta_failure(e)
        return await self.download_from(
            file, dest, mirrors=mirrors, peers=peers, platform=platform, progress=progress, sources=sources
        )

    async def _delta(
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
        index = await self._index(file)
        left = await asyncio.to_thread(claim_leftover, dest)
        try:
            assembly = await asyncio.to_thread(
                Assembly, file, index, [*seeds, left] if left else seeds, resumed=len(seeds) if left else None
            )
            assembly.report = report
            if not assembly.shares:
                raise NothingShared("no chunk of the seeds is in the file")
            route = await self._route(file, sources=named, mirrors=mirrors, peers=peers, platform=platform)
            f = await asyncio.to_thread(_open, part, "wb")
            try:
                for read, group in assembly.groups:
                    if read:
                        await self._read_group(
                            assembly=assembly, group=group, route=route, out=f, platform=platform, progress=progress
                        )
                        continue
                    for piece in group:
                        body = await asyncio.to_thread(assembly.seed, piece)
                        await asyncio.to_thread(f.write, assembly.take(piece, body))
                        if progress is not None:
                            progress(assembly.hasher.size, file.size)
            finally:
                await asyncio.to_thread(f.close)
            assembly.finish()
        finally:
            if left:
                await asyncio.to_thread(left.unlink, missing_ok=True)
        await asyncio.to_thread(part.replace, dest)
        report.used = True
        return Path(dest)

    async def _read_group(
        self,
        *,
        assembly: Assembly,
        group: list[Piece],
        route: Route,
        out: BinaryIO,
        platform: str | None,
        progress: Progress | None,
    ) -> None:
        """LanternClient._read_group(), awaited."""
        done, file = 0, route.file
        while done < len(group):
            if route.needs_grant():
                await self._renew(route, platform)
            if wait := route.delay():
                await self._pause(file.sha256, route.current(), route.later, wait)
            source, rest = route.current(), group[done:]
            collector = Collector(rest)
            start, end = group_window(rest)
            try:
                chunks = self._range(file=file, source=source, start=start, end=end, route=route)
                async with aclosing(chunks):
                    async for data in chunks:
                        for piece, body in collector.feed(data):
                            await asyncio.to_thread(out.write, assembly.take(piece, body))
                            assembly.report.read += piece.length
                            done += 1
                            route.later.came(source.url)
                            if progress is not None:
                                progress(assembly.hasher.size, file.size)
                collector.finish()
                assembly.report.ranges += 1
            except SOURCE_FAILURES as e:
                if not await self._goes_on(route, source, e, platform):
                    route.failed(source, e)

    async def _range(
        self, *, file: App | Package, source: Source, start: int, end: int, route: Route
    ) -> AsyncGenerator[bytes]:
        """LanternClient._range(): the bytes `start` to `end` of the file at `source` as they arrive, 206 of
        exactly that range, no more (L-22.3-3). The server alone gets the client's credentials."""
        url, timeout, who = source.url, self.timeout, object()
        near = isinstance(route, Nearby)
        try:
            if source.peer is None:
                if not route.begun:
                    await self._enter(self.core.file_family(url))
                await self._wait_turn(who, file.sha256, url, near=near)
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
            async with await transport.send(request, timeout=timeout) as response:
                if response.status >= 400:
                    said = self.core.refusal if source.peer is None else self.core.error
                    raise said(url, response.status, response.headers, await _error_body(response))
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
                async for chunk in response.iter_bytes():
                    span.add(chunk)
                    yield chunk
                span.finish()
        finally:
            self.core.line.release(who)

    async def _download_source(
        self,
        source: Source,
        *,
        transport: AsyncTransport,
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
        async with await transport.send(request, timeout=self.timeout) as response:
            if response.status != 200:
                raise self.core.error(url, response.status, response.headers, await _error_body(response))
            self._heard(sha256, source, pace_of(response.headers, server=False))
            verifier.start(response.status, response.headers, 0)
            f = await asyncio.to_thread(_open, part, "wb")
            try:
                async for chunk in response.iter_bytes():
                    verifier.feed(hasher, chunk)
                    await asyncio.to_thread(f.write, chunk)
                    if progress is not None:
                        progress(hasher.size, size)
                await asyncio.to_thread(f.close)
                verifier.finish(hasher)
            except BaseException:
                if not f.closed:
                    await asyncio.to_thread(f.close)
                await asyncio.to_thread(part.unlink, missing_ok=True)
                raise
        await asyncio.to_thread(part.replace, target)
        return target

    async def download_app(
        self,
        app: App,
        dest: str | Path,
        *,
        resume: bool = True,
        progress: Progress | None = None,
        system: str | None = None,
        on_system: OnSystem | None = None,
    ) -> Path:
        """LanternClient.download_app(), awaited: with `system`, `min_system` is checked first (L-6.1-8, L-6.1-9)."""
        await self._check_system(app, system, on_system)
        return await self.download(app.file, dest, sha256=app.sha256, size=app.size, resume=resume, progress=progress)

    async def download_package(
        self, package: Package, dest: str | Path, *, resume: bool = True, progress: Progress | None = None
    ) -> Path:
        return await self.download(
            package.file, dest, sha256=package.sha256, size=package.size, resume=resume, progress=progress
        )


def _segment(value: str) -> str:
    if not value or len(value) > 128:
        raise ValueError("an id is 1 to 128 characters")
    return quote(value, safe="")


def _read_at(path: Path, offset: int, size: int) -> bytes:
    with path.open("rb") as f:
        f.seek(offset)
        return f.read(size)


def _part_size(part: Path, resume: bool) -> int:
    return part.stat().st_size if resume and part.exists() else 0


def _open(path: Path, mode: str) -> BinaryIO:
    return _files.open_part(path, resume=mode == "ab")


async def _error_body(response: AsyncResponse) -> bytes:
    try:
        return await response.read(ERROR_BODY)
    except DocumentError:
        return b""


def _encrypted_digest(key: e2e.SaveKey, source: Path, header: bytes, tags: dict[int, bytes]) -> str:
    hasher = Sha256()
    for piece in e2e.iter_encrypted(key, source, header, tags=tags):
        hasher.update(piece)
    return hasher.hexdigest()


def _encrypted_at(
    key: e2e.SaveKey, source: Path, header: bytes, offset: int, size: int, *, tags: dict[int, bytes]
) -> bytes:
    chunk = bytearray()
    for piece in e2e.iter_encrypted(key, source, header, offset, tags):
        chunk += piece
        if len(chunk) >= size:
            break
    return bytes(chunk[:size])
