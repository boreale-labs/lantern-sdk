"""Errors: a server's problem+json answers (SPEC.md § 12), as exceptions by
status, and the client's own.

A server's answer becomes the class of its status (NotFound for 404, Gone for
410…), whatever its `code`: a code this library does not know is read by its
status alone, as SPEC.md § 12 asks. `code` is then None; `problem` keeps the
document as the server sent it.

    try:
        client.title("0100ABCD00010000")
    except lantern.NotFound:
        ...
    except lantern.ProblemError as e:
        print(e.status, e.code, e.detail)
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from lantern._base import DocumentError, LanternError
from lantern._generated.models import ERROR_CODES, Asks, Maintenance, Problem, QueuePlace
from lantern.limits import load_json, printable
from lantern.line import RETRY as QUEUE_RETRY
from lantern.line import read_place
from lantern.maintenance import RETRY, RETRY_LIMIT, read_maintenance
from lantern.signatures import parse_accept_signature
from lantern.spki import short
from lantern.vocabulary import decimal_text

__all__ = [
    "AccountFrozen",
    "AgreementRequired",
    "BadRequest",
    "Conflict",
    "DocumentError",
    "Forbidden",
    "Gone",
    "InMaintenance",
    "InsecureTransport",
    "IntegrityError",
    "LanternError",
    "NewerSchema",
    "NotAgreed",
    "NotFound",
    "PinMismatch",
    "PreconditionFailed",
    "ProblemError",
    "Queued",
    "ServerError",
    "SignatureExpired",
    "SignatureInvalid",
    "SignatureRefused",
    "SignatureReplayed",
    "SignatureRequired",
    "SlowDown",
    "TooLarge",
    "TransportError",
    "Unauthorized",
    "Unavailable",
    "UnexpectedResponse",
    "Unprocessable",
    "problem_error",
]

DETAIL_LIMIT = 512


class ProblemError(LanternError):
    """A server's error answer (SPEC.md § 12): its `status`, its `code` when
    this library knows it (None otherwise: act on the status), `detail` for
    people (bounded, without control characters), and `retry_after` in
    seconds when the server said."""

    def __init__(self, status: int, problem: Problem | None = None, headers: Mapping[str, str] | None = None) -> None:
        self.status = status
        self.problem = problem
        self.headers = dict(headers or {})
        raw = problem.code if problem is not None else None
        self.code: str | None = raw if raw in ERROR_CODES else None
        text = (problem.detail or problem.title) if problem is not None else None
        self.detail: str | None = printable(text, DETAIL_LIMIT) if text else None
        self.retry_after: int | None = _seconds(_header(self.headers, "Retry-After"))
        super().__init__(f"{status} {self.code or 'error'}" + (f": {self.detail}" if self.detail else ""))


class BadRequest(ProblemError):
    """400, and 405 and 416 (`bad_request`)."""


class Unauthorized(ProblemError):
    """401: no token where one is needed, or one the server does not take."""


class SignatureRefused(Unauthorized):
    """401 for a request's signature (SPEC.md § 5.4). `accept_signature` is
    what the server's Accept-Signature asks for, when it sent one; `date` is
    its Date header."""

    def __init__(self, status: int, problem: Problem | None = None, headers: Mapping[str, str] | None = None) -> None:
        super().__init__(status, problem, headers)
        self.accept_signature = parse_accept_signature(_header(self.headers, "Accept-Signature"))
        self.date = _header(self.headers, "Date")


class SignatureRequired(SignatureRefused):
    """401 `signature_required`: the token is bound to a key, or the server
    takes only bound tokens: sign, or pair again with a key."""


class SignatureInvalid(SignatureRefused):
    """401 `signature_invalid`: not the token's key, or not the form of
    SPEC.md § 5.4. Pair again rather than retry."""


class SignatureExpired(SignatureRefused):
    """401 `signature_expired`: `created` was outside the server's window. The
    client signs again once, with the offset of its clock to `date`."""


class SignatureReplayed(SignatureRefused):
    """401 `signature_replayed`: a nonce the server saw: the request was not
    taken; signed again once with a new nonce."""


_SIGNATURE_ERRORS: dict[str, type[SignatureRefused]] = {
    "signature_required": SignatureRequired,
    "signature_invalid": SignatureInvalid,
    "signature_expired": SignatureExpired,
    "signature_replayed": SignatureReplayed,
}


class Forbidden(ProblemError):
    """403: a scope missing."""


class AccountFrozen(Forbidden):
    """403 `account_frozen`: the account may do nothing for now."""


class AgreementRequired(Forbidden):
    """403 `agreement_required` (SPEC.md § 5.10): a pairing without what the server requires, or a device that no
    longer meets it. `asks` is what the server asks for, as its handshake gives it (lantern.asks.read_asks() reads
    it), None when the answer had none. An app that gets it calls nothing of that server but the handshake, the
    account's routes (§ 5.8) and telemetry, says which choice the server requires and where to agree again, and does
    not ask by itself (L-5.10-80)."""

    def __init__(self, status: int, problem: Problem | None = None, headers: Mapping[str, str] | None = None) -> None:
        super().__init__(status, problem, headers)
        self.asks: Asks | None = problem.asks if problem is not None else None


class NotAgreed(LanternError):
    """No code was asked for, and nothing was sent (L-5.10-70, L-5.10-71): the server requires choices that its
    user did not agree to (`why` is `refused`: ask them first, lantern.asks.pairing_plan()), or one that this
    version does not know (`older`: say that the app is older than what this server asks)."""

    def __init__(self, why: str) -> None:
        self.why = why
        super().__init__(
            "this server requires a choice that this version does not know: update the app"
            if why == "older"
            else "this server requires choices that its user has not agreed to: ask before pairing"
        )


class NotFound(ProblemError):
    """404."""


class Conflict(ProblemError):
    """409."""


class Gone(ProblemError):
    """410: an expired cursor, `since` token, event id or sync revision (read the list again from its
    start), or a file id."""


class PreconditionFailed(ProblemError):
    """412 `precondition_failed`: a sync write whose If-Match is not the collection's any more (SPEC.md
    § 20.4); nothing changed: read the collection again."""


class TooLarge(ProblemError):
    """413."""


class Unprocessable(ProblemError):
    """422: `unsupported_schema` or `digest_mismatch`."""


class SlowDown(ProblemError):
    """429: wait `retry_after` seconds."""


class ServerError(ProblemError):
    """500, or another 5xx: the server failed; try again later."""


class Unavailable(ServerError):
    """503: the server is busy (scanning, say); `retry_after` says when to come back. See InMaintenance and Queued."""


class InMaintenance(ProblemError):
    """503 `maintenance` (SPEC.md § 4.4): what was asked waits for the end of the server's `maintenance`. It is no
    failure, and not shown as one: keep the token, the pinned key, the queue and the library kept (L-4.4-15).
    `retry_after` is in how many seconds the client asks again. A client that knows of a maintenance raises it
    without asking the server (L-4.4-16)."""

    retry_after: int

    def __init__(self, status: int, problem: Problem | None = None, headers: Mapping[str, str] | None = None) -> None:
        super().__init__(status, problem, headers)
        said = read_maintenance(problem.maintenance, _date(self.headers)) if problem is not None else None
        if said is None or not said.active:  # the code alone: one under way, and Retry-After
            after = self.retry_after or 0
            said = Maintenance(active=True, open=[], retry=after if 1 <= after <= RETRY_LIMIT else RETRY)
        self.maintenance: Maintenance = said
        self.retry_after = said.retry or RETRY


class Queued(ProblemError):
    """503 `queued` (SPEC.md § 25): a file waits for its turn, and `place` says where this device stands. It is no
    failure (L-25.5-1): a client with `on_queue` waits by itself, and raises it only when that says to stop (`left`);
    what is already there is kept, and the next call goes on from it."""

    retry_after: int
    #: The app chose not to wait.
    left: bool = False

    def __init__(self, status: int, problem: Problem | None = None, headers: Mapping[str, str] | None = None) -> None:
        super().__init__(status, problem, headers)
        said = problem.queue if problem is not None else None
        place = read_place(said, queued=True, retry_after=self.retry_after)
        self.place: QueuePlace = place or QueuePlace(state="waiting", retry=QUEUE_RETRY, keep=2 * QUEUE_RETRY)
        self.retry_after = self.place.retry or QUEUE_RETRY


_BY_STATUS: dict[int, type[ProblemError]] = {
    400: BadRequest,
    401: Unauthorized,
    403: Forbidden,
    404: NotFound,
    405: BadRequest,
    409: Conflict,
    410: Gone,
    412: PreconditionFailed,
    413: TooLarge,
    416: BadRequest,
    422: Unprocessable,
    429: SlowDown,
    500: ServerError,
    503: Unavailable,
}


class NewerSchema(LanternError):
    """A document of a newer `schema` than this library reads: by SPEC.md
    § 3.2 it is absent (the feature is unavailable), not an error of the
    server. The caller treats what it asked for as missing."""

    def __init__(self, what: str, schema: int) -> None:
        super().__init__(f"{what}: schema {schema}, newer than this library reads: treated as absent")
        self.what, self.schema = what, schema


class IntegrityError(LanternError):
    """A download that is not what its document says: its SHA-256 or its size
    (SPEC.md § 6.6), or a `Repr-Digest` that contradicts the document. Nothing
    of it may be installed."""


class TransportError(LanternError):
    """The connection failed, or the server's certificate was refused."""


class PinMismatch(TransportError):
    """The server's key is not the one pinned at pairing (SPEC.md § 5.3): an
    alarm, not an error to retry. Nothing was sent over the connection. `seen`
    and `pinned` are the two fingerprints (SHA-256, hex), to show the user;
    they pair again only when they ask to."""

    def __init__(self, seen: str, pinned: str, where: str = "") -> None:
        super().__init__(
            f"{where + ': ' if where else ''}the server's key changed: {short(seen)}, pinned {short(pinned)}"
        )
        self.seen, self.pinned = seen, pinned


class InsecureTransport(TransportError):
    """Plain HTTP to an address that is not a loopback one (SPEC.md § 2)."""


class UnexpectedResponse(LanternError):
    """An answer the protocol does not allow here: a redirect, an unexpected
    status or content type."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _header(headers: Mapping[str, str], name: str) -> str | None:
    lower = name.lower()
    return next((v for k, v in headers.items() if k.lower() == lower), None)


def _seconds(value: str | None) -> int | None:
    if value is None or not decimal_text(value.strip()):
        return None
    return int(value.strip())


def _date(headers: Mapping[str, str]) -> datetime:
    """The server's time, by its Date; this device's without one."""
    try:
        when = parsedate_to_datetime(_header(headers, "Date") or "")
    except (TypeError, ValueError, IndexError):
        return datetime.now(UTC)
    return when if when.tzinfo is not None else when.replace(tzinfo=UTC)


def problem_error(status: int, body: bytes, headers: Mapping[str, str] | None = None) -> ProblemError:
    """The exception for an error answer: its class by status, its problem
    document when the body is one (an unreadable body still gives the status)."""
    problem: Problem | None = None
    try:
        problem = Problem.from_json(load_json(body, limit=1 << 16, where="problem"), "problem")
    except DocumentError:
        problem = None
    cls = _BY_STATUS.get(status) or (ServerError if status >= 500 else ProblemError)
    if cls is Forbidden and problem is not None and problem.code == "account_frozen":
        cls = AccountFrozen
    if cls is Forbidden and problem is not None and problem.code == "agreement_required":
        cls = AgreementRequired
    if cls is Unauthorized and problem is not None and problem.code in _SIGNATURE_ERRORS:
        cls = _SIGNATURE_ERRORS[problem.code]
    if cls is Unavailable and problem is not None and problem.code == "maintenance":
        cls = InMaintenance
    if cls is Unavailable and problem is not None and problem.code == "queued":
        cls = Queued
    return cls(status, problem, headers)
