/**
 * Errors: a server's problem+json answers (SPEC.md § 12), as classes by
 * status, and the client's own.
 *
 * A server's answer becomes the class of its status (NotFound for 404, Gone
 * for 410…), whatever its `code`: a code this library does not know is read
 * by its status alone, as SPEC.md § 12 asks. `code` is then undefined;
 * `problem` keeps the document as the server sent it.
 */

import { DocumentError, LanternError, Unsupported } from "./base.ts";
import {
  type Asks,
  ERROR_CODES,
  type Maintenance,
  type Problem,
  type QueuePlace,
  readProblem,
} from "./generated/models.ts";
import { loadJson, printable } from "./limits.ts";
import { RETRY as QUEUE_RETRY, readQueued } from "./line.ts";
import { RETRY, RETRY_LIMIT, understood } from "./maintenance.ts";
import { type AcceptSignature, parseAcceptSignature } from "./signatures.ts";
import { short } from "./spki.ts";

export { DocumentError, LanternError, Unsupported };

const DETAIL_LIMIT = 512;
const KNOWN_CODES: ReadonlySet<string> = new Set(ERROR_CODES);

/**
 * A server's error answer (SPEC.md § 12): its `status`, its `code` when this
 * library knows it (undefined otherwise: act on the status), `detail` for
 * people (bounded, without control characters), and `retryAfter` in seconds
 * when the server said.
 */
export class ProblemError extends LanternError {
  override name = "ProblemError";
  readonly status: number;
  readonly problem: Problem | undefined;
  readonly headers: Headers;
  readonly code: string | undefined;
  readonly detail: string | undefined;
  readonly retryAfter: number | undefined;

  constructor(status: number, problem?: Problem, headers?: Headers) {
    const raw = problem?.code;
    const code = raw !== undefined && KNOWN_CODES.has(raw) ? raw : undefined;
    const text = problem?.detail ?? problem?.title;
    const detail = text ? printable(text, DETAIL_LIMIT) : undefined;
    super(`${status} ${code ?? "error"}${detail ? `: ${detail}` : ""}`);
    this.status = status;
    this.problem = problem;
    this.headers = headers ?? new Headers();
    this.code = code;
    this.detail = detail;
    this.retryAfter = seconds(this.headers.get("Retry-After"));
  }
}

/** 400, and 405 and 416 (`bad_request`). */
export class BadRequest extends ProblemError {
  override name = "BadRequest";
}
/** 401: no token where one is needed, or one the server does not take. */
export class Unauthorized extends ProblemError {
  override name = "Unauthorized";
}

/**
 * 401 for a request's signature (SPEC.md § 5.4). `acceptSignature` is what the
 * server's Accept-Signature asks for, when it sent one; `date` is its Date header.
 */
export class SignatureRefused extends Unauthorized {
  override name = "SignatureRefused";
  readonly acceptSignature: AcceptSignature | undefined;
  readonly date: string | undefined;

  constructor(status: number, problem?: Problem, headers?: Headers) {
    super(status, problem, headers);
    this.acceptSignature = parseAcceptSignature(this.headers.get("Accept-Signature") ?? undefined);
    this.date = this.headers.get("Date") ?? undefined;
  }
}
/** 401 `signature_required`: the token is bound to a key, or the server takes only bound tokens. */
export class SignatureRequired extends SignatureRefused {
  override name = "SignatureRequired";
}
/** 401 `signature_invalid`: not the token's key, or not the form of SPEC.md § 5.4. Pair again rather than retry. */
export class SignatureInvalid extends SignatureRefused {
  override name = "SignatureInvalid";
}
/** 401 `signature_expired`: `created` was outside the server's window. */
export class SignatureExpired extends SignatureRefused {
  override name = "SignatureExpired";
}
/** 401 `signature_replayed`: a nonce the server saw: the request was not taken. */
export class SignatureReplayed extends SignatureRefused {
  override name = "SignatureReplayed";
}
/** 403: a scope missing. */
export class Forbidden extends ProblemError {
  override name = "Forbidden";
}
/** 403 `account_frozen`: the account may do nothing for now. */
export class AccountFrozen extends Forbidden {
  override name = "AccountFrozen";
}
/**
 * 403 `agreement_required` (SPEC.md § 5.10): a pairing without what the server requires, or a device that no longer
 * meets it. `asks` is what the server asks for, as its handshake gives it (`asks.readAsks()` reads it), undefined when
 * the answer had none. An app that gets it calls nothing of that server but the handshake, the account's routes
 * (§ 5.8) and telemetry, says which choice the server requires and where to agree again, and does not ask by itself
 * (L-5.10-80).
 */
export class AgreementRequired extends Forbidden {
  override name = "AgreementRequired";

  get asks(): Asks | undefined {
    return this.problem?.asks;
  }
}
/**
 * No code was asked for, and nothing was sent (L-5.10-70, L-5.10-71): the server requires choices that its user did
 * not agree to (`why` is `refused`: ask them first, `asks.pairingPlan()`), or one that this version does not know
 * (`older`: say that the app is older than what this server asks). Likewise for a required service (§ 5.12,
 * `asks.servicesPlan()`).
 */
export class NotAgreed extends LanternError {
  override name = "NotAgreed";
  readonly why: "older" | "refused";

  constructor(why: "older" | "refused") {
    super(
      why === "older"
        ? "this server requires a choice that this version does not know: update the app"
        : "this server requires choices that its user has not agreed to: ask before pairing",
    );
    this.why = why;
  }
}
/** 404. */
export class NotFound extends ProblemError {
  override name = "NotFound";
}
/** 409. */
export class Conflict extends ProblemError {
  override name = "Conflict";
}
/** 410: an expired cursor or `since` token (read the list again from its start), a pairing, a file id. */
export class Gone extends ProblemError {
  override name = "Gone";
}
/** 412 `precondition_failed`: a sync write whose If-Match is not the collection's (SPEC.md § 20.4): read it again. */
export class PreconditionFailed extends ProblemError {
  override name = "PreconditionFailed";
}
/** 413. */
export class TooLarge extends ProblemError {
  override name = "TooLarge";
}
/** 422: `unsupported_schema` or `digest_mismatch`. */
export class Unprocessable extends ProblemError {
  override name = "Unprocessable";
}
/** 429: wait `retryAfter` seconds. */
export class SlowDown extends ProblemError {
  override name = "SlowDown";
}
/** 500, or another 5xx: the server failed; try again later. */
export class ServerError extends ProblemError {
  override name = "ServerError";
}
/** 503: scanning, say; `retryAfter` says when to come back. See InMaintenance and Queued. */
export class Unavailable extends ServerError {
  override name = "Unavailable";
}
/**
 * 503 `maintenance` (SPEC.md § 4.4): what was asked waits for the end of the server's `maintenance`. It is no failure,
 * and not shown as one: keep the token, the pinned key, the queue and the library kept (L-4.4-15). `retryAfter` is in
 * how many seconds the client asks again. A client that knows of a maintenance throws it without asking the server
 * (L-4.4-16).
 */
export class InMaintenance extends ProblemError {
  override name = "InMaintenance";
  readonly maintenance: Maintenance;
  override readonly retryAfter: number;

  constructor(status: number, problem?: Problem, headers?: Headers) {
    super(status, problem, headers);
    const date = Date.parse(this.headers.get("Date") ?? "");
    let said = understood(problem?.maintenance, Number.isNaN(date) ? new Date() : new Date(date));
    if (!said?.active) {
      // The code alone: one under way, and Retry-After.
      const after = seconds(this.headers.get("Retry-After")) ?? 0;
      said = { active: true, open: [], retry: after >= 1 && after <= RETRY_LIMIT ? after : RETRY };
    }
    this.maintenance = said;
    this.retryAfter = said.retry ?? RETRY;
  }
}
/**
 * 503 `queued` (SPEC.md § 25): a file waits for its turn, and `place` says where this device stands. It is no failure
 * (L-25.5-1): a client with an `onQueue` waits by itself, and throws it only when that says to stop (`left`); what is
 * already there is kept, and the next call goes on from it.
 */
export class Queued extends ProblemError {
  override name = "Queued";
  readonly place: QueuePlace;
  override readonly retryAfter: number;
  /** The app chose not to wait. */
  readonly left: boolean;

  constructor(status: number, problem?: Problem, headers?: Headers, left = false) {
    super(status, problem, headers);
    this.place = readQueued(problem?.queue, seconds(this.headers.get("Retry-After")));
    this.retryAfter = this.place.retry ?? QUEUE_RETRY;
    this.left = left;
  }
}

type ProblemClass = new (status: number, problem?: Problem, headers?: Headers) => ProblemError;

const BY_STATUS: Readonly<Record<number, ProblemClass>> = {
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
};

const SIGNATURE_ERRORS: Readonly<Record<string, ProblemClass>> = {
  signature_required: SignatureRequired,
  signature_invalid: SignatureInvalid,
  signature_expired: SignatureExpired,
  signature_replayed: SignatureReplayed,
};

/**
 * A document of a newer `schema` than this library reads: by SPEC.md § 3.2 it
 * is absent (the feature is unavailable), not an error of the server.
 */
export class NewerSchema extends LanternError {
  override name = "NewerSchema";
  readonly what: string;
  readonly schema: number;

  constructor(what: string, schema: number) {
    super(`${what}: schema ${schema}, newer than this library reads: treated as absent`);
    this.what = what;
    this.schema = schema;
  }
}

/**
 * A download that is not what its document says: its SHA-256 or its size
 * (SPEC.md § 6.6), or a `Repr-Digest` that contradicts the document. Nothing of it may be installed.
 */
export class IntegrityError extends LanternError {
  override name = "IntegrityError";
}

/** The connection failed, or the server's certificate was refused. */
export class TransportError extends LanternError {
  override name = "TransportError";
}

/**
 * The server's key is not the one pinned at pairing (SPEC.md § 5.3): an alarm,
 * not an error to retry. Nothing was sent over the connection. `seen` and
 * `pinned` are the two fingerprints (SHA-256, hex), to show the user.
 */
export class PinMismatch extends TransportError {
  override name = "PinMismatch";
  readonly seen: string;
  readonly pinned: string;

  constructor(seen: string, pinned: string, where = "") {
    super(`${where ? `${where}: ` : ""}the server's key changed: ${short(seen)}, pinned ${short(pinned)}`);
    this.seen = seen;
    this.pinned = pinned;
  }
}

/**
 * A peer whose connection a client does not trust (SPEC.md § 19.6): its state asks and its user refused, or there was
 * no one to ask (L-19.6-5), or the transport cannot read the certificate it presents. Nothing was sent to the peer.
 */
export class PeerRefused extends TransportError {
  override name = "PeerRefused";
  readonly state: string;

  constructor(state: string, message: string, options?: ErrorOptions) {
    super(message, options);
    this.state = state;
  }
}

/**
 * An app whose `min_system` (SPEC.md § 6.1) is above the device's system version, and that was not downloaded:
 * its version is exact (the package states it) and nothing said to go on, or the user stopped it (L-6.1-9).
 */
export class SystemTooOld extends LanternError {
  override name = "SystemTooOld";
  /** What was said, with both versions: `system 18.1.0 or later; this device has 17.0.2`. */
  readonly says: string;

  constructor(says: string) {
    super(says);
    this.says = says;
  }
}

/** Plain HTTP to an address that is not a loopback one (SPEC.md § 2). */
export class InsecureTransport extends TransportError {
  override name = "InsecureTransport";
}

/** An answer the protocol does not allow here: a redirect, an unexpected status or content type. */
export class UnexpectedResponse extends LanternError {
  override name = "UnexpectedResponse";
  readonly status: number | undefined;

  constructor(message: string, status?: number) {
    super(message);
    this.status = status;
  }
}

function seconds(value: string | null): number | undefined {
  const v = value?.trim();
  return v && /^\d{1,10}$/.test(v) ? Number(v) : undefined;
}

/**
 * The error for an answer: its class by status, its problem document when the
 * body is one (an unreadable body still gives the status).
 */
export function problemError(status: number, body: Uint8Array, headers?: Headers): ProblemError {
  let problem: Problem | undefined;
  try {
    problem = readProblem(loadJson(body, { limit: 1 << 16, where: "problem" }), "problem");
  } catch (e) {
    if (!(e instanceof DocumentError)) throw e;
    problem = undefined;
  }
  let cls: ProblemClass = BY_STATUS[status] ?? (status >= 500 ? ServerError : ProblemError);
  if (cls === Forbidden && problem?.code === "account_frozen") cls = AccountFrozen;
  if (cls === Forbidden && problem?.code === "agreement_required") cls = AgreementRequired;
  if (cls === Unauthorized && problem?.code !== undefined) cls = SIGNATURE_ERRORS[problem.code] ?? cls;
  if (cls === Unavailable && problem?.code === "maintenance") cls = InMaintenance;
  if (cls === Unavailable && problem?.code === "queued") cls = Queued;
  return new cls(status, problem, headers);
}
