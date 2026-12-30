// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A server's problem+json answers (SPEC.md § 12), by status.
///
/// A server's answer becomes the [ProblemKind] of its status (`notFound` for
/// 404, `gone` for 410…), whatever its `code`: a code this library does not
/// know is read by its status alone, as SPEC.md § 12 asks. `code` is then
/// `null`; `problem` keeps the document as the server sent it.
library;

import 'dart:typed_data';

import 'error.dart';
import 'generated/models.dart'
    show Asks, Maintenance, Problem, QueuePlace, errorCodes;
import 'http.dart' show parseHttpDate;
import 'limits.dart';
import 'maintenance.dart';
import 'queue.dart' show readQueued;
import 'transfers.dart' show Pace;

const int _detailLimit = 512;
const int _problemLimit = 1 << 16;

/// The kind of an error answer: its status, and for a 401 or a 403 its code.
enum ProblemKind {
  /// 400, 405 and 416.
  badRequest,

  /// 401: no token where one is needed, or one the server does not take.
  unauthorized,

  /// 401 `signature_required`: the token is bound to a key, or the server takes only bound tokens.
  signatureRequired,

  /// 401 `signature_invalid`: not the token's key, or not the form of SPEC.md § 5.4.
  signatureInvalid,

  /// 401 `signature_expired`: `created` was outside the server's window.
  signatureExpired,

  /// 401 `signature_replayed`: a nonce the server saw.
  signatureReplayed,

  /// 403: a scope missing.
  forbidden,

  /// 403 `account_frozen`: the account may do nothing for now.
  accountFrozen,

  /// 403 `agreement_required` (SPEC.md § 5.10): a pairing without what the
  /// server requires, or a device that no longer meets it;
  /// [ProblemException.asks] is what the server asks for. An app that gets it
  /// calls nothing of that server but the handshake, the account's routes
  /// (§ 5.8) and telemetry, says which choice the server requires and where to
  /// agree again, and does not ask by itself (L-5.10-80).
  agreementRequired,

  /// 404.
  notFound,

  /// 409.
  conflict,

  /// 410: an expired cursor or `since` token, a pairing, a file id.
  gone,

  /// 412: a sync write whose `If-Match` is not the collection's (SPEC.md § 20.4).
  preconditionFailed,

  /// 413.
  tooLarge,

  /// 422: `unsupported_schema` or `digest_mismatch`.
  unprocessable,

  /// 429: wait `retry_after` seconds.
  slowDown,

  /// 500, or another 5xx.
  serverError,

  /// 503: scanning; `retry_after` says when to come back.
  unavailable,

  /// 503 `maintenance` (SPEC.md § 4.4): what was asked waits for the end of the
  /// server's [ProblemException.maintenance]. It is no failure, and not shown as
  /// one: keep the token, the pinned key, the queue and the library kept
  /// (L-4.4-15).
  inMaintenance,

  /// 503 `queued` (SPEC.md § 25): the file waits for its turn, and
  /// [ProblemException.queue] says where this device stands. It is no failure
  /// (L-25.5-1): a client with a `ClientOptions.onQueue` waits by itself, and
  /// throws it only when that says to stop; what is already there is kept, and
  /// the next call goes on from it.
  queued,

  /// Any other status.
  other;

  /// Whether this is one of the signature refusals of SPEC.md § 5.4.
  bool get isSignature =>
      this == signatureRequired ||
      this == signatureInvalid ||
      this == signatureExpired ||
      this == signatureReplayed;
}

/// A server's error answer (SPEC.md § 12).
final class ProblemException extends LanternException {
  /// The HTTP status.
  final int status;

  /// Its kind.
  final ProblemKind kind;

  /// The problem document, when the body was one.
  final Problem? problem;

  /// The `code`, when this library knows it (otherwise act on the status).
  final String? code;

  /// `detail` for people: bounded, without control characters.
  final String? detail;

  /// `Retry-After`, in seconds, when the server said.
  final int? retryAfter;

  /// `Lantern-Pace`, when the server said what slows it (SPEC.md § 6.7).
  final Pace? pace;

  /// The server's maintenance, always there for [ProblemKind.inMaintenance], as
  /// [retryAfter] is: in how many seconds the client asks again. A client that
  /// knows of a maintenance throws it without asking the server (L-4.4-16).
  final Maintenance? maintenance;

  /// Where this device stands in the line for files, always there for
  /// [ProblemKind.queued]: it waits.
  final QueuePlace? queue;

  /// An error answer.
  const ProblemException({
    required this.status,
    required this.kind,
    this.problem,
    this.code,
    this.detail,
    this.retryAfter,
    this.pace,
    this.maintenance,
    this.queue,
  });

  /// What the server asks for, as its handshake gives it, with
  /// [ProblemKind.agreementRequired] (`readAsks` reads it); `null` when the
  /// answer had none.
  Asks? get asks => problem?.asks;

  @override
  String get message {
    final head = '$status ${code ?? 'error'}';
    return detail == null ? head : '$head: $detail';
  }
}

int? _seconds(String? value) {
  final text = value?.trim();
  if (text == null ||
      text.isEmpty ||
      text.length > 10 ||
      !text.codeUnits.every((c) => c >= 0x30 && c <= 0x39)) {
    return null;
  }
  return int.tryParse(text);
}

ProblemKind _kindOf(int status, String? code) => switch ((status, code)) {
  (401, 'signature_required') => ProblemKind.signatureRequired,
  (401, 'signature_invalid') => ProblemKind.signatureInvalid,
  (401, 'signature_expired') => ProblemKind.signatureExpired,
  (401, 'signature_replayed') => ProblemKind.signatureReplayed,
  (401, _) => ProblemKind.unauthorized,
  (403, 'account_frozen') => ProblemKind.accountFrozen,
  (403, 'agreement_required') => ProblemKind.agreementRequired,
  (403, _) => ProblemKind.forbidden,
  (400 || 405 || 416, _) => ProblemKind.badRequest,
  (404, _) => ProblemKind.notFound,
  (409, _) => ProblemKind.conflict,
  (410, _) => ProblemKind.gone,
  (412, _) => ProblemKind.preconditionFailed,
  (413, _) => ProblemKind.tooLarge,
  (422, _) => ProblemKind.unprocessable,
  (429, _) => ProblemKind.slowDown,
  (503, _) => ProblemKind.unavailable,
  (>= 500 && <= 599, _) => ProblemKind.serverError,
  _ => ProblemKind.other,
};

String? _detailOf(Problem? problem) {
  final text = problem?.detail ?? problem?.title;
  return text == null || text.isEmpty ? null : printable(text, _detailLimit);
}

/// The error of the maintenance [said], one under way as `readMaintenance` gave
/// it.
ProblemException maintenanceError(Problem problem, Maintenance said) =>
    ProblemException(
      status: 503,
      kind: ProblemKind.inMaintenance,
      problem: problem,
      code: 'maintenance',
      detail: _detailOf(problem),
      retryAfter: said.retry,
      maintenance: said,
    );

/// The error of a file that waits at [place], as `readQueued` gave it.
ProblemException queuedError(
  Problem problem,
  QueuePlace place, [
  String? pace,
]) => ProblemException(
  status: 503,
  kind: ProblemKind.queued,
  problem: problem,
  code: 'queued',
  detail: _detailOf(problem),
  retryAfter: place.retry,
  pace: Pace.parse(pace),
  queue: place,
);

/// The error for an answer: its kind by status, its problem document when the
/// body is one (an unreadable body still gives the status). [retryAfter] is
/// the value of the `Retry-After` header, [pace] that of `Lantern-Pace`, [date]
/// that of `Date`, which the `end` of a maintenance is read by.
ProblemException problemError(
  int status,
  List<int> body, [
  String? retryAfter,
  String? pace,
  String? date,
]) {
  Problem? problem;
  try {
    problem = Problem.fromJson(
      loadJson(Uint8List.fromList(body), _problemLimit, 'problem'),
      'problem',
    );
  } on LanternException {
    problem = null;
  } on FormatException {
    problem = null;
  }
  final rawCode = problem?.code;
  final code = rawCode != null && errorCodes.contains(rawCode) ? rawCode : null;
  if (status == 503 && problem != null && code == 'maintenance') {
    final now =
        (date == null ? null : parseHttpDate(date)) ??
        DateTime.now().millisecondsSinceEpoch / 1000;
    final said = readMaintenance(problem.maintenance, now);
    return maintenanceError(
      problem,
      said != null && said.active
          ? said
          // The code alone: one under way, and Retry-After
          : readMaintenance(
              Maintenance(active: true, retry: _seconds(retryAfter)),
              now,
            )!,
    );
  }
  if (status == 503 && problem != null && code == 'queued') {
    final place = readQueued(problem.queue, _seconds(retryAfter));
    return queuedError(problem, place, pace);
  }
  return ProblemException(
    status: status,
    kind: _kindOf(status, rawCode),
    problem: problem,
    code: code,
    detail: _detailOf(problem),
    retryAfter: _seconds(retryAfter),
    pace: Pace.parse(pace),
  );
}
