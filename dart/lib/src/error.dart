// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The errors of the library.
///
/// A value or a document the library refuses is a [DocumentException]; a
/// certificate whose key it cannot find is a [CertificateException]. Nothing
/// the library reads from outside throws anything else.
library;

import 'spki.dart' show shortFingerprint;

/// What went wrong, whatever the library was doing. Every error the library
/// throws on purpose is one of its subclasses.
abstract class LanternException implements Exception {
  /// A library error.
  const LanternException();

  /// What happened, for people.
  String get message;

  @override
  String toString() => message;
}

/// A value or a document that is not what the specification allows.
final class DocumentException extends LanternException {
  /// What is wrong with it.
  @override
  final String message;

  /// Where, as the name of the field (empty when it is the value itself).
  final String field;

  /// A document error at [field].
  const DocumentException(this.message, [this.field = '']);

  @override
  String toString() => field.isEmpty ? message : '$field: $message';
}

/// A certificate whose key could not be found.
final class CertificateException extends LanternException {
  @override
  final String message;

  /// A certificate error.
  const CertificateException(this.message);

  @override
  String toString() => 'certificate: $message';
}

/// A document of a newer `schema` than this library reads: by SPEC.md § 3.2 it
/// is absent (the feature is unavailable), not an error of the server.
final class NewerSchemaException extends LanternException {
  /// What was read.
  final String what;

  /// Its `schema`.
  final int schema;

  /// A newer schema of [what].
  const NewerSchemaException(this.what, this.schema);

  @override
  String get message =>
      '$what: schema $schema, newer than this library reads: treated as absent';
}

/// A download that is not what its document says (its SHA-256 or its size, or
/// a `Repr-Digest` that contradicts the document): nothing of it may be installed.
final class IntegrityException extends LanternException {
  @override
  final String message;

  /// An integrity error.
  const IntegrityException(this.message);

  @override
  String toString() => 'integrity: $message';
}

/// An encrypted backup a reader must refuse (SPEC.md § 9.4, L-9.4-1): of
/// another key, a header or a chunk that does not open, a last chunk not marked
/// last, or bytes after it. Restore nothing of it.
final class RefusedBackupException extends LanternException {
  @override
  final String message;

  /// A refused backup.
  const RefusedBackupException(this.message);

  @override
  String toString() => 'refused backup: $message';
}

/// A homebrew a client must not install (SPEC.md § 8.2 to § 8.4, Annex A): a
/// path that breaks the rules or lies outside every root of the platform, a
/// manifest that is not the one it names, a package the platform has no place
/// for. Install nothing of it.
final class RefusedHomebrewException extends LanternException {
  @override
  final String message;

  /// A refused homebrew.
  const RefusedHomebrewException(this.message);

  @override
  String toString() => 'refused homebrew: $message';
}

/// The connection failed, or the server's certificate was refused.
final class TransportException extends LanternException {
  @override
  final String message;

  /// A transport error.
  const TransportException(this.message);

  @override
  String toString() => 'transport: $message';
}

/// The server's key is not the one pinned at pairing (SPEC.md § 5.3): an alarm,
/// not an error to retry.
final class PinMismatchException extends LanternException {
  /// The key seen (SHA-256, hex).
  final String seen;

  /// The key pinned (SHA-256, hex).
  final String pinned;

  /// A key that is not the pinned one.
  const PinMismatchException(this.seen, this.pinned);

  @override
  String get message =>
      "the server's key changed: ${shortFingerprint(seen) ?? ''}, pinned ${shortFingerprint(pinned) ?? ''}";
}

/// Plain HTTP to an address that is not a loopback one (SPEC.md § 2).
final class InsecureTransportException extends LanternException {
  @override
  final String message;

  /// An insecure transport.
  const InsecureTransportException(this.message);

  @override
  String toString() => 'insecure transport: $message';
}

/// An app whose `min_system` (SPEC.md § 6.1) is above the device's system
/// version, and that was not downloaded: its version is exact (the package
/// states it) and nothing said to go on, or the user stopped it (L-6.1-9).
final class SystemTooOldException extends LanternException {
  /// What was said, with both versions: `system 18.1.0 or later; this device
  /// has 17.0.2`.
  @override
  final String message;

  /// A system too old.
  const SystemTooOldException(this.message);
}

/// An answer the protocol does not allow here: a redirect, an unexpected status
/// or content type.
final class UnexpectedResponseException extends LanternException {
  @override
  final String message;

  /// The status, when there was one.
  final int? status;

  /// An unexpected answer.
  const UnexpectedResponseException(this.message, [this.status]);
}

/// Sync (SPEC.md § 20.1) or telemetry (§ 5.10) without its user's consent:
/// nothing of it is read, written or sent, and the application asks first.
/// Agreeing to one collection, section or use does not cover another
/// (L-20.1-2).
final class ConsentRequiredException extends LanternException {
  @override
  final String message;

  /// Sync or telemetry without consent.
  const ConsentRequiredException(this.message);

  @override
  String toString() => "without the user's consent: $message";
}

/// No code was asked for, and nothing was sent (L-5.10-70, L-5.10-71): the
/// server requires choices that its user did not agree to ([why] is `refused`:
/// ask them first, `pairingPlan`), or one that this version does not know
/// (`older`: say that the app is older than what this server asks). The same
/// for a required service (§ 5.12, `servicesPlan`).
final class NotAgreedException extends LanternException {
  /// `refused` or `older`.
  final String why;

  /// A pairing that was not asked for.
  const NotAgreedException(this.why);

  @override
  String get message => why == 'older'
      ? 'this server requires a choice that this version does not know: '
            'update the app'
      : 'this server requires choices or services that its user has not agreed '
            'to: ask before pairing';
}

/// The generation a client kept is no longer the server's (SPEC.md § 20.3,
/// L-20.3-2): the user's sync data was deleted. The client dropped its copy of
/// the state and turned sync off: ask the user again before it syncs.
final class GenerationChangedException extends LanternException {
  /// The generation kept.
  final String kept;

  /// The server's now.
  final String now;

  /// A generation that changed.
  const GenerationChangedException(this.kept, this.now);

  @override
  String get message =>
      'the sync data was deleted on the server (generation $kept is now $now): '
      'sync is off until asked again';
}
