// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The client's side of SPEC.md § 5.2 to § 5.5: a pairing under way, the
/// checks a client makes on a pairing code before it shows anything, and what
/// an invitation's link carries.
library;

import 'asks.dart';
import 'error.dart';
import 'generated/models.dart';
import 'http.dart';
import 'limits.dart';
import 'signatures.dart';
import 'spki.dart';

/// The device key an app made for one server, which it keeps after the token is
/// gone and sends again when it pairs with that server again, so that a
/// suspension is not lifted by pairing again (SPEC.md § 5.4, § 5.11).
/// [Client.reusableKey] says whether it serves the server a client talks to.
/// Erasing the app's data erases it.
final class KeptKey {
  /// The server's `uid`, from its handshake.
  final String uid;

  /// The address of the server it was made for.
  final String url;

  /// Its secret seed, in base64 ([SigningKey.seedBase64]).
  final String seed;

  /// The fingerprint (hex) of the key of that server the app saw or pinned.
  final String? spki;

  /// A kept key.
  const KeptKey({
    required this.uid,
    required this.url,
    required this.seed,
    this.spki,
  });

  /// Whether the server of [uid], reached at [url] over the TLS key [spki], is
  /// the one this key was made for: the same `uid`, then the same origin or the
  /// same key (L-5.4-17, L-5.4-18).
  bool serves(String uid, String url, [String? spki]) {
    if (uid != this.uid) {
      return false;
    }
    final kept = this.spki;
    if (kept != null &&
        spki != null &&
        kept.toLowerCase() == spki.toLowerCase()) {
      return true;
    }
    return _sameOrigin(this.url, url);
  }
}

/// A pairing under way (SPEC.md § 5.2). Show [code], [verify] and the
/// [fingerprint] (the short one of the key of the server the client talks to:
/// the user compares it with the one the server's page shows), [verify] as a QR
/// code the client draws. Then poll ([Client.pollPairing]).
///
/// While it waits, [progress] is what to show under the code (L-5.2-21): the
/// state in words, and the seconds left, counted on the caller's clock from
/// the last `expires` the server gave, never from a date. At the end, stop
/// polling, say which end it was, and offer a new code: ask for none without
/// that press (Annex B.27).
final class Pairing {
  /// The server's document.
  final PairingCode document;

  /// The device key the pairing asks to bind, when it does.
  final SigningKey? key;

  /// The fingerprint of the server's TLS key as this client saw it (hex), when
  /// the transport could tell.
  final String? spki;

  /// The poll address, absolute.
  final String pollUrl;

  /// When it started, on the caller's clock (seconds).
  final double started;

  /// Where it stands, as the last poll said: one of [pairingStates].
  String state = 'waiting';

  /// The seconds left when the server last said, and when that was read, on
  /// the caller's clock; `null` before, and with an older server.
  (double, int)? _said;

  /// A pairing.
  Pairing({
    required this.document,
    required this.key,
    required this.spki,
    required this.pollUrl,
    required this.started,
  });

  /// The code to show.
  String get code => document.code;

  /// The address the user opens to approve.
  String get verify => document.verify;

  /// The QR code's text: `verify` with the code in its query.
  String get verifyComplete => document.verifyComplete.isEmpty
      ? document.verify
      : document.verifyComplete;

  /// The short fingerprint of the server's key, as this client sees it.
  String? get fingerprint {
    final seen = spki;
    return seen == null ? null : shortFingerprint(seen);
  }

  /// When the code expires, on the caller's clock (seconds): from the
  /// server's last `expires`, or from the code's own.
  double get deadline => switch (_said) {
    (final at, final seconds) => at + seconds,
    null => started + document.expires,
  };

  /// Whether the code expired at [now] (seconds on the caller's clock).
  bool expired(double now) => now >= deadline;

  /// The seconds left to the code at [now] (seconds on the caller's clock),
  /// by this device's own count; 0 once there is none.
  double left(double now) => now >= deadline ? 0 : deadline - now;

  /// What to show at [now] (seconds on the caller's clock): the state and the
  /// whole seconds left; `expired` once the count is over, whatever the server
  /// last said.
  PairingProgress progress(double now) => state != 'waiting' && state != 'seen'
      ? PairingProgress(state)
      : pairingState(202, {'state': state}, left(now).ceil());

  /// Takes a poll's answer at [now] (seconds on the caller's clock), its
  /// [status] and its body ([doc], `null` without one): the state, and the
  /// server's `expires` when it gave one that can be (L-5.2-19, L-5.2-20).
  /// Gives what to show. [Client.pollPairing] calls it.
  PairingProgress read(double now, int status, [Object? doc]) {
    final counted = left(now).ceil();
    final found = pairingState(status, doc, counted);
    final seconds = found.left;
    if (seconds != null && seconds != counted) {
      _said = (now, seconds);
    }
    state = found.state;
    return found;
  }
}

/// The checks a client makes on a pairing code before it shows anything
/// (SPEC.md § 5.2): `verify` an address it may open (HTTPS, or HTTP on
/// loopback); `verify_complete` on verify's origin with the code in its
/// query; the poll address on the server's origin ([root]).
///
/// Throws a [DocumentException] when one fails.
void checkPairingCode(PairingCode doc, String root) {
  const where = 'pairing code';
  bool allowed(String url) {
    try {
      return plainHttpAllowed(url);
    } on DocumentException {
      return false;
    }
  }

  if (!allowed(doc.verify)) {
    throw DocumentException(
      'verify "${clip(doc.verify, 100)}" is not an HTTPS address',
      where,
    );
  }
  if (doc.verifyComplete.isNotEmpty) {
    final typed = _symbols(doc.code);
    var query = '';
    try {
      query = _symbols(Uri.parse(doc.verifyComplete).query);
    } on FormatException {
      query = '';
    }
    if (!_sameOrigin(doc.verifyComplete, doc.verify) ||
        !query.contains(typed)) {
      throw const DocumentException(
        'verify_complete is not verify\'s address with the code in it',
        where,
      );
    }
  }
  final absolute = doc.poll.contains('://') || doc.poll.startsWith('//');
  if (absolute && !_sameOrigin(doc.poll, root)) {
    throw const DocumentException(
      'the poll address is not on the server\'s origin',
      where,
    );
  }
  if (doc.expires < 1 ||
      doc.expires > 600 ||
      doc.interval < 1 ||
      doc.interval > 60) {
    throw const DocumentException(
      'expires is 1 to 600 seconds, interval 1 to 60',
      where,
    );
  }
}

bool _sameOrigin(String a, String b) {
  try {
    return originOf(a) == originOf(b);
  } on DocumentException {
    return false;
  }
}

String _symbols(String text) => text
    .toUpperCase()
    .split('')
    .where((c) => RegExp('^[A-Z0-9]\$').hasMatch(c))
    .join();

/// What an invitation's link carries (SPEC.md § 5.5): the server's origin, the
/// invitation's code, and the fingerprint of its key (SHA-256 hex) when no CA
/// vouches for its certificate: a client pins that one, without asking the
/// user.
final class InvitationLink {
  /// The server's address, `scheme://host[:port]/`.
  final String url;

  /// The invitation's code, upper case.
  final String code;

  /// The key's SHA-256, hex, when the link carries it.
  final String? spki;

  /// An invitation's link.
  const InvitationLink(this.url, this.code, this.spki);
}

/// Reads an invitation's link.
///
/// Throws a [DocumentException] when it is not one.
InvitationLink invitationLink(String link) {
  const where = 'invitation link';
  DocumentException bad(String message) => DocumentException(message, where);
  final Uri parsed;
  try {
    parsed = Uri.parse(link);
  } on FormatException {
    throw bad('an invitation\'s link is an HTTPS address');
  }
  bool allowed;
  try {
    allowed = plainHttpAllowed(link);
  } on DocumentException {
    allowed = false;
  }
  if (!allowed) {
    throw bad('an invitation\'s link is an HTTPS address');
  }
  List<String> values(String name) => [
    for (final entry in _pairs(parsed.query))
      if (entry.$1 == name) entry.$2,
  ];
  final codes = values('invitation');
  final spkis = values('spki');
  if (codes.length != 1 || spkis.length > 1) {
    throw bad('an invitation\'s link carries one invitation code');
  }
  final code = codes.first.trim().toUpperCase();
  final count = code.replaceAll('-', '').runes.length;
  if (count < 16 || count > 32) {
    throw bad('an invitation\'s code is 16 to 32 symbols');
  }
  final spki = spkis.isEmpty ? null : spkis.first.toLowerCase();
  if (spki != null && !isSha256Hex(spki)) {
    throw bad('spki is the server key\'s SHA-256, hex');
  }
  if (parsed.host.isEmpty) {
    throw bad('no host');
  }
  final host = parsed.host.contains(':') ? '[${parsed.host}]' : parsed.host;
  final port = parsed.hasPort ? ':${parsed.port}' : '';
  return InvitationLink(
    '${parsed.scheme.toLowerCase()}://$host$port/',
    code,
    spki,
  );
}

/// The `name=value` pairs of a query, decoded.
List<(String, String)> _pairs(String query) {
  if (query.isEmpty) {
    return const [];
  }
  final out = <(String, String)>[];
  for (final part in query.split('&')) {
    if (part.isEmpty) {
      continue;
    }
    final at = part.indexOf('=');
    try {
      out.add((
        Uri.decodeQueryComponent(at < 0 ? part : part.substring(0, at)),
        at < 0 ? '' : Uri.decodeQueryComponent(part.substring(at + 1)),
      ));
    } on FormatException {
      continue;
    }
  }
  return out;
}
