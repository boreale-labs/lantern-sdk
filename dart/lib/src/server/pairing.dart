// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The most pairings that wait at once.
const int _pendingLimit = 1000;

/// The symbols of a pairing code.
const int _codeSymbols = 8;

/// A device that waits for approval (SPEC.md § 5.2).
final class PendingPairing {
  /// The pairing's id (`pr_…`), which an approval names.
  final String id;

  /// The code the device shows, as it shows it (`ABCD-EFGH`).
  final String code;

  /// The device's name.
  final String device;

  /// The scopes it asks for.
  final List<String> scopes;

  /// The short fingerprint of the key the device sent, for a person to compare
  /// with the one it shows (SPEC.md § 5.4), or `null` without a key.
  final String? keyFingerprint;

  /// When it asked, Unix seconds.
  final int created;

  /// When the code ends, Unix seconds.
  final int expires;

  /// What the device says of its client (SPEC.md § 5.2), or `null`.
  final ClientApp? app;

  /// The choices the server requires that the device's user agreed to
  /// (SPEC.md § 5.10): an approval page shows them to whoever approves.
  final List<String> agreed;

  /// The required services that the device's user agreed to (SPEC.md § 5.12):
  /// an approval page shows them to whoever approves.
  final List<String> agreedServices;

  /// Whether someone gave its code on the server's side, and decides: the
  /// state `seen` of its polls (L-5.2-19).
  final bool seen;

  /// A pending pairing.
  const PendingPairing({
    required this.id,
    required this.code,
    required this.device,
    required this.scopes,
    this.keyFingerprint,
    required this.created,
    required this.expires,
    this.app,
    this.agreed = const <String>[],
    this.agreedServices = const <String>[],
    this.seen = false,
  });
}

sealed class _Phase {
  const _Phase();
}

final class _Waiting extends _Phase {
  const _Waiting();
}

final class _Approved extends _Phase {
  final String account;
  final String token;
  final List<String> granted;
  final RatingCap? ratingCap;

  /// The token is kept: a poll answers once it is.
  final Future<void> stored;
  const _Approved(
    this.account,
    this.token,
    this.granted,
    this.ratingCap,
    this.stored,
  );
}

final class _Refused extends _Phase {
  const _Refused();
}

final class _Entry {
  final String id;
  final String code;
  final String device;
  final List<String> scopes;
  final Uint8List? key;
  final ClientApp? app;
  final List<String> agreed;
  final List<String> agreedServices;
  bool seen = false;
  _Phase phase;
  final int created;
  final int until;
  int? polled;

  _Entry({
    required this.id,
    required this.code,
    required this.device,
    required this.scopes,
    required this.key,
    required this.app,
    required this.agreed,
    required this.agreedServices,
    required this.phase,
    required this.created,
    required this.until,
  });

  PendingPairing view() => PendingPairing(
    id: id,
    code: _shown(code),
    device: device,
    scopes: scopes,
    keyFingerprint: key == null ? null : shortKeyFingerprint(key!),
    created: created,
    expires: until,
    app: app,
    agreed: agreed,
    agreedServices: agreedServices,
    seen: seen,
  );
}

/// Counts what an address does in a window of time (SPEC.md § 5.2).
final class _Limiter {
  final int count;
  final int window;
  final Map<String?, List<int>> _events = <String?, List<int>>{};

  _Limiter(this.count, this.window);

  /// How many seconds until [key] may do it again; 0 when it may now.
  int wait(String? key, int now) {
    if (_events.length > 10000) {
      _events.removeWhere((_, times) => now - times.last >= window);
    }
    final times = _events[key];
    if (times == null) {
      return 0;
    }
    while (times.isNotEmpty && now - times.first >= window) {
      times.removeAt(0);
    }
    if (times.length >= count) {
      final left = window - (now - times.first);
      return left < 1 ? 1 : left;
    }
    return 0;
  }

  void record(String? key, int now) =>
      _events.putIfAbsent(key, () => <int>[]).add(now);

  /// Counts one more for [key], or says how long to wait.
  int hit(String? key, int now) {
    final w = wait(key, now);
    if (w == 0) {
      record(key, now);
    }
    return w;
  }
}

final class _Pairings {
  final Map<String, _Entry> entries = <String, _Entry>{};

  /// Poll address: how the pairing ended, and until when that is remembered,
  /// for its 410 (L-5.2-20).
  final Map<String, (String, int)> ended = <String, (String, int)>{};
  final _Limiter rate;
  final _Limiter attempts;
  final int interval;
  final int expires;

  _Pairings(ServerAuth auth)
    : rate = _Limiter(auth.pairRate.$1, auth.pairRate.$2),
      attempts = _Limiter(auth.pairAttempts.$1, auth.pairAttempts.$2),
      interval = auth.pairInterval,
      expires = auth.pairExpires;

  void purge(int now) {
    entries.removeWhere((poll, e) {
      if (e.until > now) {
        return false;
      }
      if (e.phase is! _Approved) {
        // a token never collected says nothing
        end(poll, e.phase is _Refused ? 'refused' : 'expired', now);
      }
      return true;
    });
    ended.removeWhere((_, how) => how.$2 <= now);
  }

  /// Remembers for a code's life how a pairing ended; never one that was
  /// collected.
  void end(String poll, String how, int now) {
    if (ended.length < _pendingLimit) {
      ended[poll] = (how, now + expires);
    }
  }

  /// The seconds left to the code of [entry] at [now].
  int left(_Entry entry, int now) => (entry.until - now).clamp(0, expires);
}

final class _Gate {
  final ServerAuth auth;
  final NonceCache nonces;
  final _Pairings pairings;

  /// The tokens whose `lastUsed` is [_minute] already.
  final Set<String> _used = <String>{};
  int _minute = 0;

  /// Whether [minute] is still to be written as the token [hash]'s last use:
  /// once a minute at most.
  bool comes(String hash, int minute) {
    if (_minute != minute) {
      _minute = minute;
      _used.clear();
    }
    return _used.add(hash);
  }

  _Gate(this.auth)
    : nonces = NonceCache(
        keep: 2.0 * auth.skew,
        limit: auth.nonceLimit,
        perKey: auth.nonceLimit ~/ 10,
        perNetwork: auth.nonceNetworkLimit ?? auth.nonceLimit ~/ 4,
      ),
      pairings = _Pairings(auth);
}

/// What [ServerAuth] must be for the server to start.
(String, String)? _validAuth(ServerAuth auth) {
  if (auth.skew < skewRange.$1 || auth.skew > skewRange.$2) {
    return ('auth.skew', '60 to 900 seconds (SPEC.md § 5.4)');
  }
  if (auth.pairInterval < 1 || auth.pairInterval > 60) {
    return ('auth.pair_interval', '1 to 60 seconds (SPEC.md § 5.2)');
  }
  if (auth.pairExpires < 1 || auth.pairExpires > 600) {
    return (
      'auth.pair_expires',
      '1 to 600 seconds: a code lives 10 minutes at most (SPEC.md § 5.2)',
    );
  }
  if (!auth.pairPath.startsWith('/') || auth.pairPath.length < 2) {
    return ('auth.pair_path', 'a path such as /pair');
  }
  if (auth.pairRate.$1 < 1 || auth.pairRate.$2 < 1) {
    return ('auth.pair_rate', 'a count and a window above zero');
  }
  if (auth.pairAttempts.$1 < 1 || auth.pairAttempts.$2 < 1) {
    return ('auth.pair_attempts', 'a count and a window above zero');
  }
  if (auth.nonceLimit < 1) {
    return ('auth.nonce_limit', 'at least one nonce');
  }
  if ((auth.nonceNetworkLimit ?? 1) < 1) {
    return ('auth.nonce_network_limit', 'at least one nonce');
  }
  final spki = auth.spki;
  if (spki != null && !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(spki)) {
    return ('auth.spki', 'the 64 hex digits of a SHA-256 (SPEC.md § 5.3)');
  }
  final lifetime = auth.tokenLifetime;
  if (lifetime != null && lifetime < 1) {
    return ('auth.token_lifetime', 'a lifetime above zero');
  }
  return null;
}

/// A code as a person reads it: groups of four.
String _shown(String code) => [
  for (var i = 0; i < code.length; i += 4)
    code.substring(i, i + 4 > code.length ? code.length : i + 4),
].join('-');

/// A code as a person typed it: no space or dash, upper case.
String _typed(String text) =>
    text.replaceAll(RegExp(r'[\s-]'), '').toUpperCase();

Uint8List _random(Entropy entropy, int bytes) {
  final out = Uint8List(bytes);
  entropy(out);
  return out;
}

/// A device's key as the pairing request sends it, or `null` when it is not
/// one SPEC.md § 5.4 accepts.
Uint8List? _deviceKey(Object? value) {
  if (value is! Map<String, Object?> || value['alg'] != 'ed25519') {
    return null;
  }
  final text = value['public_key'];
  if (text is! String || text.length != 44 || !text.endsWith('=')) {
    return null;
  }
  final raw = fromBase64(text);
  if (raw == null || raw.length != 32 || !acceptableDeviceKey(raw)) {
    return null;
  }
  return raw;
}

String _htmlEscape(String text) => text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

/// The address as the limits know it: an IPv4 address that came
/// as an IPv6 one is the IPv4 address, and an IPv6 address is its /64, the
/// network one subscriber holds whole (a caller changes address inside it for
/// free, so a limit on the full address limits nothing).
String? _unmap(String? address) {
  if (address == null) {
    return null;
  }
  var lower = address.toLowerCase();
  final zone = lower.indexOf('%');
  if (zone >= 0) {
    lower = lower.substring(0, zone);
  }
  if (!lower.contains(':')) {
    return address;
  }
  if (lower.startsWith('::ffff:') &&
      RegExp(
        r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$',
      ).hasMatch(lower.substring(7))) {
    return lower.substring(7);
  }
  final groups = _v6Groups(lower);
  if (groups == null) {
    return address;
  }
  return '${groups.take(4).map((g) => g.toRadixString(16)).join(':')}::/64';
}

/// The eight groups of an IPv6 address in text, or `null` when it is not one.
List<int>? _v6Groups(String text) {
  final halves = text.split('::');
  if (halves.length > 2) {
    return null;
  }
  List<int>? parse(String part) {
    if (part.isEmpty) {
      return <int>[];
    }
    final out = <int>[];
    final pieces = part.split(':');
    for (var i = 0; i < pieces.length; i++) {
      final piece = pieces[i];
      if (i == pieces.length - 1 && piece.contains('.')) {
        final octets = piece.split('.');
        if (octets.length != 4) {
          return null;
        }
        final bytes = [for (final o in octets) int.tryParse(o)];
        if (bytes.any((b) => b == null || b < 0 || b > 255)) {
          return null;
        }
        out
          ..add(bytes[0]! << 8 | bytes[1]!)
          ..add(bytes[2]! << 8 | bytes[3]!);
        continue;
      }
      if (!RegExp(r'^[0-9a-f]{1,4}$').hasMatch(piece)) {
        return null;
      }
      out.add(int.parse(piece, radix: 16));
    }
    return out;
  }

  final head = parse(halves[0]);
  if (head == null) {
    return null;
  }
  if (halves.length == 1) {
    return head.length == 8 ? head : null;
  }
  final tail = parse(halves[1]);
  if (tail == null || head.length + tail.length > 7) {
    return null;
  }
  return [...head, ...List.filled(8 - head.length - tail.length, 0), ...tail];
}

/// What only an account has: a public library's anonymous caller is asked for a
/// token there.
const Set<String> _accountsOnly = {
  _anyToken,
  _ownToken,
  'account',
  'messages',
  'app_backups',
  'groups',
  _messagesOrAdmin,
  _accountLibrary,
};

/// Who calls (SPEC.md § 5.1, § 5.4), and what they may do.
mixin _AuthPart on _Core {
  Caller _anonymous(bool public) => Caller(
    state: CallerState.anonymous,
    scopes: public ? const ['library'] : const <String>[],
  );

  Future<Caller> _caller(ServerRequest request, {bool signed = true}) async {
    final header = request.headers['Authorization']?.trim();
    final present = header != null && header.isNotEmpty;
    final gate = _gate;
    if (gate == null) {
      if (!present) {
        return _anonymous(true);
      }
      final space = header.indexOf(' ');
      final scheme = space < 0 ? header : header.substring(0, space);
      final value = space < 0 ? '' : header.substring(space + 1);
      if (scheme.toLowerCase() != 'bearer' || value.trim().isEmpty) {
        throw ServerProblem.unauthorized(
          'This server takes no token: Authorization: Bearer <token> is the '
          'only scheme, and none is needed here.',
        );
      }
      throw ServerProblem.unauthorized(
        'Unknown, revoked or expired token.',
        invalidToken: true,
      );
    }
    if (!present) {
      return _anonymous(gate.auth.public);
    }
    final space = header.indexOf(' ');
    final scheme = space < 0 ? header : header.substring(0, space);
    final token = space < 0 ? '' : header.substring(space + 1).trim();
    if (scheme.toLowerCase() != 'bearer' || token.isEmpty) {
      throw ServerProblem.unauthorized(
        'Send a token from pairing: Authorization: Bearer <token>.',
      );
    }
    final invalid = ServerProblem.unauthorized(
      'Unknown, revoked or expired token.',
      invalidToken: true,
    );
    final unread = maintenance.document();
    if (unread != null && !unread.planned.accounts && unread.said.active) {
      // Never 401: nobody can say what the token is worth (L-4.4-5)
      throw ServerProblem.inMaintenance(
        Maintenance(active: true, retry: unread.said.retry),
      );
    }
    final hash = tokenHash(token);
    final record = await gate.auth.tokens.find(hash);
    if (record == null) {
      throw invalid;
    }
    final expires = record.expires;
    if (expires != null && _now() >= expires) {
      throw invalid;
    }
    final account = await gate.auth.accounts.account(record.account);
    if (account == null) {
      throw invalid;
    }
    final key = record.key;
    if (!signed) {
      // A stream already open: its request was signed when it opened
    } else if (key != null) {
      await _checkSignature(request, key, true);
    } else if (!gate.auth.bearerOnly) {
      throw _signatureProblem(
        'signature_required',
        'This server takes only tokens bound to a device key: pair this '
            'device again, with a key.',
        true,
        request,
        null,
      );
    }
    if (signed) {
      _checkDigest(request, _bodyMax);
      final minute = _now() ~/ 60 * 60;
      if (gate.comes(hash, minute)) {
        await gate.auth.tokens.update(hash, lastUsed: minute); // L-5.8-4
      }
    }
    final suspension = _suspensionOf(account, record);
    return Caller._ofToken(
      key: key,
      state: suspension == null ? CallerState.active : CallerState.frozen,
      suspension: suspension,
      name: account.name,
      scopes: [
        for (final s in record.scopes)
          if (account.scopes.contains(s)) s,
      ],
      ratingCap: stricterCap(record.ratingCap, account.ratingCap),
      deviceId: record.id,
      device: record.device,
      paired: record.created,
    );
  }

  /// Why [record] of [account] is suspended now, the account's before the
  /// device's; `null` when neither is.
  AccessSuspension? _suspensionOf(AccountInfo account, TokenRecord record) {
    final now = _now();
    final AccessSuspension? kept;
    final String of;
    if (account.frozenAt(now)) {
      (kept, of) = (account.suspension, 'account');
    } else if (record.suspendedAt(now)) {
      (kept, of) = (record.suspension, 'device');
    } else {
      return null;
    }
    return AccessSuspension(
      reason: kept?.reason,
      language: kept?.language,
      until: kept?.until,
      messages: kept?.messages ?? true,
      of: of,
    );
  }

  /// Whether a suspended access keeps this: its own messages, unless its
  /// operator closed them (L-5.11-8), and nothing else (L-5.11-9).
  bool _keptOpen(Caller caller, String family) =>
      (family == 'messages' || family == _messagesOrAdmin) &&
      caller.scopes.contains('messages') &&
      (caller.suspension?.messages ?? true);

  /// What a suspended access is answered: the operator's own words when they
  /// wrote some (L-5.11-7), in the language they said, if any.
  ServerProblem _frozenProblem(AccessSuspension? why) {
    final reason = why?.reason;
    return reason == null
        ? ServerProblem(
            403,
            'account_frozen',
            'This account may do nothing for now.',
          )
        : ServerProblem(
            403,
            'account_frozen',
            reason,
            language: why?.language ?? '',
          );
  }

  ServerProblem _signatureProblem(
    String code,
    String detail,
    bool withToken,
    ServerRequest request,
    Uint8List? key,
  ) {
    final problem = ServerProblem(
      401,
      code,
      detail,
      title: switch (code) {
        'signature_required' => 'Signature required',
        'signature_expired' => 'Signature expired',
        'signature_replayed' => 'Signature replayed',
        _ => 'Signature invalid',
      },
    );
    problem.headers
      ..add((
        'WWW-Authenticate',
        withToken
            ? 'Bearer realm="lantern", error="invalid_token"'
            : 'Bearer realm="lantern"',
      ))
      ..add((
        'Accept-Signature',
        acceptSignature(
          withToken: withToken,
          withBody: request.body.isNotEmpty,
          keyId: key == null ? null : keyId(key),
        ),
      ));
    return problem;
  }

  /// Checks a request's signature by [key], in the order of SPEC.md § 5.4.
  Future<void> _checkSignature(
    ServerRequest request,
    Uint8List key,
    bool withToken,
  ) async {
    final gate = _gate;
    if (gate == null) {
      return;
    }
    final host = request.headers['Host'] ?? '';
    final target = request.query.isEmpty
        ? request.path
        : '${request.path}?${request.query}';
    final String uri;
    try {
      uri = receivedUri(request.secure ? 'https' : 'http', host, target);
    } on LanternException {
      throw ServerProblem.badRequest(
        'A signed request names its host: send Host.',
      );
    }
    try {
      await verifyRequest(
        method: request.method,
        uri: uri,
        headers: RequestHeaders(
          authorization: request.headers['Authorization'],
          contentDigest: request.headers['Content-Digest'],
          signatureInput: request.headers['Signature-Input'],
          signature: request.headers['Signature'],
        ),
        publicKey: key,
        withToken: withToken,
        withBody: request.body.isNotEmpty,
        nonces: gate.nonces,
        network: request.remoteShared ? null : _unmap(request.remote),
        skew: gate.auth.skew,
        now: _now().toDouble(),
      );
    } on SignatureRefused catch (refused) {
      throw _signatureProblem(
        refused.code,
        refused.message,
        withToken,
        request,
        key,
      );
    } on NonceCacheFull {
      throw ServerProblem.slowDown(
        1,
        'Too many signed requests are being tracked; try again in a moment.',
      );
    }
  }

  /// Whether [caller] may use [family]'s routes.
  bool _allows(Caller caller, String family) {
    try {
      _allow(caller, family);
      return true;
    } on ServerProblem {
      return false;
    }
  }

  void _allow(Caller caller, String family) {
    if (caller.state == CallerState.anonymous &&
        (caller.scopes.isEmpty || _accountsOnly.contains(family))) {
      throw ServerProblem.unauthorized(
        'This server asks for a token: pair this device first.',
      );
    }
    if (family == _ownToken) {
      return; // a frozen account's device signs out too (L-5.8-7)
    }
    if (caller.state == CallerState.frozen && !_keptOpen(caller, family)) {
      throw _frozenProblem(caller.suspension);
    }
    if (family == _anyToken) {
      return; // whatever its scopes (SPEC.md § 5.8)
    }
    if (family == 'events') {
      // Whoever may read one kind of event (SPEC.md § 18.2)
      if (!caller.scopes.any(_eventScopeSet.contains)) {
        throw ServerProblem(
          403,
          'forbidden',
          'This account may read no event.',
        );
      }
      return;
    }
    if (family == _messagesOrAdmin) {
      if (caller.scopes.contains('admin')) {
        return;
      }
      family = 'messages';
    }
    if (family == _accountLibrary) {
      family = 'library';
    }
    if (!caller.scopes.contains(family)) {
      throw ServerProblem(
        403,
        'forbidden',
        'This account lacks the scope $family.',
      );
    }
  }
}

void _checkDigest(ServerRequest request, int limit) {
  if (request.body.isEmpty || request.body.length > limit) {
    return;
  }
  final header = request.headers['Content-Digest'];
  if (header == null) {
    return;
  }
  final hex = digestSha256(header);
  if (hex != null && hex != sha256Hex(request.body)) {
    throw ServerProblem(
      422,
      'digest_mismatch',
      'The body does not match its Content-Digest.',
    );
  }
}

/// Pairing, the server's side (SPEC.md § 5.2, § 5.3, § 5.4): a code a device
/// shows, a poll address that gives its token once, and the calls an approval
/// makes. The approval itself is the application's: no password goes through
/// the server's routes.
bool _agreedOk(Object? value) =>
    value is List<Object?> &&
    value.length <= 64 &&
    value.toSet().length == value.length &&
    value.every((c) => c is String && _choiceWord.hasMatch(c));

bool _servicesOk(Object? value) =>
    value is List<Object?> && value.length <= 32 && _agreedOk(value);

final RegExp _choiceWord = RegExp(r'^[a-z][a-z0-9_]{0,31}$');

mixin _PairingPart on _AuthPart {
  _Gate _pairingGate() =>
      _gate ?? (throw ServerProblem.notFound('This server does not pair.'));

  /// The pairings that wait, oldest first (the application shows them to
  /// whoever approves).
  List<PendingPairing> pairings() {
    final gate = _gate;
    if (gate == null) {
      return const [];
    }
    gate.pairings.purge(_now());
    return [
      for (final e in gate.pairings.entries.values)
        if (e.phase is _Waiting) e.view(),
    ]..sort((a, b) {
      final c = a.created.compareTo(b.created);
      return c != 0 ? c : a.id.compareTo(b.id);
    });
  }

  /// The waiting pairing a person typed the code of (SPEC.md § 5.2), or `null`.
  /// A wrong code counts against [from], the address that tried: past the limit
  /// this throws a 429 [ServerProblem].
  PendingPairing? pairingByCode(String code, {String? from}) {
    final gate = _pairingGate();
    final now = _now();
    final key = _unmap(from);
    final wanted = _typed(code);
    gate.pairings.purge(now);
    final wait = gate.pairings.attempts.wait(key, now);
    if (wait > 0) {
      throw ServerProblem.slowDown(
        wait,
        'Too many attempts at a code from this address.',
      );
    }
    PendingPairing? found;
    for (final e in gate.pairings.entries.values) {
      if (e.phase is _Waiting &&
          sameBytes(utf8.encode(e.code), utf8.encode(wanted))) {
        found = e.view();
        break;
      }
    }
    if (found == null) {
      gate.pairings.attempts.record(key, now);
    }
    return found;
  }

  /// Says that someone gave the code of the pairing [id] on the server's side,
  /// and decides: its polls say `seen` from now, and nothing of who they are
  /// nor from where (L-5.2-19). Call it where an approval page shows the
  /// pairing to a signed-in user; the server's own page does. Whether one was
  /// waiting.
  bool sawPairing(String id) {
    final gate = _gate;
    if (gate == null) {
      return false;
    }
    gate.pairings.purge(_now());
    for (final e in gate.pairings.entries.values) {
      if (e.id == id && e.phase is _Waiting) {
        e.seen = true;
        return true;
      }
    }
    return false;
  }

  /// The seconds left to the code of the pairing [id], for a server's page to
  /// show the same time as the device; `null` when none waits.
  int? pairingLeft(String id) {
    final gate = _gate;
    if (gate == null) {
      return null;
    }
    final now = _now();
    gate.pairings.purge(now);
    for (final e in gate.pairings.entries.values) {
      if (e.id == id && e.phase is _Waiting) {
        return gate.pairings.left(e, now);
      }
    }
    return null;
  }

  /// Whether [key] is that of a suspended device, signed out or not
  /// (L-5.11-11). A [Tokens] without [Holds] answers from its devices alone.
  Future<bool> _keySuspended(_Gate gate, Uint8List key) async {
    final tokens = gate.auth.tokens;
    if (tokens case final Holds holds) {
      return holds.keySuspended(key);
    }
    for (final (_, record) in await tokens.list()) {
      final bound = record.key;
      if (record.suspendedAt(_now()) &&
          bound != null &&
          sameBytes(bound, key)) {
        return true;
      }
    }
    return false;
  }

  /// Approves the pairing [id] for the account [account] (SPEC.md § 5.2): the
  /// device gets a token at its next poll. [scopes], when given, narrows what
  /// the device asked; the account's own scopes narrow it too. Returns the
  /// scopes granted.
  ///
  /// Throws a [ServerProblem]: 409 `conflict`, and nothing issued, when the
  /// device's key is that of a suspended device (L-5.11-11).
  Future<List<String>> approvePairing(
    String id,
    String account, {
    List<String>? scopes,
    RatingCap? ratingCap,
  }) async {
    final gate = _pairingGate();
    final holder = await gate.auth.accounts.account(account);
    if (holder == null) {
      throw ServerProblem.notFound('No such account.');
    }
    if (holder.frozenAt(_now())) {
      throw ServerProblem(
        403,
        'account_frozen',
        'This account may do nothing for now.',
      );
    }
    gate.pairings.purge(_now());
    _Entry? entry;
    for (final e in gate.pairings.entries.values) {
      if (e.id == id && e.phase is _Waiting) {
        entry = e;
      }
    }
    if (entry == null) {
      throw ServerProblem.notFound('No such pairing is waiting.');
    }
    final bound = entry.key;
    if (bound != null && await _keySuspended(gate, bound)) {
      throw ServerProblem(409, 'conflict', 'This device is suspended.');
    }
    if (entry.phase is! _Waiting) {
      // Decided while the store was asked
      throw ServerProblem.notFound('No such pairing is waiting.');
    }
    final granted = [
      for (final s in entry.scopes)
        if ((scopes == null || scopes.contains(s)) && holder.scopes.contains(s))
          s,
    ];
    if (granted.isEmpty) {
      throw ServerProblem.badRequest(
        'The account holds none of the scopes this device asks for.',
      );
    }
    final (token, deviceId, stored) = _issueToken(
      gate,
      holder.name,
      entry.device,
      granted,
      entry.key,
      ratingCap,
      app: entry.app,
    );
    // The phase changes before anything is awaited: a second approval of the
    // same pairing finds it no longer waiting.
    entry.phase = _Approved(holder.name, token, granted, ratingCap, stored);
    try {
      await stored;
    } on Object catch (error) {
      entry.phase = const _Waiting();
      throw _failed(ServerRequest(method: '', path: ''), error);
    }
    await _signedIn(holder.name, deviceId, entry.device);
    return granted;
  }

  /// A token for a device, its id, and when it is kept.
  (String, String, Future<void>) _issueToken(
    _Gate gate,
    String account,
    String device,
    List<String> granted,
    Uint8List? key,
    RatingCap? ratingCap, {
    String? invitation,
    ClientApp? app,
  }) {
    final now = _now();
    final token = 'et_${toBase64Url(_random(gate.auth.entropy, 32))}';
    final lifetime = gate.auth.tokenLifetime;
    final record = TokenRecord(
      id: 'd_${toHex(_random(gate.auth.entropy, 8))}',
      account: account,
      device: device,
      scopes: granted,
      created: now,
      expires: lifetime == null ? null : now + lifetime,
      key: key,
      ratingCap: ratingCap,
      invitation: invitation,
      app: app,
    );
    final stored = Future<void>.sync(
      () => gate.auth.tokens.insert(tokenHash(token), record),
    );
    // Whoever does not await it must not bring the isolate down
    unawaited(stored.then<void>((_) {}, onError: (Object _) {}));
    return (token, record.id, stored);
  }

  /// Refuses the pairing [id]: the device is told so at its next poll. Whether
  /// one was waiting.
  bool refusePairing(String id) {
    final gate = _gate;
    if (gate == null) {
      return false;
    }
    gate.pairings.purge(_now());
    for (final e in gate.pairings.entries.values) {
      if (e.id == id && e.phase is _Waiting) {
        e.phase = const _Refused();
        return true;
      }
    }
    return false;
  }

  /// `POST <base>/v1/pairing` (SPEC.md § 5.2): a device asks for a code.
  Future<ServerReply> _pairStart(ServerRequest request) async {
    final gate = _pairingGate();
    _query(request);
    final raw = _document(request);
    final device = (raw['device'] is String ? raw['device'] as String : '')
        .trim();
    if (device.isEmpty ||
        utf8.encode(device).length > 512 ||
        device.runes.any((c) => c < 0x20 || (c >= 0x7f && c < 0xa0))) {
      throw ServerProblem.badRequest(
        "device is the device's name, 512 bytes at most, without control "
        'characters.',
      );
    }
    final asked = raw['scopes'];
    if (asked is! List<Object?> || asked.any((s) => s is! String)) {
      throw ServerProblem.badRequest('scopes is a list of scopes.');
    }
    final wanted = [
      for (final s in gen.scopes)
        if (asked.contains(s)) s,
    ];
    if (wanted.isEmpty) {
      throw ServerProblem.badRequest(
        'scopes names none of ${gen.scopes.join(', ')}.',
      );
    }
    Uint8List? key;
    if (raw.containsKey('key')) {
      key = _deviceKey(raw['key']);
      if (key == null) {
        throw ServerProblem.badRequest(
          'key is {alg: ed25519, public_key: the 32 bytes of an Ed25519 key, '
          'base64}.',
        );
      }
    }
    final app = raw['app'] == null
        ? null
        : _clientApp(
            _model(
              'app is {name, version}.',
              () => ClientApp.fromJson(raw['app']),
            ),
          );
    final said = raw['agreed'];
    if (raw.containsKey('agreed') && !_agreedOk(said)) {
      throw ServerProblem.badRequest(
        'agreed is the list of the choices that the server requires and that '
        "the device's user agreed to (SPEC.md § 5.10).",
      );
    }
    final saidServices = raw['agreed_services'];
    if (raw.containsKey('agreed_services') && !_servicesOk(saidServices)) {
      throw ServerProblem.badRequest(
        'agreed_services is the list of the services that the server requires '
        "and that the device's user agreed to (SPEC.md § 5.12).",
      );
    }
    if (key == null && !gate.auth.bearerOnly) {
      throw ServerProblem(
        400,
        'key_required',
        'This server binds every token to a device key: send one (key: '
            '{alg: ed25519, public_key}, SPEC.md § 5.4).',
      );
    }
    final from = _unmap(request.remote);
    final now = _now();
    final table = gate.pairings;
    table.purge(now);
    final wait = table.rate.hit(from, now);
    if (wait > 0) {
      throw ServerProblem.slowDown(
        wait,
        'Too many pairing requests from this address.',
      );
    }
    if (table.entries.length >= _pendingLimit) {
      throw ServerProblem.slowDown(
        table.interval,
        'Too many pairings are waiting; try again later.',
      );
    }
    // Before an invitation is spent, and without a code (L-5.10-73); never for
    // a section (L-5.10-74).
    final wants = _asks;
    final required = wants?.telemetry?.required ?? const <String>[];
    if (wants != null && lackingUses(required, said).isNotEmpty) {
      throw ServerProblem.agreementRequired(
        'This server only pairs a device whose user agreed to what it '
        'requires.',
        wants,
      );
    }
    final agreed = [
      for (final c in required)
        if (said is List<Object?> && said.contains(c)) c,
    ];
    final services = wants?.services?.required ?? const <String>[];
    final consented = saidServices is List<Object?>
        ? saidServices
        : const <Object?>[];
    // Likewise before an invitation is spent (L-5.12-9)
    if (wants != null &&
        services.any((s) => wanted.contains(s) && !consented.contains(s))) {
      throw ServerProblem.agreementRequired(
        'This server only pairs a device whose user agreed to the services it '
        'requires.',
        wants,
      );
    }
    final agreedServices = services.where(consented.contains).toList();
    final invitation = raw['invitation'];
    if (invitation != null && key != null && await _keySuspended(gate, key)) {
      // Before the invitation is spent (L-5.11-11)
      throw ServerProblem(
        403,
        'account_frozen',
        'This device is suspended.',
        title: 'Account frozen',
      );
    }
    _Redeemed? invited;
    if (invitation != null) {
      if (invitation is! String) {
        throw ServerProblem.badRequest(
          'invitation is the code an admin gave (SPEC.md § 5.5).',
        );
      }
      final wait = table.attempts.wait(from, now);
      if (wait > 0) {
        throw ServerProblem.slowDown(
          wait,
          'Too many attempts at invitations from this address.',
        );
      }
      final admin = gate.auth.admin;
      final redeemed = admin == null
          ? null
          : await _redeem(gate, admin, _typed(invitation), wanted, now);
      if (redeemed == null) {
        table.attempts.record(from, now);
        throw ServerProblem(
          410,
          'gone',
          'This invitation is unknown, expired, revoked or used up '
              '(SPEC.md § 5.5).',
        );
      }
      invited = redeemed;
    }
    String code;
    do {
      code = String.fromCharCodes([
        for (final b in _random(gate.auth.entropy, _codeSymbols))
          vocabulary.codeAlphabet.codeUnitAt(b & 31),
      ]);
    } while (table.entries.values.any((e) => e.code == code));
    final poll = 'p_${toBase64Url(_random(gate.auth.entropy, 24))}';
    final id = 'pr_${toBase64Url(_random(gate.auth.entropy, 9))}';
    // An invitation approves at once (SPEC.md § 5.5): the first poll gives the
    // token.
    _Phase phase = const _Waiting();
    final redeemed = invited;
    if (redeemed != null) {
      final (token, deviceId, stored) = _issueToken(
        gate,
        redeemed.account,
        device,
        redeemed.scopes,
        key,
        redeemed.ratingCap,
        invitation: redeemed.invitation,
        app: app,
      );
      await stored;
      await _signedIn(redeemed.account, deviceId, device);
      phase = _Approved(
        redeemed.account,
        token,
        redeemed.scopes,
        redeemed.ratingCap,
        stored,
      );
    }
    table.entries[poll] = _Entry(
      id: id,
      code: code,
      device: device,
      scopes: wanted,
      key: key,
      app: app,
      agreed: agreed,
      agreedServices: agreedServices,
      phase: phase,
      created: now,
      until: now + table.expires,
    );
    if (redeemed == null) {
      // A pairing waiting for approval (SPEC.md § 18.2): for the administration
      _record('pairing', {
        'id': id,
        'code': code,
        'device': device,
        if (key != null) 'key': shortKeyFingerprint(key),
        'expires': formatRfc3339(now + table.expires),
      });
    }
    final verify = '${_origin(request)}${gate.auth.pairPath}';
    final shown = _shown(code);
    final reply = await _jsonReply(
      request,
      200,
      PairingCode(
        schema: docs.schema,
        verifyComplete: '$verify?code=$shown',
        code: shown,
        verify: verify,
        poll: '$base/v1/pairing/$poll',
        interval: table.interval,
        expires: table.expires,
      ).toJson(),
    );
    reply.headers.set('Cache-Control', 'no-store');
    return reply;
  }

  /// `GET <base>/v1/pairing/{poll}` (SPEC.md § 5.2): the device asks whether it
  /// was approved. The token comes once.
  Future<ServerReply> _pairPoll(ServerRequest request, String poll) async {
    final gate = _pairingGate();
    _query(request);
    final now = _now();
    final table = gate.pairings;
    table.purge(now);
    final key = table.entries[poll]?.key;
    if (key != null) {
      await _checkSignature(request, key, false);
    }
    final now2 = _now();
    table.purge(now2);
    final entry = table.entries[poll];
    if (entry == null) {
      throw ServerProblem(
        410,
        'gone',
        'Refused, expired, already collected or unknown.',
        pairing: table.ended[poll]?.$1,
      );
    }
    // `interval` counts from the last poll answered, never from one refused
    // (L-5.2-15): a client that waits Retry-After, the time left, is answered.
    final gap = (table.interval * 4 + 4) ~/ 5;
    final polled = entry.polled;
    if (polled != null && now2 - polled < gap) {
      throw ServerProblem.slowDown(
        gap - (now2 - polled),
        'Poll every ${table.interval} seconds.',
      );
    }
    entry.polled = now2;
    switch (entry.phase) {
      case _Waiting():
        // While it waits: where it stands, and the seconds left (L-5.2-19)
        final reply = await _jsonReply(
          request,
          202,
          PairingState(
            schema: docs.schema,
            state: entry.seen ? 'seen' : 'waiting',
            expires: table.left(entry, now2),
          ).toJson(),
        );
        reply.headers.set('Cache-Control', 'no-store');
        return reply;
      case _Refused():
        table.entries.remove(poll);
        table.end(poll, 'refused', now2);
        throw ServerProblem(
          410,
          'gone',
          'The user refused this device.',
          title: 'Pairing refused',
          pairing: 'refused',
        );
      case _Approved(
        :final token,
        :final granted,
        :final ratingCap,
        :final stored,
      ):
        table.entries.remove(poll);
        await stored;
        final lifetime = gate.auth.tokenLifetime;
        final reply = await _jsonReply(
          request,
          200,
          PairingToken(
            schema: docs.schema,
            token: token,
            scopes: granted,
            expires: lifetime,
            bound: entry.key != null,
            ratingCap: ratingCap,
          ).toJson(),
        );
        reply.headers.set('Cache-Control', 'no-store');
        return reply;
    }
  }

  /// The origin the caller called, from `Host`: where the pairing page is.
  String _origin(ServerRequest request) {
    final host = request.headers['Host']?.trim() ?? '';
    if (host.isEmpty || RegExp(r'[/?#@ \t]').hasMatch(host)) {
      throw ServerProblem.badRequest('Name the host you call: send Host.');
    }
    return '${request.secure ? 'https' : 'http'}://${host.toLowerCase()}';
  }

  /// The page at `auth.pair_path`: a person types the code the device shows,
  /// and where the application has them signed in ([Approver]), approves.
  Future<ServerReply> _pairPage(ServerRequest request) async {
    try {
      final gate = _pairingGate();
      final approver = gate.auth.approver != null;
      final String body;
      switch (request.method) {
        case 'GET' || 'HEAD':
          body = await _pairView(request, gate);
        case 'POST' when approver:
          body = await _pairDecide(request, gate);
        default:
          throw ServerProblem.methodNotAllowed(
            approver ? ['GET', 'HEAD', 'POST'] : ['GET', 'HEAD'],
          );
      }
      final bytes = Uint8List.fromList(utf8.encode(body));
      final headers = Headers()
        ..set('Content-Type', 'text/html; charset=utf-8')
        ..set('Cache-Control', 'no-store')
        ..set(
          'Content-Security-Policy',
          "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
              "frame-ancestors 'none'",
        )
        ..set('X-Content-Type-Options', 'nosniff')
        ..set('Referrer-Policy', 'no-referrer')
        ..set('Content-Length', '${bytes.length}');
      return ServerReply(
        200,
        headers,
        request.method == 'HEAD' ? const EmptyBody() : BytesBody(bytes),
      );
    } on ServerProblem catch (problem) {
      return _problemReply(request, problem);
    }
  }

  String _pairHtml(String inner) =>
      '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width, initial-scale=1">'
      '<meta name="referrer" content="no-referrer"><title>Pair a device</title>'
      '<style>body{font:1rem/1.5 system-ui,sans-serif;max-width:34rem;'
      'margin:2rem auto;padding:0 1rem}'
      'code,dd{font-family:ui-monospace,monospace}dt{font-weight:600;'
      'margin-top:.75rem}fieldset{margin:1rem 0}button{font:inherit;'
      'margin-right:.5rem}</style>'
      '</head><body><main><h1>Pair a device</h1>$inner</main></body></html>\n';

  Future<String?> _pairAccount(_Gate gate, ServerRequest request) async {
    final name = await gate.auth.approver?.account(request);
    if (name == null || await gate.auth.accounts.account(name) == null) {
      return null;
    }
    return name;
  }

  Future<String> _pairView(ServerRequest request, _Gate gate) async {
    final q = _query(request);
    final code = q['code'] ?? '';
    final PendingPairing? found;
    var looked = false;
    if (_typed(code).isEmpty) {
      found = null;
    } else {
      looked = true;
      found = pairingByCode(code, from: request.remote);
    }
    final account = await _pairAccount(gate, request);
    final body = StringBuffer();
    if (found != null) {
      body.write(
        '<dl><dt>Code</dt><dd>${_htmlEscape(found.code)}</dd>'
        '<dt>Device</dt><dd>${_htmlEscape(found.device)}</dd>'
        '<dt>Asks for</dt><dd>${_htmlEscape(found.scopes.join(', '))}</dd>',
      );
      final fingerprint = found.keyFingerprint;
      if (fingerprint != null) {
        body.write('<dt>Device key</dt><dd>${_htmlEscape(fingerprint)}</dd>');
      }
      if (found.agreed.isNotEmpty) {
        // What its user agreed to of what this server requires (L-5.10-74)
        body.write(
          '<dt>Agreed to share</dt>'
          '<dd>${_htmlEscape(found.agreed.join(', '))}</dd>',
        );
      }
      if (found.agreedServices.isNotEmpty) {
        // The required services its user agreed to (L-5.12-9)
        body.write(
          '<dt>Agreed to use</dt>'
          '<dd>${_htmlEscape(found.agreedServices.join(', '))}</dd>',
        );
      }
      final left = pairingLeft(found.id);
      if (left != null) {
        body.write(
          '<dt>The code lasts</dt><dd>${left ~/ 60} min '
          '${(left % 60).toString().padLeft(2, '0')} s more</dd>',
        );
      }
      body.write('</dl>');
    } else if (looked) {
      body.write(
        '<p>No device waits with this code: it may have expired. '
        'Start again on the device.</p>',
      );
    }
    final fingerprint = gate.auth.fingerprint;
    if (fingerprint != null) {
      body.write(
        "<dl><dt>This server's key</dt><dd>${_htmlEscape(fingerprint)}</dd></dl>"
        '<p>Approve the device only if this fingerprint is the one the device '
        'shows.</p>',
      );
    } else {
      body.write(
        '<p>Approve the device only if the code and the device name are the '
        'ones it shows.</p>',
      );
    }
    if (account != null && found != null) {
      // Someone who may decide sees it: the device says so (L-5.2-19)
      sawPairing(found.id);
      final held =
          (await gate.auth.accounts.account(account))?.scopes ??
          const <String>[];
      final token = _forms.seal('a', {
        'p': found.id,
        'a': account,
        't': _now(),
      });
      body.write(
        '<p>Signed in as <b>${_htmlEscape(account)}</b>. Opening this page '
        'approved nothing.</p>'
        '<form method="post"><input type="hidden" name="form" '
        'value="${_htmlEscape(token)}">'
        '<fieldset><legend>Let this device use</legend>',
      );
      var offered = 0;
      for (final scope in found.scopes.where(held.contains)) {
        offered++;
        final s = _htmlEscape(scope);
        body.write(
          '<label><input type="checkbox" name="scope" value="$s" checked> '
          '$s</label><br>',
        );
      }
      if (offered == 0) {
        body.write(
          '<p>This account holds none of what the device asks for.</p>',
        );
      }
      body.write('</fieldset>');
      if (offered > 0) {
        body.write('<button name="action" value="approve">Approve</button>');
      }
      body.write('<button name="action" value="refuse">Refuse</button></form>');
    } else if (account != null) {
      body.write(
        '<p>Signed in as <b>${_htmlEscape(account)}</b>. Opening this page '
        'approves nothing.</p>',
      );
    } else if (gate.auth.approver != null) {
      body.write(
        '<p>Opening this page approves nothing: sign in to this server to '
        'approve the device.</p>',
      );
    } else {
      body.write(
        '<p>Opening this page approves nothing: approve the device where you '
        'sign in to this server.</p>',
      );
    }
    body.write(
      '<form method="get"><label>Code <input name="code" autocomplete="off" '
      'autocapitalize="characters" spellcheck="false" maxlength="40"></label> '
      '<button type="submit">Show the device</button></form>',
    );
    return _pairHtml(body.toString());
  }

  Future<String> _pairDecide(ServerRequest request, _Gate gate) async {
    final essence = (request.headers['Content-Type'] ?? '')
        .split(';')
        .first
        .trim()
        .toLowerCase();
    if (essence != 'application/x-www-form-urlencoded') {
      throw ServerProblem.badRequest(
        'The body is application/x-www-form-urlencoded.',
      );
    }
    if (request.body.length > 8192) {
      throw ServerProblem(413, 'too_large', 'At most 8192 bytes here.');
    }
    final account = await _pairAccount(gate, request);
    if (account == null) {
      throw ServerProblem(
        401,
        'unauthorized',
        'Sign in to this server to approve a device.',
      );
    }
    var form = '';
    var action = '';
    final granted = <String>[];
    for (final pair in latin1.decode(request.body).split('&')) {
      final cut = pair.indexOf('=');
      final String key;
      final String value;
      try {
        key = Uri.decodeQueryComponent(cut < 0 ? pair : pair.substring(0, cut));
        value = cut < 0
            ? ''
            : Uri.decodeQueryComponent(pair.substring(cut + 1));
      } on Object {
        continue;
      }
      switch (key) {
        case 'form':
          form = value;
        case 'action':
          action = value;
        case 'scope':
          granted.add(value);
      }
    }
    final id = _formPairing(form, account, gate.auth.pairExpires);
    if (id == null) {
      throw ServerProblem(
        403,
        'forbidden',
        'This form is not one this server gave you, or it is too old: open '
            'the page again.',
      );
    }
    switch (action) {
      case 'approve':
        final given = await approvePairing(id, account, scopes: granted);
        return _pairHtml(
          '<p>Approved: the device may use ${_htmlEscape(given.join(', '))}. '
          'It collects its token by itself.</p>',
        );
      case 'refuse':
        if (refusePairing(id)) {
          return _pairHtml('<p>Refused: the device is told so.</p>');
        }
        throw ServerProblem.notFound('No such pairing is waiting.');
      default:
        throw ServerProblem.badRequest('The action is approve or refuse.');
    }
  }

  /// The pairing a form of the page was given for, if it is one this server
  /// gave to [account] not more than [lifetime] seconds ago.
  String? _formPairing(String token, String account, int lifetime) {
    final payload = _forms.open('a', token);
    if (payload is! Map<String, Object?>) {
      return null;
    }
    final given = payload['t'];
    final id = payload['p'];
    final now = _now();
    if (payload['a'] == account &&
        given is int &&
        id is String &&
        given <= now &&
        now - given <= lifetime) {
      return id;
    }
    return null;
  }
}
