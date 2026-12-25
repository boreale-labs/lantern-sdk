// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Who gives files on a permit while the server is away (SPEC.md § 27.4).
library;

import 'dart:async';
import 'dart:math' show max;

import '../error.dart';
import '../http.dart' show isLoopback;
import '../offline.dart';
import '../peers.dart' show lowerHex;
import '../signatures.dart';
import '../uid.dart' show isUuid;
import 'message.dart';
import 'problem.dart';
import 'server.dart' show problemReply;
import 'time.dart' show formatHttpDate;

/// Why a holder refuses a request on a permit, for its own journal: the device
/// is told nothing of it (L-27.4-8).
enum HolderRefusal {
  /// The server refused this holder the list of what was withdrawn, or has not
  /// given one.
  server,

  /// Plain HTTP from another device (L-27.4-9).
  plain,

  /// No permit, not one of the server's, or past its end.
  permit,

  /// The permit of another account than the one this console serves.
  account,

  /// A request made for another holder (L-27.4-11).
  holder,

  /// A signature that is not the permit's device's, too old, or already seen.
  signature,

  /// The file is not proven to be in the permit's list.
  proof,

  /// The device or the file was withdrawn since the permit.
  withdrawn,

  /// Too many requests to remember.
  busy,
}

/// What a holder keeps over a restart (L-27.4-7), as JSON the same in every
/// language of the SDK.
final class HolderState {
  /// The last time its server gave, in Unix seconds.
  final int time;

  /// Whether its server refused it the list.
  final bool refused;

  /// That list, as it was signed.
  final Map<String, Object?>? withdrawn;

  /// The card its server gave a console that shares (L-27.5-10).
  final String? card;

  /// What a holder knows; nothing at first.
  const HolderState({
    this.time = 0,
    this.refused = false,
    this.withdrawn,
    this.card,
  });

  /// What [toJson] gave; a holder reads the list's signature again.
  factory HolderState.fromJson(Object? document) {
    final said = document is Map<Object?, Object?>
        ? document
        : const <Object?, Object?>{};
    final card = said['card'];
    return HolderState(
      time: offlineCount(said['time']) ?? 0,
      refused: said['refused'] == true,
      withdrawn: _object(said['withdrawn']),
      card: card is String ? card : null,
    );
  }

  /// What to keep.
  Map<String, Object?> toJson() => {
    'time': time,
    'refused': refused,
    'withdrawn': withdrawn,
    'card': ?card,
  };
}

Map<String, Object?>? _object(Object? value) =>
    value is Map<Object?, Object?> && value.keys.every((k) => k is String)
    ? value.cast<String, Object?>()
    : null;

/// What a [Holder] goes by.
final class HolderOptions {
  /// Its server's `uid`, read over a connection it authenticated (L-27.4-1).
  final String uid;

  /// Its server's grant key (`peers.key`), 32 bytes, read the same way.
  final List<int> key;

  /// Asks that server for what was withdrawn: `client.askWithdrawn`.
  final Future<WithdrawnAnswer> Function() ask;

  /// What [Holder.state] gave before a restart. Without it, a holder that starts
  /// while its server is away serves nobody (L-27.4-7).
  final HolderState? kept;

  /// Keeps the state each time the server was asked, one call at a time.
  final FutureOr<void> Function(HolderState state)? save;

  /// Told when [save] fails: what the holder may serve now is served all the
  /// same.
  final void Function(Object error)? onError;

  /// The value of its own account, the only one served (SPEC.md § 27.5):
  /// `KeptPermit.says.account`; `null` serves all those of the server.
  final String? account;

  /// The fingerprint of the certificate it shows; `null` over plain HTTP, which
  /// it takes on loopback alone.
  final String? spki;

  /// The names of a mirror whose certificate another program holds, a proxy on
  /// this device, enough without the fingerprint (`north.example.org`, with its
  /// port unless it is 443).
  final Iterable<String> hosts;

  /// Its clock, in Unix seconds; the device's by default.
  final int Function()? now;

  /// A clock that counts the time that goes by, asleep too.
  final Duration Function()? elapsed;

  /// The options of a holder.
  const HolderOptions({
    required this.uid,
    required this.key,
    required this.ask,
    this.kept,
    this.save,
    this.onError,
    this.account,
    this.spki,
    this.hosts = const [],
    this.now,
    this.elapsed,
  });
}

/// A clock that goes on while the device sleeps, which the monotonic clock alone
/// may not count: a console that wakes up asked its server long ago. It takes
/// whichever moved the most, the monotonic clock ([steady]) or the device's
/// ([wall]); a device's clock put back counts for nothing.
Duration Function() awakeAndAsleep(
  Duration Function() steady,
  DateTime Function() wall,
) {
  var lastSteady = steady();
  var lastWall = wall();
  var total = Duration.zero;
  return () {
    final nowSteady = steady();
    final nowWall = wall();
    final awake = nowSteady - lastSteady;
    final slept = nowWall.difference(lastWall);
    total += awake > slept ? awake : slept;
    lastSteady = nowSteady;
    lastWall = nowWall;
    return total;
  };
}

Duration Function() _sinceNow() {
  final watch = Stopwatch()..start();
  return awakeAndAsleep(() => watch.elapsed, DateTime.now);
}

/// Answers whether a request on a permit may have a file (SPEC.md § 27.4), for a
/// mirror or a console that shares. It asks its server each minute what was
/// withdrawn, and goes by the last answer while that server is away.
///
/// ```dart
/// final holder = await Holder.open(
///   HolderOptions(uid: uid, key: key, ask: client.askWithdrawn),
/// );
/// holder.watch();
/// // For GET /v1/blobs/sha256/{sha}: refused alike, whether it has it or not
/// final reply = await holder.refuse(request, sha) ?? serve(request, sha);
/// ```
final class Holder {
  // How long a request waits for the answer of the server, a little more than
  // the question lasts.
  static const Duration _patience = Duration(seconds: 11);

  final HolderOptions _options;
  final Set<String> _hosts;
  final int Function() _clock;
  final Duration Function() _elapsed;
  final NonceCache _nonces = NonceCache(keep: 2.0 * permitSkew);
  HolderState _kept;
  Withdrawn? _withdrawn;
  Duration? _began;
  Duration? _ended;
  Future<void>? _asking;
  Timer? _timer;
  bool _watching = false;

  Holder._(this._options, this._kept, this._withdrawn)
    : _hosts = {for (final host in _options.hosts) host.toLowerCase()},
      _clock =
          _options.now ?? (() => DateTime.now().millisecondsSinceEpoch ~/ 1000),
      _elapsed = _options.elapsed ?? _sinceNow();

  /// A holder of the files of one server. Throws a [DocumentException] for an
  /// option that is not of its form.
  static Future<Holder> open(HolderOptions options) async {
    if (!isUuid(options.uid)) {
      throw const DocumentException("not a server's uid", 'uid');
    }
    if (options.key.length != 32) {
      throw const DocumentException('a grant key is 32 bytes', 'key');
    }
    final account = options.account;
    if (account != null && !isPermitAccount(account)) {
      throw const DocumentException(
        "a permit's account is 8 to 64 characters of base64url",
        'account',
      );
    }
    final spki = options.spki;
    if (spki != null && !lowerHex(spki)) {
      throw const DocumentException(
        "the SHA-256 of the certificate's key, in lower-case hex",
        'spki',
      );
    }
    final kept = options.kept ?? const HolderState();
    final list = await readWithdrawn(kept.withdrawn, options.uid, options.key);
    return Holder._(
      options,
      HolderState(
        time: max(kept.time, list?.iat ?? 0),
        refused: kept.refused,
        withdrawn: list == null ? null : kept.withdrawn,
        card: kept.card,
      ),
      list,
    );
  }

  /// What outlives a restart (L-27.4-7), with the server's `uid` and key, which
  /// are its owner's to keep.
  HolderState get state => _kept;

  /// The card that its server gave a console that shares, by which clients know
  /// it (§ 27.5), for `GET <origin>/v1/offline/cards/{uid}`, after a restart too
  /// (L-27.5-10); `null` without one: 404.
  ///
  /// Set what `client.shareCard` gave, each day, and `null` once that server
  /// refuses one. [HolderOptions.save] has it with the next question, a minute
  /// later at most, and [state] at once. The `uid` and the certificate that it
  /// names are the console's to keep.
  String? get card => _kept.card;

  set card(String? card) => _kept = HolderState(
    time: _kept.time,
    refused: _kept.refused,
    withdrawn: _kept.withdrawn,
    card: card,
  );

  /// The time it goes by, in Unix seconds, which the `Date` of its answers gives
  /// (L-27.4-3): its clock, never before the last time its server gave
  /// (L-27.4-2).
  int get now => max(_clock(), _kept.time);

  /// [now] as a `Date`, for the answers of a file it serves.
  String get date => formatHttpDate(now);

  /// Asks the server again when it is time, and says whether this holder may
  /// serve on permits (L-27.4-5). It waits for the answer when the last one is
  /// too old to go by.
  Future<bool> follow() async => await _current() != null;

  /// Asks each minute until [stop], so that no request waits for the answer.
  void watch() {
    if (!_watching) {
      _watching = true;
      unawaited(_round());
    }
  }

  /// Ends [watch].
  void stop() {
    _watching = false;
    _timer?.cancel();
  }

  Future<void> _round() async {
    await _question();
    if (!_watching) {
      return;
    }
    _timer?.cancel();
    final left = withdrawnEvery - (_elapsed() - (_began ?? Duration.zero));
    _timer = Timer(
      Duration(
        milliseconds: left.inMilliseconds.clamp(
          100,
          withdrawnEvery.inMilliseconds,
        ),
      ),
      () => unawaited(_round()),
    );
  }

  /// The answer to a request, on a permit, that may not have the file [sha256],
  /// that of its path; `null` when it may.
  ///
  /// The same 403 `forbidden` whatever the reason, whether this holder has the
  /// file or not (L-27.4-8), or 429. The 404 of a file it does not have is for a
  /// request that passed. Give [date] as the `Date` of the answers to those too:
  /// with it a client whose clock is wrong signs again (L-27.4-3).
  Future<ServerReply?> refuse(ServerRequest request, String sha256) async {
    final why = await whyNot(request, sha256);
    if (why == null) {
      return null;
    }
    final reply = problemReply(
      request,
      why == HolderRefusal.busy
          ? ServerProblem.slowDown(60, 'Too many requests on this permit.')
          : ServerProblem(
              403,
              'forbidden',
              "A permit of this holder's server that lists this file, with its "
                  'proof, signed by its device for this holder (SPEC.md § 27.4).',
            ),
    );
    reply.headers.set('Date', date);
    return reply;
  }

  /// Why this request may not have the file [sha256], that of its path; `null`
  /// when it may. A nonce is taken once: ask it once for a request.
  Future<HolderRefusal?> whyNot(ServerRequest request, String sha256) async {
    String header(String name) => request.headers[name] ?? '';
    final host = header('Host').trim();
    var scheme = 'https';
    if (!request.secure) {
      // The address it came from, and not the Host it names, says whether it
      // stayed on this device (L-27.4-9).
      final from = (request.remote ?? '').toLowerCase();
      if (!isLoopback(from.replaceFirst(RegExp(r'^::ffff:(?=.*\.)'), ''))) {
        return HolderRefusal.plain;
      }
      // Otherwise from the proxy, on this device, that holds the certificate
      // (L-27.4-11).
      if (!_hosts.contains(host.toLowerCase())) {
        scheme = 'http';
      }
    }
    final String uri;
    final Uri url;
    try {
      uri = receivedUri(
        scheme,
        host,
        request.query.isEmpty
            ? request.path
            : '${request.path}?${request.query}',
      );
      url = Uri.parse(uri);
    } on LanternException {
      return HolderRefusal.holder;
    } on FormatException {
      return HolderRefusal.holder;
    }
    final current = await _current();
    if (current == null) {
      return HolderRefusal.server;
    }
    final secure = url.scheme == 'https';
    if (!secure && !isLoopback(url.host)) {
      return HolderRefusal.plain; // never in clear (L-27.4-9)
    }
    final (withdrawn, now) = current;
    final text = header(permitHeader);
    final permit = await readPermit(text, _options.uid, _options.key);
    if (permit == null || permit.exp < now) {
      return HolderRefusal.permit;
    }
    final account = _options.account;
    if (account != null && account != permit.account) {
      return HolderRefusal.account;
    }
    // Without a certificate it says nothing of one: enough in clear alone, on
    // this device.
    final presented = _options.spki ?? (secure ? null : noCertificate);
    if ((presented == null || header(holderHeader) != presented) &&
        !_hosts.contains(uri.split('/')[2].toLowerCase())) {
      return HolderRefusal.holder; // made for another, which sent it on
    }
    final proof = readProof(header(proofHeader));
    if (proof == null ||
        !proofLeads(
          sha256,
          proof.place,
          permit.count,
          proof.path,
          permit.root,
        )) {
      return HolderRefusal.proof;
    }
    if (withdrawn.ends(permit, sha256)) {
      return HolderRefusal.withdrawn;
    }
    try {
      final signed = await verifySignature(
        method: request.method,
        uri: uri,
        headers: RequestHeaders(
          signatureInput: header('Signature-Input'),
          signature: header('Signature'),
        ),
        publicKey: permit.key,
        withToken: false,
        withBody: false,
        named: permitComponents(
          text,
          header(proofHeader),
          header(holderHeader),
        ),
        skew: permitSkew,
        now: now.toDouble(),
      );
      // Last: a nonce is remembered for a request that may be served alone, so
      // that others do not fill the memory.
      return _nonces.take(
            signed.keyid,
            signed.nonce,
            _elapsed().inMilliseconds / 1000,
          )
          ? null
          : HolderRefusal.signature;
    } on SignatureRefused {
      return HolderRefusal.signature;
    } on NonceCacheFull {
      return HolderRefusal.busy;
    }
  }

  // Whether a question of [since] is a minute old, or there was none.
  static bool _due(Duration now, Duration? since) =>
      since == null || now < since || now - since >= withdrawnEvery;

  // Asks the server when it is time and nobody else does; the question under
  // way, if there is one.
  Future<void>? _question() {
    final at = _elapsed();
    if (_asking == null && _due(at, _began)) {
      _began = at;
      _asking = _ask().whenComplete(() => _asking = null);
    }
    return _asking;
  }

  Future<void> _ask() async {
    WithdrawnAnswer said;
    try {
      said = await _options.ask().timeout(withdrawnTimeout);
    } on Object {
      // Whatever the application's function throws, the server gave no answer
      said = const WithdrawnAnswer();
    }
    await _learn(said);
    _ended = _elapsed();
    // Before the next question, so that an older state never comes after
    try {
      await _options.save?.call(_kept);
    } on Object catch (error) {
      try {
        _options.onError?.call(error);
      } on Object {
        // Nobody is left to tell
      }
    }
  }

  // Takes the server's answer in.
  Future<void> _learn(WithdrawnAnswer said) async {
    // Of any answer (L-27.4-2)
    var time = max(_kept.time, said.date ?? 0);
    var refused = _kept.refused;
    var document = _kept.withdrawn;
    final status = said.status;
    if (status == 200) {
      final found = await readWithdrawn(
        said.document,
        _options.uid,
        _options.key,
      );
      refused = found == null; // it no longer signs with the key known here
      if (found != null) {
        time = max(time, found.iat);
        if (found.iat >= (_withdrawn?.iat ?? 0)) {
          // Never an older one (L-27.4-6)
          _withdrawn = found;
          document = _object(said.document);
        }
      }
    } else if (status != null &&
        status < 500 &&
        status != 408 &&
        status != 429) {
      refused = true;
    }
    _kept = HolderState(
      time: time,
      refused: refused,
      withdrawn: document,
      card: _kept.card,
    );
  }

  // The list to go by, and the time; null when this holder may not serve.
  Future<(Withdrawn, int)?> _current() async {
    final asking = _question();
    if (asking != null && _due(_elapsed(), _ended)) {
      // Past that, it goes by what it has
      await asking.timeout(_patience, onTimeout: () {});
    }
    final list = _withdrawn;
    return _kept.refused || _due(_elapsed(), _ended) || list == null
        ? null
        : (list, now);
  }
}
