// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// Pairing (SPEC.md § 5.2).
extension ClientPairing on Client {
  /// The key of [kept] when it was made for this server ([KeptKey.serves]),
  /// to give [pair] again; `null` when there is none, or it is another
  /// server's: make a new one then. The handshake is read first if need be.
  ///
  /// ```dart
  /// final key = await client.reusableKey(kept) ??
  ///     await SigningKey.fromSeed(newSeed);
  /// ```
  Future<SigningKey?> reusableKey(KeptKey? kept) async {
    if (_hello == null) {
      await handshake();
    }
    final uid = _hello?.uid;
    if (kept == null ||
        uid == null ||
        !kept.serves(uid, '$_root/', _lastSpki)) {
      return null;
    }
    try {
      return await SigningKey.fromSeedBase64(kept.seed);
    } on DocumentException {
      return null;
    }
  }

  /// Starts a pairing: the device asks [scopes], with a [key] that binds the
  /// token to it when one is given (the one made for this server before,
  /// [reusableKey], when there is one), and an [invitation]'s code when it was
  /// invited. [app] is the client's own name and version, which the user sees
  /// among their devices. Show the code, then poll ([pollPairing]).
  ///
  /// [agreed]: where the server requires something (the handshake's `asks`,
  /// SPEC.md § 5.10), the required choices that its user accepted on the
  /// screen shown first, `pairingPlan().agreed`. It is sent only to such a
  /// server (L-5.10-72).
  ///
  /// [agreedServices]: where the server requires a service whose scope is asked
  /// for (§ 5.12), those that its user accepted,
  /// `servicesPlan().agreedServices`. Only the required ones among [scopes] are
  /// sent (L-5.12-8).
  ///
  /// Throws a [NotAgreedException], and sends nothing, when a required use is
  /// not in [agreed] (L-5.10-70), or when the server requires a choice that
  /// this version does not know (L-5.10-71), and likewise for a required
  /// service that [agreedServices] lacks (L-5.12-13) or that this version does
  /// not know (L-5.12-7); a [ProblemException] of the kind
  /// [ProblemKind.agreementRequired] when the server refuses the pairing for
  /// what it requires.
  ///
  /// Throws a [DocumentException] when the request is not one the
  /// specification allows, or the server's code fails the checks of § 5.2
  /// (an address on another origin, a code that expires at once); any error
  /// of the exchange.
  Future<Pairing> pair(
    String device,
    List<String> scopes, {
    SigningKey? key,
    String? invitation,
    ClientApp? app,
    List<String>? agreed,
    List<String>? agreedServices,
  }) async {
    if (_hello == null) {
      await handshake();
    }
    final said = _agreedFor(agreed);
    final services = _agreedServicesFor(scopes, agreedServices);
    if (device.trim().isEmpty || utf8Length(device) > 512) {
      throw const DocumentException(
        'device is the device\'s name, 512 bytes at most',
        'device',
      );
    }
    if (scopes.isEmpty) {
      throw const DocumentException('ask for one scope at least', 'scopes');
    }
    _checkApp(app);
    final unique = scopes.toSet().toList();
    final call = _Call('pairing', '/pairing')
      ..method = 'POST'
      ..anonymous = true
      ..statuses = const [200, 201]
      ..body = _json({
        'schema': schema,
        'device': device,
        'scopes': unique,
        'key': ?key?.document,
        'invitation': ?invitation,
        'app': ?app?.toJson(),
        'agreed': ?said,
        'agreed_services': ?services,
      })
      ..jsonBody = true;
    final reply = await _send(call);
    final code = _document(reply.body, 'pairing', PairingCode.fromJson);
    checkPairingCode(code, _root);
    final spki = _lastSpki;
    if (spki != null) {
      transport.pinSeen(spki);
    }
    final pollUrl = _onOriginUrl(code.poll, 'pairing poll');
    return Pairing(
      document: code,
      key: key,
      spki: spki,
      pollUrl: pollUrl,
      started: _options.clock(),
    );
  }

  /// What a pairing request says in `agreed`, by the handshake's `asks`:
  /// nothing to a server that requires nothing (L-5.10-72), the required
  /// choices its user agreed to otherwise. A section may lack, which the app
  /// may not read.
  List<String>? _agreedFor(List<String>? agreed) {
    final said = readAsks(_hello?.asks);
    if (said.older) {
      throw const NotAgreedException('older');
    }
    if (said.required.isEmpty) {
      return null;
    }
    if (agreed == null ||
        said.required.any(
          (c) => telemetryUses.contains(c) && !agreed.contains(c),
        )) {
      throw const NotAgreedException('refused');
    }
    return said.required.where(agreed.contains).toList();
  }

  /// What a pairing request says in `agreed_services`: nothing to a server
  /// that requires no service of those asked for (L-5.12-8), the required ones
  /// its user agreed to otherwise.
  List<String>? _agreedServicesFor(
    List<String> scopes,
    List<String>? agreedServices,
  ) {
    final plan = servicesPlan(
      _hello?.asks,
      scopes,
      agreedServices ?? const <String>[],
    );
    if (plan.why case final why?) {
      throw NotAgreedException(why);
    }
    return plan.agreedServices;
  }

  /// One poll: the token once approved (the client then uses it), `null`
  /// while waiting; a `gone` problem when refused, expired or collected. A
  /// maintenance ([ProblemKind.inMaintenance]) refuses nothing: poll again after
  /// its `retryAfter`, the code lives on until it expires.
  ///
  /// After each poll, [Pairing.progress] says where the pairing stands and the
  /// seconds left (L-5.2-21), and after a `gone` which end it was: `refused`,
  /// `expired`, or `ended` when the server did not say.
  Future<PairingToken?> pollPairing(Pairing pairing) async {
    final call = _Call('pairing poll', '')
      ..url = _onOriginUrl(pairing.pollUrl, 'pairing poll')
      ..anonymous = true
      ..signer = pairing.key
      ..statuses = const [200]
      ..emptyStatuses = const [202]
      ..emptyBody = _pairingStateLimit;
    final _Reply reply;
    try {
      reply = await _send(call);
    } on ProblemException catch (error) {
      if (error.kind == ProblemKind.gone) {
        // refused or expired when the server says which, ended otherwise
        pairing.read(_options.clock(), 410, error.problem?.toJson());
      }
      rethrow;
    }
    if (reply.status == 202) {
      pairing.read(_options.clock(), 202, _pairingStateOf(reply.body));
      return null;
    }
    pairing.read(_options.clock(), 200);
    final token = _document(reply.body, 'pairing poll', PairingToken.fromJson);
    setToken(token.token, token.bound == false ? null : pairing.key);
    return token;
  }
}

/// The most a `202`'s body is read of: where a pairing stands is a few bytes.
const int _pairingStateLimit = 1 << 12;

/// A `202`'s body, read without trust: one that is not a small JSON object is
/// none (L-5.2-19).
Object? _pairingStateOf(Uint8List body) {
  if (body.isEmpty) {
    return null;
  }
  try {
    final doc = loadJson(body, _pairingStateLimit, 'pairing state');
    return doc is Map<String, Object?> ? doc : null;
  } on LanternException {
    return null;
  } on FormatException {
    return null;
  }
}
