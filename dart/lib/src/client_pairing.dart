// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// Pairing (SPEC.md § 5.2).
extension ClientPairing on Client {
  /// Starts a pairing: the device asks [scopes], with a [key] that binds the
  /// token to it when one is given, and an [invitation]'s code when it was
  /// invited. [app] is the client's own name and version, which the user sees
  /// among their devices. Show the code, then poll ([pollPairing]).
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
  }) async {
    if (_hello == null) {
      await handshake();
    }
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

  /// One poll: the token once approved (the client then uses it), `null`
  /// while waiting; a `gone` problem when refused, expired or collected. A
  /// maintenance ([ProblemKind.inMaintenance]) refuses nothing: poll again after
  /// its `retryAfter`, the code lives on until it expires.
  Future<PairingToken?> pollPairing(Pairing pairing) async {
    final call = _Call('pairing poll', '')
      ..url = _onOriginUrl(pairing.pollUrl, 'pairing poll')
      ..anonymous = true
      ..signer = pairing.key
      ..statuses = const [200]
      ..emptyStatuses = const [202];
    final reply = await _send(call);
    if (reply.status == 202) {
      return null;
    }
    final token = _document(reply.body, 'pairing poll', PairingToken.fromJson);
    setToken(token.token, token.bound == false ? null : pairing.key);
    return token;
  }
}
