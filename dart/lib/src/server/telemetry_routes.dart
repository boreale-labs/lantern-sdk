// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The routes of telemetry (SPEC.md § 5.10): the caller's account's, and nobody
/// else's (L-5.10-25). A platform named keeps nothing out of what they list,
/// give or erase: a person stops from any of their devices.
extension _TelemetryRoutes on LanternServer {
  static const List<String> _all = ['GET', 'HEAD', 'DELETE'];

  /// The routes of the family `telemetry`, for a path of `telemetry/…`.
  List<_Route> _telemetryRoutes(List<String> rest) => switch (rest) {
    [] => [_Route('telemetry', _all, (r, c, s) => _telemetryList(r, c))],
    [final console, final app] => [
      _Route('telemetry', [
        ..._all,
        'PUT',
      ], (r, c, s) => _telemetryOne(r, c, console, app)),
    ],
    [final console, final app, final choice] => [
      _Route('telemetry', [
        'DELETE',
      ], (r, c, s) => _telemetryChoice(r, c, console, app, choice)),
    ],
    _ => const [],
  };

  TelemetryRecords _telemetryOf() => telemetry ?? (throw _notOffered);

  ServerProblem get _noTelemetry =>
      ServerProblem.notFound('Nothing is kept of this console for this app.');

  /// The entry a route names, of the caller's own account.
  TelemetryKey _telemetryKey(Caller caller, String console, String homebrew) {
    if (!isConsoleId(console) || !vocabulary.isHomebrewId(homebrew)) {
      throw ServerProblem.badRequest(
        "A console's id is 22 to 64 letters, digits, _ and -, and an app's is "
        "a homebrew's (SPEC.md § 5.10).",
      );
    }
    return TelemetryKey(_owner(caller), console, homebrew);
  }

  /// `GET` and `DELETE <base>/v1/telemetry`: every console and app of the
  /// account, the last received first.
  Future<ServerReply> _telemetryList(
    ServerRequest request,
    Caller caller,
  ) async {
    final records = _telemetryOf();
    final user = _owner(caller);
    final q = _query(request);
    if (request.method == 'DELETE') {
      await records.stopAll(user);
      return _noContent(request);
    }
    final page = await _adminPage(
      request,
      q,
      await records.entries(user: user),
      (e) => <Object>[-e.seq],
      scopeOf(['telemetry', user]),
    );
    return _jsonReply(
      request,
      200,
      TelemetryEntries(
        schema: docs.schema,
        items: [for (final e in page.items) records.entryDocument(e)],
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  /// `GET`, `PUT` and `DELETE <base>/v1/telemetry/{console}/{homebrew}`.
  Future<ServerReply> _telemetryOne(
    ServerRequest request,
    Caller caller,
    String console,
    String homebrew,
  ) async {
    final records = _telemetryOf();
    final key = _telemetryKey(caller, console, homebrew);
    final q = _query(request);
    if (request.method == 'DELETE') {
      await records.stop(key);
      return _noContent(request);
    }
    if (request.method == 'PUT') {
      return _telemetryPut(request, caller, q, key);
    }
    final entry = await records.entry(key);
    final document = (await records.document(key))?.toJson();
    if (entry == null || document == null) {
      throw _noTelemetry;
    }
    // As the account's activity (L-5.10-26)
    if (caller.ratingCap != null) {
      await _hideGames(caller, entry.platform, document);
    }
    return _jsonReply(request, 200, <String, Object?>{
      ...records.entryDocument(entry, schema: docs.schema).toJson(),
      'telemetry': <String, Object?>{'schema': docs.schema, ...document},
    });
  }

  Future<ServerReply> _telemetryPut(
    ServerRequest request,
    Caller caller,
    Map<String, String> q,
    TelemetryKey key,
  ) async {
    final records = _telemetryOf();
    final platform = _platformOf(request, q, true) ?? '';
    final deviceId = caller.deviceId ?? '';
    final raw = _document(request, records.settings.size);
    final Telemetry document;
    try {
      document = readTelemetry(raw);
    } on DocumentException catch (error) {
      // It says which field, and nothing of what it held
      throw ServerProblem.badRequest('Not a telemetry document: $error.');
    }
    final (entry, first) = await records.put(
      key,
      document,
      platform: platform,
      device: caller.device ?? deviceId,
      deviceId: deviceId,
    );
    return _jsonReply(
      request,
      first ? 201 : 200,
      records.entryDocument(entry, schema: docs.schema).toJson(),
    );
  }

  /// Leaves out of a document the games that the caller's rating cap hides, in
  /// `apps` and in `play`.
  Future<void> _hideGames(
    Caller caller,
    String platform,
    Map<String, Object?> document,
  ) async {
    final hider = await _hider(caller);
    List<Object?> shown(Object? games) => [
      if (games is List<Object?>)
        for (final game in games)
          if (game is Map<Object?, Object?> &&
              !hider.hides(platform, '${game['title_id']}'))
            game,
    ];
    if (document.containsKey('apps')) {
      document['apps'] = shown(document['apps']);
    }
    final play = document['play'];
    if (play is Map<Object?, Object?>) {
      document['play'] = <Object?, Object?>{
        ...play,
        'titles': shown(play['titles']),
      };
    }
  }

  /// `DELETE <base>/v1/telemetry/{console}/{homebrew}/{choice}`: one use or one
  /// section.
  Future<ServerReply> _telemetryChoice(
    ServerRequest request,
    Caller caller,
    String console,
    String homebrew,
    String choice,
  ) async {
    final records = _telemetryOf();
    final key = _telemetryKey(caller, console, homebrew);
    _query(request);
    if (!telemetryUses.contains(choice) &&
        !telemetrySections.contains(choice)) {
      throw ServerProblem.notFound('Neither a use nor a section of telemetry.');
    }
    if (!await records.stopChoice(key, choice)) {
      throw _noTelemetry;
    }
    return _noContent(request);
  }
}
