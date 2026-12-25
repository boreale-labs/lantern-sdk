// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// Where a console's telemetry for an app is; refused for ids no server takes.
String _telemetryPath(String console, String homebrew, [String? choice]) {
  if (!isConsoleId(console)) {
    throw const DocumentException(
      "a console's id is 22 to 64 letters, digits, '_' and '-': see "
          'newConsoleId',
      'console',
    );
  }
  if (!isHomebrewId(homebrew)) {
    throw const DocumentException("not a homebrew's id", 'homebrew');
  }
  if (choice != null &&
      !telemetryUses.contains(choice) &&
      !telemetrySections.contains(choice)) {
    throw const DocumentException(
      'neither a use nor a section of telemetry',
      'choice',
    );
  }
  final path = '/telemetry/${quote(console)}/${quote(homebrew)}';
  return choice == null ? path : '$path/$choice';
}

/// Telemetry (SPEC.md § 5.10, scope `account`): what this console says of
/// itself, once its user agreed. A [TelemetryPlan] says what to ask them and
/// makes the document.
extension ClientTelemetry on Client {
  /// One page of what the server keeps of the account's consoles, the last
  /// received first.
  Future<TelemetryEntries> telemetry([
    AdminList list = const AdminList(),
  ]) async => _document(
    (await _send(_adminList('telemetry', '/telemetry', list))).body,
    'telemetry',
    TelemetryEntries.fromJson,
  );

  /// All that the server keeps of the account's consoles, page by page.
  Future<List<TelemetryEntry>> allTelemetry([
    AdminList list = const AdminList(),
  ]) => _adminPages<TelemetryEntries, TelemetryEntry>(
    'telemetry',
    list,
    telemetry,
    (p) => (p.items, p.next),
  );

  /// What the server keeps of a [console] for the app [homebrew], its document
  /// in `telemetry`; a [ProblemException] of 404 when there is none.
  Future<TelemetryEntry> telemetryEntry(String console, String homebrew) async {
    final call = _Call('telemetry', _telemetryPath(console, homebrew));
    return _document(
      (await _send(call)).body,
      'telemetry',
      TelemetryEntry.fromJson,
    );
  }

  /// What to ask the user and what may be sent, by what this server announces
  /// and the agreement the app kept.
  Future<TelemetryPlan> planTelemetry([TelemetryAgreement? agreed]) async =>
      TelemetryPlan.of(hello ?? await handshake(), agreed);

  /// Sends a document that [TelemetryPlan.document] made, in place of the last
  /// one: once a day at most, unless its user changed a choice (L-5.10-24).
  ///
  /// Nothing leaves when the server does not announce telemetry, or for more
  /// than [agreed] holds ([ConsentRequiredException]), nor above
  /// `limits.telemetry_size` ([DocumentException]).
  ///
  /// Keep `agreed.taking(entry)`: what its user stopped elsewhere is their
  /// choice here too. A [ProblemKind.gone] says that they stopped it all: keep
  /// `agreed.ended()`, and do not ask again (L-5.10-32).
  Future<TelemetryEntry> sendTelemetry(
    String console,
    String homebrew,
    Telemetry document,
    TelemetryAgreement agreed, {
    String? platform,
  }) async {
    final path = _telemetryPath(console, homebrew);
    if (platform == null && _options.platform == null) {
      throw const DocumentException(
        'telemetry needs a platform (SPEC.md § 4.3)',
        'platform',
      );
    }
    final server = hello ?? await handshake();
    final send = TelemetryPlan.of(server, agreed).send;
    if (send == null) {
      throw const ConsentRequiredException(
        'no telemetry leaves: the server does not offer it, or its user did '
        'not agree',
      );
    }
    // Checked again: what goes beyond the agreement, or what the server
    // announces, does not leave.
    final checked = readTelemetry(document.toJson());
    final body = <String, Object?>{'schema': schema, ...checked.toJson()};
    if (checked.consent != agreed.consent ||
        !checked.uses.every(send.uses.contains) ||
        telemetrySections.any(
          (s) =>
              body.containsKey(s) &&
              (!send.sections.contains(s) ||
                  !sectionsRead(checked.uses).contains(s)),
        ) ||
        (checked.uses.contains('rankings') &&
            checked.rankingsAccounts != send.rankingsAccounts) ||
        (checked.uses.contains('history') &&
            longerHistory(checked.historyDays, send.historyDays))) {
      throw const ConsentRequiredException(
        'this telemetry is not what its user agreed to: make it with '
        'TelemetryPlan.document',
      );
    }
    final bytes = _json(body);
    final most = server.limits?.telemetrySize;
    if (most != null && bytes.length > most) {
      throw DocumentException(
        'a telemetry document is $most bytes at most on this server, not '
            '${bytes.length}',
        'telemetry',
      );
    }
    final call = _Call('telemetry', path)
      ..method = 'PUT'
      ..query = Client._platformQuery(platform)
      ..statuses = const [200, 201]
      ..body = bytes
      ..jsonBody = true;
    return _document(
      (await _send(call)).body,
      'telemetry',
      TelemetryEntry.fromJson,
    );
  }

  /// Stops the telemetry of a [console] for the app [homebrew], and erases what
  /// the server kept of it: all of it, or one use or section with [choice] (a
  /// [ProblemException] of 404 without such an entry). Send nothing before the
  /// server was told (L-5.10-12).
  Future<void> stopTelemetry(
    String console,
    String homebrew, [
    String? choice,
  ]) => _adminDelete('telemetry', _telemetryPath(console, homebrew, choice));

  /// Stops the telemetry of every console and app of the account, and erases
  /// all that the server kept of it.
  Future<void> stopAllTelemetry() => _adminDelete('telemetry', '/telemetry');
}
