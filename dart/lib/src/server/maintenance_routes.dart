// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The families the callers that hold their scope are offered (SPEC.md § 4.2).
const List<String> _scopedFamilies = <String>[
  'library',
  'titles',
  'changes',
  'sections',
  'homebrew',
  'cheats',
  'saves',
  'encrypted_saves',
  'requests',
  'admin',
  'account',
  'messages',
  'app_backups',
  'telemetry',
  'events',
  'sync',
  'peers',
  'deltas',
  'queue',
  'offline',
  'groups',
];

/// What a maintenance of the server closes, and what it says of itself (SPEC.md
/// § 4.4).
extension _MaintenanceRoutes on LanternServer {
  void _announceMaintenance(bool active, Duration spread) {
    try {
      _record('maintenance', {'active': active, 'spread': spread.inSeconds});
    } on Object catch (error) {
      // Events that cannot be written neither end nor keep a maintenance
      _onError?.call(
        ServerRequest(method: 'EVENT', path: '$base/v1/events'),
        error,
      );
    }
  }

  bool _goesOn(PlannedMaintenance planned, Caller caller, String family) =>
      (planned.admin && caller.scopes.contains('admin')) ||
      planned.open.contains(family);

  /// Whether a maintenance under way closes the family to this caller.
  bool _closes(Caller caller, String family) {
    final planned = maintenance.active ? maintenance.planned : null;
    return planned != null && !_goesOn(planned, caller, family);
  }

  /// The features the handshake says to this caller (SPEC.md § 4.2).
  Map<String, int> _featuresOf(Caller caller) => {
    for (final f in vocabulary.families) f: 0,
    for (final family in _scopedFamilies)
      if (_offers(family) &&
          (family != 'offline' || _hasAKey(caller)) && // L-27-1
          (family != 'groups' || _hasAKey(caller)) && // L-28-2
          _allows(caller, _scopeHere(family)))
        family: docs.schema,
    // Whoever reaches the server may pair, with a key (SPEC.md § 4.2).
    if (_gate != null) ...{'pairing': docs.schema, 'signatures': docs.schema},
  };

  /// The handshake's `maintenance` as this caller reads it (`null`: nothing to
  /// say), and its text's language. To who is offered nothing beyond pairing,
  /// only that one is under way (L-4.4-6).
  (Maintenance?, String?) _maintenanceFor(
    Caller caller,
    List<String> languages, [
    Map<String, int>? features,
  ]) {
    final document = maintenance.document();
    if (document == null) {
      return (null, null);
    }
    final (:planned, :said) = document;
    final offered = [
      for (final f in (features ?? _featuresOf(caller)).entries)
        if (f.value > 0) f.key,
    ];
    if (offered.every((f) => f == 'pairing' || f == 'signatures')) {
      return (
        said.active ? Maintenance(active: true, retry: said.retry) : null,
        null,
      );
    }
    final words = planned.wordsFor(languages, _language);
    return (
      Maintenance(
        active: said.active,
        start: said.start,
        end: said.end,
        text: words?.$1,
        open: said.active
            ? [
                for (final f in offered)
                  if (_goesOn(planned, caller, f)) f,
              ]
            : null,
        retry: said.retry,
      ),
      words?.$2,
    );
  }

  /// Throws the 503 of a maintenance that closes the family to this caller
  /// (L-4.4-3), but for a [file] begun before, of which [length] bytes are asked.
  void _checkFamily(
    ServerRequest request,
    Caller caller,
    String family, [
    String? file,
    int length = 0,
  ]) {
    if (file != null) {
      final who = _slotKey(request);
      if (!maintenance.active) {
        if (length > 0) {
          maintenance.reads(who, file, length);
        }
        return;
      }
      if (maintenance.begun(who, file)) {
        return;
      }
    }
    if (_closes(caller, family)) {
      final (said, language) = _maintenanceFor(caller, _languages(request));
      // Or it has just ended
      if (said != null && said.active) {
        throw ServerProblem.inMaintenance(said, language);
      }
    }
  }
}
