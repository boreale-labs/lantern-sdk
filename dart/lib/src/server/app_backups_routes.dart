// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The least an app's backup may be: a header, and the tag of an empty chunk.
const int _appBackupLeast = e2eHeader + e2eTag;

/// The forms of what is said of a backup's content (SPEC.md § 9.5).
final RegExp _partId = RegExp(r'^[a-z][a-z0-9_]{0,31}$');
final RegExp _versionSaid = RegExp(r'^[!-~]([ -~]{0,62}[!-~])?$');
final RegExp _listSpace = RegExp(r'^[ \t]+|[ \t]+$');

/// `Lantern-App-Backup-Parts` and `Lantern-App-Version`, both or neither
/// (`null`); 400 otherwise (L-9.5-37).
(List<String>, String)? _told(ServerRequest request) {
  final parts = request.headers['Lantern-App-Backup-Parts'];
  final version = request.headers['Lantern-App-Version'];
  if (parts == null && version == null) {
    return null;
  }
  final ids = [
    for (final id in (parts ?? '').split(',')) id.replaceAll(_listSpace, ''),
  ];
  if (version == null ||
      !_versionSaid.hasMatch(version) ||
      ids.length > 32 ||
      ids.toSet().length != ids.length ||
      !ids.every(_partId.hasMatch)) {
    throw ServerProblem.badRequest(
      'Lantern-App-Backup-Parts is 1 to 32 ids, each once, and goes with '
      'Lantern-App-Version, 1 to 64 printable characters (SPEC.md § 9.5).',
    );
  }
  return (ids, version);
}

/// The routes of the apps' own backups (SPEC.md § 9.5): the caller's account's,
/// and nobody else's, administrators included (L-9.5-4).
extension _AppBackupRoutes on LanternServer {
  /// The routes of the family `app_backups`, for a path of `app-backups/…`.
  List<_Route> _appBackupRoutes(List<String> rest) => switch (rest) {
    [] => [_Route('app_backups', _read, (r, c, s) => _appBackupList(r, c))],
    [final homebrew] when homebrew.isNotEmpty => [
      _Route('app_backups', [
        'POST',
      ], (r, c, s) => _appBackupPost(r, c, homebrew)),
      _Route('app_backups', [
        'DELETE',
      ], (r, c, s) => _appBackupsErase(r, c, homebrew)),
    ],
    [final homebrew, final id] when homebrew.isNotEmpty && id.isNotEmpty => [
      _Route('app_backups', [
        ..._read,
        'DELETE',
      ], (r, c, s) => _appBackupOne(r, c, homebrew, id)),
    ],
    _ => const [],
  };

  AppBackupOptions _appBackupsOf() => _appBackups ?? (throw _notOffered);

  void _checkHomebrew(String homebrew) {
    if (!vocabulary.isHomebrewId(homebrew)) {
      throw ServerProblem.badRequest("Not a homebrew's id (SPEC.md § 8.1).");
    }
  }

  /// Erases what was said of the backups' content, once the server asks none
  /// (L-9.5-36). Called under the lock of these backups.
  Future<void> _eraseUntold() async {
    if (_partsToErase) {
      await _appBackups?.store.forgetParts();
      _partsToErase = false;
    }
  }

  /// The account's, the oldest first. Called under the lock of these backups.
  Future<List<StoredAppBackup>> _appBackupsKept(
    String user,
    String? homebrew,
    String? platform,
  ) async {
    await _eraseUntold();
    return [
      for (final b in await _appBackupsOf().store.backups(user))
        if ((homebrew == null || b.entry.homebrew == homebrew) &&
            (platform == null || b.entry.platform == platform))
          b,
    ];
  }

  Map<String, Object?> _appBackupDocument(AppBackup entry) => {
    'schema': docs.schema,
    ...entry.toJson(),
  };

  /// Erases an account's, whatever the mode (SPEC.md § 5.7, L-5.7-7).
  Future<void> _forgetAppBackups(String name) async {
    final options = _appBackups;
    if (options != null) {
      await _appBackupsLock.run(() async => options.store.forget(name));
    }
  }

  /// `GET <base>/v1/app-backups?homebrew=&platform=`: the newest first.
  Future<ServerReply> _appBackupList(
    ServerRequest request,
    Caller caller,
  ) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final homebrew = q['homebrew'];
    if (homebrew != null) {
      _checkHomebrew(homebrew);
    }
    final user = _owner(caller);
    final page = await _adminPage(
      request,
      q,
      await _appBackupsLock.run(
        () => _appBackupsKept(user, homebrew, platform),
      ),
      (b) => <Object>[-b.seq],
      scopeOf(['app-backups', user, homebrew, platform]),
    );
    return _jsonReply(
      request,
      200,
      AppBackups(
        schema: docs.schema,
        items: [for (final b in page.items) b.entry],
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  /// `POST <base>/v1/app-backups/{homebrew}`: keeps a backup as sent (L-9.5-8),
  /// once it says it is encrypted and begins so: what an app sends in clear by
  /// mistake is not kept, nor said back (L-9.5-5).
  Future<ServerReply> _appBackupPost(
    ServerRequest request,
    Caller caller,
    String homebrew,
  ) async {
    final AppBackupOptions(:store, :limits) = _appBackupsOf();
    _checkHomebrew(homebrew);
    if (_appBackupsMode != AppBackupsMode.open) {
      throw ServerProblem(
        403,
        'forbidden',
        'This server takes no new backup of an app; those it has can be read '
            'and erased.',
      );
    }
    final q = _query(request);
    final platform = _platformOf(request, q, true) ?? '';
    final announced = _announcedDigest(request, '§ 9.5');
    final (scheme, keyId) = _encryptionField(
      request.headers['Lantern-Save-Encryption'] ?? '',
    );
    if (scheme != e2eAppScheme || !_keyId.hasMatch(keyId)) {
      throw ServerProblem.badRequest(
        "An app's backup is encrypted on the device: Lantern-Save-Encryption is "
        '$e2eAppScheme; key_id=<16 hex digits> (SPEC.md § 9.5).',
      );
    }
    // Ignored by a server that asks none (L-9.5-35)
    final told = _appBackupParts == null ? null : _told(request);
    if (told == null && _appBackupParts == AppBackupParts.required) {
      // L-9.5-33
      throw ServerProblem(
        403,
        'forbidden',
        'This server keeps a backup of an app only when it is told what kinds '
            'of data it holds: allow it in the app, or update the app.',
      );
    }
    final data = request.body;
    if (data.length > limits.size) {
      throw ServerProblem(
        413,
        'too_large',
        "An app's backup is ${limits.size} bytes at most here.",
      );
    }
    if (sha256Hex(data) != announced) {
      throw _digestMismatch('The body does not match its Content-Digest.');
    }
    if (data.length < _appBackupLeast || !_beginsAsAppBackup(data, keyId)) {
      throw ServerProblem.badRequest(
        "An app's backup begins with LTNAPP01 and its key id; this one was not "
        'kept.',
      );
    }
    final user = _owner(caller);
    final deviceId = caller.deviceId ?? '';
    final (entry, first) = await _appBackupsLock.run(() async {
      await _eraseUntold();
      // Asked no more since the headers were read: nothing of them is kept
      final said = _appBackupParts == null ? null : told;
      final every = await store.backups(user);
      final same = [
        for (final b in every)
          if (b.entry.homebrew == homebrew &&
              b.entry.platform == platform &&
              b.entry.deviceId == deviceId)
            b.entry,
      ];
      for (final kept in same) {
        if (kept.sha256 == announced) {
          return (kept, false); // the client did not get the answer (L-9.5-9)
        }
      }
      // The oldest of this homebrew, platform and device alone (L-9.5-10)
      final excess = same.length + 1 - limits.kept;
      final going = {
        for (final e in same.take(excess > 0 ? excess : 0)) e.backupId,
      };
      var held = data.length;
      for (final b in every) {
        held += going.contains(b.entry.backupId) ? 0 : b.entry.size;
      }
      if (held > limits.total) {
        throw ServerProblem(
          413,
          'too_large',
          "An account keeps ${limits.total} bytes of apps' backups here: erase "
              'some.',
        );
      }
      final made = AppBackup(
        platform: platform,
        homebrew: homebrew,
        backupId: 'b_${toBase64Url(_random(_pairingGate().auth.entropy, 9))}',
        created: formatRfc3339(_now()),
        size: data.length,
        sha256: announced,
        device: caller.device ?? deviceId,
        deviceId: deviceId,
        encryption: AppEncryption(scheme: e2eAppScheme, keyId: keyId),
        parts: said?.$1,
        appVersion: said?.$2,
      );
      await store.keep(user, made, data);
      if (going.isNotEmpty) {
        await store.drop(user, going);
      }
      return (made, true);
    });
    return _jsonReply(request, first ? 201 : 200, _appBackupDocument(entry));
  }

  bool _beginsAsAppBackup(Uint8List data, String keyId) {
    try {
      return keyIdOf(data, app: true) == keyId;
    } on RefusedBackupException {
      return false;
    }
  }

  /// `DELETE <base>/v1/app-backups/{homebrew}`: every one of a homebrew's, from
  /// every device; 204 even when there was none.
  Future<ServerReply> _appBackupsErase(
    ServerRequest request,
    Caller caller,
    String homebrew,
  ) async {
    _checkHomebrew(homebrew);
    final platform = _platformOf(request, _query(request), false);
    final user = _owner(caller);
    await _appBackupsLock.run(() async {
      final gone = {
        for (final b in await _appBackupsKept(user, homebrew, platform))
          b.entry.backupId,
      };
      if (gone.isNotEmpty) {
        await _appBackupsOf().store.drop(user, gone);
      }
    });
    return _noContent(request);
  }

  /// `GET`, `HEAD` and `DELETE <base>/v1/app-backups/{homebrew}/{backup_id}`.
  Future<ServerReply> _appBackupOne(
    ServerRequest request,
    Caller caller,
    String homebrew,
    String id,
  ) async {
    _checkHomebrew(homebrew);
    final platform = _platformOf(request, _query(request), false);
    final store = _appBackupsOf().store;
    final user = _owner(caller);
    return _appBackupsLock.run(() async {
      final gone = ServerProblem.notFound('No such backup.');
      final kept = await _appBackupsKept(user, homebrew, platform);
      if (!kept.any((b) => b.entry.backupId == id)) {
        throw gone;
      }
      if (request.method == 'DELETE') {
        await store.drop(user, {id});
        return _noContent(request);
      }
      final file = await store.archive(user, id);
      if (file == null) {
        throw gone;
      }
      return _serveFile(request, file);
    });
  }
}

/// What the server's owner says of the apps' own backups, from the server's own
/// pages (SPEC.md § 9.5).
extension AppBackupsAdministration on LanternServer {
  /// Whether they are off, open, or closed to new ones.
  AppBackupsMode get appBackupsMode => _appBackupsMode;

  /// Changes it while the server runs. Nothing kept is erased by it.
  ///
  /// Throws a [DocumentException] for another mode than [AppBackupsMode.off]
  /// without [ServerOptions.appBackups].
  set appBackupsMode(AppBackupsMode mode) {
    if (mode != AppBackupsMode.off && _appBackups == null) {
      throw const DocumentException(
        "the apps' own backups need a store: give appBackups",
        'app_backups',
      );
    }
    _appBackupsMode = mode;
  }

  /// How the server asks what an app's backup holds (SPEC.md § 9.5); `null`
  /// when it takes none of it.
  AppBackupParts? get appBackupParts => _appBackupParts;

  /// Changes [appBackupParts] while the server runs. `null` erases the parts
  /// and versions that the store kept; the backups stay (L-9.5-36).
  ///
  /// Throws a [DocumentException] for another value than `null` without
  /// [ServerOptions.appBackups].
  Future<void> setAppBackupParts(AppBackupParts? parts) async {
    if (parts != null && _appBackups == null) {
      throw const DocumentException(
        "the apps' own backups need a store: give appBackups",
        'app_backups',
      );
    }
    await _appBackupsLock.run(() async {
      _appBackupParts = parts;
      _partsToErase = parts == null && _appBackups != null;
      await _eraseUntold();
    });
  }
}
