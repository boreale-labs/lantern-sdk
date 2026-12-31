// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// The largest backup of an app that a server may take (SPEC.md § 9.5).
const int _appBackupMost = 64 << 20;

/// The form of an id of a kind of data a backup holds (SPEC.md § 9.5).
final RegExp _appPartId = RegExp(r'^[a-z][a-z0-9_]{0,31}$');

/// The form of an app's version, as it is said with a backup.
final RegExp _appVersionForm = RegExp(r'^[!-~]([ -~]{0,62}[!-~])?$');

/// Where the backups of a homebrew are, or one of them.
String _appBackupPath(String homebrew, [String? backupId]) {
  if (!isHomebrewId(homebrew)) {
    throw const DocumentException("not a homebrew's id", 'homebrew');
  }
  final path = '/app-backups/${quote(homebrew)}';
  if (backupId == null) {
    return path;
  }
  // `.` and `..` would name another route
  if (!coreId.hasMatch(backupId) || backupId == '.' || backupId == '..') {
    throw const DocumentException("not a backup's id", 'backup_id');
  }
  return '$path/${quote(backupId)}';
}

/// Which of the account's own backups of its apps to list.
final class AppBackupFilter {
  /// Only those of the homebrew of this id.
  final String? homebrew;

  /// Only those of this platform; the client's own when `null`, or every one's
  /// when it has none.
  final String? platform;

  /// The page.
  final AdminList list;

  /// Which backups to list.
  const AppBackupFilter({
    this.homebrew,
    this.platform,
    this.list = const AdminList(),
  });
}

/// An app's own backups (SPEC.md § 9.5, scope `app_backups`): what a homebrew
/// holds of its user, always encrypted on the device with a [SaveKey], kept on a
/// server that cannot read it.
extension ClientAppBackups on Client {
  /// One page of the account's own backups of its apps, the newest first.
  Future<AppBackups> appBackups([
    AppBackupFilter options = const AppBackupFilter(),
  ]) async {
    final homebrew = options.homebrew;
    if (homebrew != null) {
      _appBackupPath(homebrew);
    }
    final call = _adminList('app backups', '/app-backups', options.list);
    call.query = [
      ...Client._platformQuery(options.platform),
      if (homebrew != null) ('homebrew', homebrew),
      ...call.query,
    ];
    return _document(
      (await _send(call)).body,
      'app backups',
      AppBackups.fromJson,
    );
  }

  /// All of them, page by page.
  Future<List<AppBackup>> allAppBackups([
    AppBackupFilter options = const AppBackupFilter(),
  ]) => _adminPages<AppBackups, AppBackup>(
    'app backups',
    options.list,
    (list) => appBackups(
      AppBackupFilter(
        homebrew: options.homebrew,
        platform: options.platform,
        list: list,
      ),
    ),
    (p) => (p.items, p.next),
  );

  /// Whether an app may send its backups here: `false` where the server does not
  /// offer them, and where it is closed to new ones (`offers('app_backups')` is
  /// then `true`: those it has can still be read and erased).
  Future<bool> appBackupsOpen() async =>
      await offers('app_backups') && hello?.limits?.appBackupsNew != false;

  /// How the server asks what an app's backup holds (SPEC.md § 9.5); `null`
  /// when it takes none of it, or says a value this version does not know:
  /// offer nothing. Where it asks, say that the server will read the kinds of
  /// data and the app's version, and name the kinds (L-9.5-27); ask again
  /// before the next backup once it asks more than when the user answered
  /// (L-9.5-29).
  Future<AppBackupParts?> appBackupParts() async {
    if (_hello == null) {
      await handshake();
    }
    final asked = hello?.limits?.appBackupParts;
    for (final level in AppBackupParts.values) {
      if (level.name == asked) {
        return level;
      }
    }
    return null;
  }

  /// Sends an app's own backup, which [encryptBackup] sealed for this
  /// [homebrew]: this never takes the content nor the key. After a cut, send the
  /// same [sealed] again, never a new encryption of it: the server answers with
  /// the one it has (L-9.5-9).
  ///
  /// Nothing leaves, and a [DocumentException] is thrown, when the server does
  /// not take it ([appBackupsOpen]) or it is above `limits.app_backup_size`; a
  /// [RefusedBackupException] when [sealed] is not encrypted so.
  ///
  /// An app asks its user before the first one, naming the server (L-9.5-12),
  /// and puts no token and no key in it (L-9.5-13).
  ///
  /// [parts] (ids of kinds of data, never a name, a count or a size) and
  /// [appVersion] are given only once the user agreed, for this server
  /// (L-9.5-26, L-9.5-30), both or neither; they leave only when
  /// [appBackupParts] is not `null`. At [AppBackupParts.required], nothing is
  /// sent without them. A [DocumentException] says so, or that one is not of
  /// its form. After a 403 `forbidden`, the handshake is read again, the server
  /// perhaps asking more now.
  Future<AppBackup> sendAppBackup(
    String homebrew,
    Uint8List sealed, {
    String? platform,
    List<String>? parts,
    String? appVersion,
  }) async {
    final path = _appBackupPath(homebrew);
    if (platform == null && _options.platform == null) {
      throw const DocumentException(
        "an app's backup needs a platform (SPEC.md § 4.3)",
        'platform',
      );
    }
    if (!await offers('app_backups')) {
      throw const DocumentException(
        "the server does not offer this account the apps' own backups",
      );
    }
    if (!await appBackupsOpen()) {
      throw const DocumentException(
        'the server takes no new backup of an app; those it has can be read '
        'and erased',
      );
    }
    final keyId = keyIdOf(sealed, app: true);
    if (sealed.length < e2eHeader + e2eTag) {
      throw const RefusedBackupException('not a whole encrypted backup');
    }
    final asked = await appBackupParts();
    final told = <(String, String)>[];
    if (parts != null || appVersion != null) {
      // L-9.5-30, L-9.5-31
      final ids = [...?parts];
      if (appVersion == null ||
          !_appVersionForm.hasMatch(appVersion) ||
          ids.isEmpty ||
          ids.length > 32 ||
          ids.toSet().length != ids.length ||
          !ids.every(_appPartId.hasMatch)) {
        throw const DocumentException(
          'parts are 1 to 32 ids, each once, with appVersion, 1 to 64 '
              'printable characters',
          'parts',
        );
      }
      if (asked != null) {
        told.addAll([
          ('Lantern-App-Backup-Parts', ids.join(', ')),
          ('Lantern-App-Version', appVersion),
        ]);
      }
    }
    if (told.isEmpty && asked == AppBackupParts.required) {
      // L-9.5-28
      throw const DocumentException(
        'the server keeps no backup of an app unless told what kinds of data it '
            'holds',
        'parts',
      );
    }
    final most = hello?.limits?.appBackupSize;
    if (most != null && sealed.length > most) {
      throw DocumentException(
        "an app's backup is $most bytes at most on this server, not "
        '${sealed.length}',
      );
    }
    // The scheme and the key's id, and what the server asks and the user agreed
    // to say, and nothing else about it (L-9.5-3, L-9.5-26)
    final call = _Call('app backup', path)
      ..method = 'POST'
      ..query = Client._platformQuery(platform)
      ..statuses = const [200, 201]
      ..body = sealed
      ..headers.addAll([
        ('Content-Type', 'application/octet-stream'),
        ('Content-Digest', contentDigest(sealed)),
        ('Lantern-Save-Encryption', encryptionHeader(keyId, app: true)),
        ...told,
      ]);
    final _Reply reply;
    try {
      reply = await _send(call);
    } on ProblemException catch (error) {
      if (error.kind == ProblemKind.forbidden) {
        try {
          await handshake();
        } on LanternException {
          // best effort: the refusal is the error
        }
      }
      rethrow;
    }
    return _document(reply.body, 'app backup', AppBackup.fromJson);
  }

  /// What a [backup] of [homebrew] holds: its key's id compared before anything
  /// is downloaded (L-9.5-15), its bytes checked against its `size` and
  /// `sha256`, then opened with [key].
  ///
  /// Throws a [RefusedBackupException] for a backup of another homebrew, scheme
  /// or key, or one that does not open whole: nothing of it is given; any error
  /// of [Client.download]. An app asks its user before it replaces what the
  /// device holds (L-9.5-18).
  Future<Uint8List> openAppBackup(
    String homebrew,
    AppBackup backup,
    SaveKey key,
  ) async {
    final url = await _appBackupAddress(homebrew, backup, key);
    final sink = MemorySink();
    await download(
      url,
      sink,
      Expected(sha256: backup.sha256, size: backup.size),
      resume: false,
    );
    return decryptBackup(key, sink.bytes, homebrew: homebrew);
  }

  /// A [backup] of [homebrew] read in part, to restore one kind of data without
  /// the rest (SPEC.md § 9.5): the header and the last chunk are read by ranges
  /// and opened; [AppBackupReader.read] then gives any bytes of what it holds,
  /// fetching the chunks that hold them.
  ///
  /// Throws as [openAppBackup] does, and an [UnexpectedResponseException] for an
  /// answer that is not the range asked for.
  Future<AppBackupReader> appBackupReader(
    String homebrew,
    AppBackup backup,
    SaveKey key,
  ) async {
    final url = await _appBackupAddress(homebrew, backup, key);
    final expected = Expected(sha256: backup.sha256, size: backup.size);
    final count = appChunkCount(backup.size);
    final (start, end) = appChunkRange(backup.size, count - 1);
    final Uint8List head;
    final Uint8List last;
    if (count == 1) {
      final whole = await _appRange(url, expected, 0, end);
      head = Uint8List.sublistView(whole, 0, e2eHeader);
      last = Uint8List.sublistView(whole, e2eHeader);
    } else {
      head = await _appRange(url, expected, 0, e2eHeader - 1);
      last = await _appRange(url, expected, start, end);
    }
    final chunks = await AppBackupChunks.open(
      key,
      head,
      backup.size,
      last,
      homebrew: homebrew,
    );
    return AppBackupReader._(this, url, expected, chunks);
  }

  /// Where the file of [backup] is, once all that can be checked before a byte
  /// is asked for was.
  Future<String> _appBackupAddress(
    String homebrew,
    AppBackup backup,
    SaveKey key,
  ) async {
    final path = _appBackupPath(homebrew, backup.backupId);
    if (backup.homebrew != homebrew) {
      throw const RefusedBackupException('a backup of another homebrew');
    }
    final encryption = backup.encryption;
    if (encryption.scheme != e2eAppScheme) {
      throw const RefusedBackupException(
        'not a backup encrypted with $e2eAppScheme',
      );
    }
    if (encryption.keyId != key.keyId) {
      throw RefusedBackupException(
        'a backup of the key ${clip(encryption.keyId, 32)}, not of '
        '${key.keyId}',
      );
    }
    if (backup.size < 0 || backup.size > _appBackupMost) {
      throw const RefusedBackupException(
        "an app's backup is $_appBackupMost bytes at most",
      );
    }
    if (_base == null) {
      await handshake();
    }
    return '${_v1(path)}?platform=${quote(backup.platform)}';
  }

  /// The bytes [start] to [end], inclusive, of the server's file at [url],
  /// whole in memory; waited for as a download is.
  Future<Uint8List> _appRange(
    String url,
    Expected expected,
    int start,
    int end,
  ) => _told(() async {
    final later = Later(_patience, () => 0);
    final who = _Taker();
    while (true) {
      try {
        await _enter(_fileFamily(url));
        await _waitTurn(who, expected.sha256, url);
        final response = await _openRange(url, expected, start, end);
        _line.served(who);
        return await _exactly(response, end - start + 1, url);
      } on ProblemException catch (error) {
        if (_isQueued(error) && _queues(url)) {
          if (identical(error, who.gaveUp)) {
            rethrow;
          }
          continue;
        }
        if (_inMaintenance(error)) {
          await _waitOver(expected.sha256, url, error);
          continue;
        }
        final wait = later.holds(url, error, server: true);
        if (wait == null) {
          rethrow;
        }
        await _pause(expected.sha256, Source.server, error.pace, wait);
      } finally {
        _line.release(who);
      }
    }
  });

  /// The [length] bytes of a range's body, no more and no fewer.
  Future<Uint8List> _exactly(Response response, int length, String url) async {
    final out = BytesBuilder(copy: false);
    try {
      await for (final part in response.body) {
        out.add(part);
        if (out.length > length) {
          break;
        }
      }
    } on LanternException {
      rethrow;
    } on Object catch (error) {
      throw TransportException('$url: the connection failed: $error');
    }
    if (out.length != length) {
      throw UnexpectedResponseException(
        'a range of $url: ${out.length} bytes, not $length',
        response.status,
      );
    }
    return out.takeBytes();
  }

  /// Erases a [backup].
  Future<void> deleteAppBackup(AppBackup backup) async => _adminDelete(
    'app backup',
    _appBackupPath(backup.homebrew, backup.backupId),
    Client._platformQuery(backup.platform),
  );

  /// Erases every backup the account has of a [homebrew], from every device: on
  /// [platform], the client's own when `null`, or on all when it has none. No
  /// error when there was none.
  Future<void> deleteAppBackups(String homebrew, {String? platform}) async =>
      _adminDelete(
        'app backups',
        _appBackupPath(homebrew),
        Client._platformQuery(platform),
      );
}

/// What [ClientAppBackups.appBackupReader] gives: random access to what a backup
/// holds, fetched and opened chunk by chunk. Restore a part only once its
/// digest, read from inside the backup, matches what was read (L-9.5-25).
final class AppBackupReader {
  final Client _client;
  final String _url;
  final Expected _expected;
  final AppBackupChunks _chunks;
  final Map<int, Uint8List> _opened;

  AppBackupReader._(this._client, this._url, this._expected, this._chunks)
    : _opened = {_chunks.count - 1: _chunks.last};

  /// The bytes the backup holds.
  int get size => _chunks.contentSize;

  /// [length] bytes from [offset] of what the backup holds, fewer at its end.
  /// Only the chunks not opened yet are fetched, those that follow one another
  /// in one request.
  ///
  /// Throws a [RefusedBackupException] when a chunk does not open, then and
  /// ever after: nothing of the backup is restored. Throws a [RangeError] for a
  /// negative [offset] or [length].
  Future<Uint8List> read(int offset, int length) async {
    RangeError.checkNotNegative(offset, 'offset');
    RangeError.checkNotNegative(length, 'length');
    _chunks.checkStillOpens();
    final end = length > size - offset ? size : offset + length;
    if (offset >= end) {
      return Uint8List(0);
    }
    final first = offset ~/ e2eChunk;
    final last = (end - 1) ~/ e2eChunk;
    var index = first;
    while (index <= last) {
      if (_opened.containsKey(index)) {
        index++;
        continue;
      }
      var stop = index;
      while (stop < last && !_opened.containsKey(stop + 1)) {
        stop++;
      }
      final (begin, _) = appChunkRange(_chunks.size, index);
      final (_, finish) = appChunkRange(_chunks.size, stop);
      final sealed = await _client._appRange(_url, _expected, begin, finish);
      for (; index <= stop; index++) {
        final (a, z) = appChunkRange(_chunks.size, index);
        _opened[index] = await _chunks.chunk(
          index,
          Uint8List.sublistView(sealed, a - begin, z - begin + 1),
        );
      }
    }
    _chunks.checkStillOpens();
    final out = BytesBuilder(copy: false);
    for (var i = first; i <= last; i++) {
      out.add(_opened[i]!);
    }
    final from = offset - first * e2eChunk;
    return Uint8List.sublistView(out.takeBytes(), from, from + end - offset);
  }
}
