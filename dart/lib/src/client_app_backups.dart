// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// The largest backup of an app that a server may take (SPEC.md § 9.5).
const int _appBackupMost = 64 << 20;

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
  Future<AppBackup> sendAppBackup(
    String homebrew,
    Uint8List sealed, {
    String? platform,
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
    final most = hello?.limits?.appBackupSize;
    if (most != null && sealed.length > most) {
      throw DocumentException(
        "an app's backup is $most bytes at most on this server, not "
        '${sealed.length}',
      );
    }
    // The scheme and the key's id, and nothing else about it (L-9.5-3)
    final call = _Call('app backup', path)
      ..method = 'POST'
      ..query = Client._platformQuery(platform)
      ..statuses = const [200, 201]
      ..body = sealed
      ..headers.addAll([
        ('Content-Type', 'application/octet-stream'),
        ('Content-Digest', contentDigest(sealed)),
        ('Lantern-Save-Encryption', encryptionHeader(keyId, app: true)),
      ]);
    return _document(
      (await _send(call)).body,
      'app backup',
      AppBackup.fromJson,
    );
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
    final sink = MemorySink();
    await download(
      '${_v1(path)}?platform=${quote(backup.platform)}',
      sink,
      Expected(sha256: backup.sha256, size: backup.size),
      resume: false,
    );
    return decryptBackup(key, sink.bytes, homebrew: homebrew);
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
