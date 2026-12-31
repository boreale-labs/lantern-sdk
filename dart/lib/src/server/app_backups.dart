// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The apps' own backups (SPEC.md § 9.5): what a homebrew holds of its user,
/// encrypted on the device under a key this server never has.
library;

import 'dart:async';
import 'dart:typed_data';

import '../documents.dart' show AppBackupParts;
import '../generated/models.dart' show AppBackup;
import 'library.dart' show LibraryFile;

/// What a server's owner says of the apps' own backups.
enum AppBackupsMode {
  /// The family is at 0 (L-9.5-1): what is kept stays, and is given to nobody.
  off,

  /// The accounts with the scope `app_backups` send, read and erase theirs.
  open,

  /// No new one is taken (L-9.5-22); those kept are listed, given and erased.
  closed,
}

/// The limits of the apps' own backups: the defaults are 8 MiB, 10 and 256 MiB.
final class AppBackupLimits {
  /// The largest one, 1 to 64 MiB (`limits.app_backup_size`).
  final int size;

  /// How many are kept per homebrew, platform and device
  /// (`limits.app_backups_kept`).
  final int kept;

  /// The bytes one account keeps in all: 413 beyond, and nothing is dropped to
  /// make room.
  final int total;

  /// Limits of the apps' own backups.
  const AppBackupLimits({
    this.size = 8 << 20,
    this.kept = 10,
    this.total = 256 << 20,
  });

  /// What these limits are not allowed to be, as a field and what it wants;
  /// `null` when they are what SPEC.md allows.
  (String, String)? get problem {
    if (size < 1 << 20 || size > 64 << 20) {
      return ('app_backups.limits.size', '1 to 64 MiB (SPEC.md § 9.5)');
    }
    if (kept < 1) {
      return ('app_backups.limits.kept', '1 or more');
    }
    if (total < size) {
      return ('app_backups.limits.total', 'the size of the largest or more');
    }
    return null;
  }
}

/// A backup, as kept: its document, and its order.
final class StoredAppBackup {
  /// Its order, which the store gives and never gives again.
  final int seq;

  /// Its document, without the `schema` a reply adds.
  final AppBackup entry;

  /// A backup.
  const StoredAppBackup(this.seq, this.entry);
}

/// Where a server keeps the apps' own backups. It keeps bytes and documents, and
/// has nothing to open them with: the server does the protocol's work (what a
/// backup must begin with, the digests, the limits, the same bytes sent again,
/// the oldest dropped), one request at a time, so a store need not be safe
/// against itself. [MemoryAppBackups] holds them in memory. What a store throws
/// makes the server answer 500.
abstract interface class AppBackupStore {
  /// The account's backups, of every homebrew, the oldest kept first.
  FutureOr<List<StoredAppBackup>> backups(String user);

  /// A backup's bytes, as sent; `null` when the account has none of that id.
  FutureOr<LibraryFile?> archive(String user, String backupId);

  /// Keeps a new backup.
  FutureOr<void> keep(String user, AppBackup entry, Uint8List data);

  /// Erases backups of the account, their bytes with them; an id it has not is
  /// nothing.
  FutureOr<void> drop(String user, Set<String> backupIds);

  /// Erases every backup of an account (SPEC.md § 5.7).
  FutureOr<void> forget(String user);

  /// Erases the parts and versions kept of every backup, of every account; the
  /// backups stay (SPEC.md § 9.5). Called when the server asks none, at its
  /// start too; a store that may not be written to leaves them.
  FutureOr<void> forgetParts();
}

/// The apps' own backups served: where they are kept, what the server's owner
/// says of them and their limits. Give it to [ServerOptions.appBackups].
final class AppBackupOptions {
  /// Where they are kept.
  final AppBackupStore store;

  /// What the server's owner says of them, [AppBackupsMode.off] until they do;
  /// [LanternServer.appBackupsMode] changes it while the server runs.
  final AppBackupsMode mode;

  /// The limits.
  final AppBackupLimits limits;

  /// How the server asks what a backup holds; `null`, the default, takes none
  /// of it and erases what [store] kept.
  /// [LanternServer.setAppBackupParts] changes it while the server runs.
  final AppBackupParts? parts;

  /// Backups kept in [store].
  const AppBackupOptions(
    this.store, {
    this.mode = AppBackupsMode.off,
    this.limits = const AppBackupLimits(),
    this.parts,
  });
}

/// An [AppBackupStore] in memory, for tests, demos and small servers.
final class MemoryAppBackups implements AppBackupStore {
  final Map<String, List<(StoredAppBackup, Uint8List)>> _kept =
      <String, List<(StoredAppBackup, Uint8List)>>{};
  int _seq = 0;

  /// An empty store.
  MemoryAppBackups();

  List<(StoredAppBackup, Uint8List)> _of(String user) =>
      _kept[user] ?? const <(StoredAppBackup, Uint8List)>[];

  @override
  List<StoredAppBackup> backups(String user) => [
    for (final (backup, _) in _of(user)) backup,
  ];

  @override
  LibraryFile? archive(String user, String backupId) {
    for (final (backup, data) in _of(user)) {
      if (backup.entry.backupId == backupId) {
        return LibraryFile.fromBytes(data);
      }
    }
    return null;
  }

  @override
  void keep(String user, AppBackup entry, Uint8List data) => _kept
      .putIfAbsent(user, () => <(StoredAppBackup, Uint8List)>[])
      .add((StoredAppBackup(++_seq, entry), Uint8List.fromList(data)));

  @override
  void drop(String user, Set<String> backupIds) =>
      _kept[user]?.removeWhere((b) => backupIds.contains(b.$1.entry.backupId));

  @override
  void forget(String user) => _kept.remove(user);

  @override
  void forgetParts() {
    for (final kept in _kept.values) {
      for (var i = 0; i < kept.length; i++) {
        final (StoredAppBackup(:seq, :entry), data) = kept[i];
        final document = entry.toJson()
          ..remove('parts')
          ..remove('app_version');
        kept[i] = (StoredAppBackup(seq, AppBackup.fromJson(document)), data);
      }
    }
  }
}
