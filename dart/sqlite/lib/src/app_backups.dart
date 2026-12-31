// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart'
    show AppBackup, DocumentException;
import 'package:lantern_protocol/server.dart';

import 'file.dart';
import 'folder.dart';

/// The ids that are safe as names of files.
final RegExp _backupId = RegExp(r'^b_[A-Za-z0-9_-]{1,64}$');

/// The apps' own backups in a folder (SPEC.md § 9.5): what `MemoryAppBackups`
/// is, surviving a restart. The folder is the Python library's
/// `FileAppBackups`: `index.json`, their documents, and `data/<backup id>`, the
/// bytes as sent. One server at a time has it open.
///
/// An index of a newer `schema` than this version's reads as no backup at all,
/// and is never written over: every write then answers 503. What an index holds
/// that this version does not know is kept.
final class FileAppBackups implements AppBackupStore {
  final FolderIndex _index;

  FileAppBackups._(this._index);

  /// The folder.
  String get folder => _index.folder;

  /// Whether the index is of a schema this version knows.
  bool get writable => _index.writable;

  /// Opens [folder], made at the first backup when it is not there. Throws a
  /// [DocumentException] for an index that is not one.
  static Future<FileAppBackups> open(String folder) async => FileAppBackups._(
    await FolderIndex.open(
      folder,
      what: "the apps' backups",
      empty: const {'count': 0, 'backups': <Object?>[]},
    ),
  );

  String _data(String backupId) => '$folder/data/$backupId';

  List<Object?> get _entries => _index.list('backups');

  /// The backup of [user] that an entry of the index is, or `null`.
  StoredAppBackup? _of(String user, Object? raw) {
    if (raw is! Map<Object?, Object?> || raw['user'] != user) {
      return null;
    }
    try {
      final entry = AppBackup.fromJson({
        for (final key in AppBackup.keys)
          if (key != 'schema' && raw.containsKey(key)) key: raw[key],
      });
      return switch (raw['seq']) {
        final int seq when _backupId.hasMatch(entry.backupId) =>
          StoredAppBackup(seq, entry),
        _ => null,
      };
    } on FormatException {
      return null;
    }
  }

  @override
  List<StoredAppBackup> backups(String user) => [
    for (final raw in _entries) ?_of(user, raw),
  ];

  @override
  Future<LibraryFile?> archive(String user, String backupId) async {
    for (final StoredAppBackup(:entry) in backups(user)) {
      if (entry.backupId == backupId) {
        final file = await regularFile(_data(backupId));
        return file == null
            ? null
            : LibraryFile(
                size: entry.size,
                sha256: entry.sha256,
                open: file.openRead,
              );
      }
    }
    return null;
  }

  @override
  Future<void> keep(String user, AppBackup entry, Uint8List data) async {
    _index.checkWritable();
    if (!_backupId.hasMatch(entry.backupId)) {
      throw ArgumentError.value(entry.backupId, 'entry', 'not a backup id');
    }
    final path = _data(entry.backupId);
    await replacePrivate(path, data);
    final seq = switch (_index['count']) {
      final int last => last + 1,
      _ => 1,
    };
    final document = entry.toJson();
    try {
      await _index.write({
        'count': seq,
        'backups': [
          ..._entries,
          {
            'user': user,
            'seq': seq,
            for (final key in AppBackup.keys)
              if (key != 'schema' && document.containsKey(key))
                key: document[key],
          },
        ],
      });
    } on Object {
      await File(path).delete(); // bytes that nothing names
      rethrow;
    }
  }

  @override
  Future<void> drop(String user, Set<String> backupIds) =>
      _erase(user, backupIds.contains);

  @override
  Future<void> forget(String user) => _erase(user, (_) => true);

  @override
  Future<void> forgetParts() async {
    // An index of a newer schema is never written over: it lists nothing here
    if (!writable) {
      return;
    }
    var told = false;
    final entries = [
      for (final raw in _entries)
        if (raw is Map<Object?, Object?> &&
            (raw.containsKey('parts') || raw.containsKey('app_version')))
          () {
            told = true;
            return {...raw}
              ..remove('parts')
              ..remove('app_version');
          }()
        else
          raw,
    ];
    if (told) {
      await _index.write({'backups': entries});
    }
  }

  Future<void> _erase(String user, bool Function(String) chosen) async {
    _index.checkWritable();
    final kept = <Object?>[];
    final gone = <String>[];
    for (final raw in _entries) {
      final id = _of(user, raw)?.entry.backupId;
      if (id != null && chosen(id)) {
        gone.add(id);
      } else {
        kept.add(raw);
      }
    }
    if (gone.isEmpty) {
      return;
    }
    // The bytes first: a crash here leaves an entry to erase again, never bytes
    for (final id in gone) {
      await eraseFile(_data(id));
    }
    await _index.write({'backups': kept});
  }
}
