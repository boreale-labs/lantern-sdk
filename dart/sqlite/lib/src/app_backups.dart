// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart'
    show AppBackup, DocumentException, JsonObject;
import 'package:lantern_protocol/server.dart';

import 'file.dart';

/// The schema of `index.json`.
const int _schema = 1;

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
  /// The folder.
  final String folder;

  JsonObject _index;

  /// Whether the index is of a schema this version knows.
  final bool writable;

  FileAppBackups._(this.folder, this._index, {required this.writable});

  /// Opens [folder], made at the first backup when it is not there. Throws a
  /// [DocumentException] for an index that is not one.
  static Future<FileAppBackups> open(String folder) async {
    final file = File('$folder/index.json');
    final String text;
    try {
      text = await file.readAsString();
    } on PathNotFoundException {
      return FileAppBackups._(folder, const {
        'schema': _schema,
        'count': 0,
        'backups': <Object?>[],
      }, writable: true);
    }
    final Object? index;
    try {
      index = jsonDecode(text);
    } on FormatException catch (e) {
      throw DocumentException('not JSON (${e.message})', file.path);
    }
    if (index case {'schema': final int schema}) {
      return FileAppBackups._(folder, {
        for (final MapEntry(:key, :value) in index.entries) '$key': value,
      }, writable: schema <= _schema);
    }
    throw DocumentException('an object with an integer schema', file.path);
  }

  String _data(String backupId) => '$folder/data/$backupId';

  List<Object?> get _entries => switch (_index['backups']) {
    final List<Object?> entries when writable => entries,
    _ => const [],
  };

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

  /// Writes the index with [changes], then holds it: one that could not be
  /// written changes nothing.
  Future<void> _write(JsonObject changes) async {
    final next = {..._index, ...changes};
    await replacePrivate('$folder/index.json', utf8.encode(jsonEncode(next)));
    _index = next;
  }

  void _checkWritable() {
    if (!writable) {
      throw ServerProblem.unavailable(
        "The index of the apps' backups is of a newer schema than this server: "
        'it keeps none now.',
        3600,
      );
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
        final file = File(_data(backupId));
        final type = await FileSystemEntity.type(file.path, followLinks: false);
        return type != FileSystemEntityType.file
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
    _checkWritable();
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
      await _write({
        'count': seq,
        'backups': [
          ..._entries,
          {
            'user': user,
            'seq': seq,
            for (final key in AppBackup.keys)
              if (key != 'schema') key: document[key],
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

  Future<void> _erase(String user, bool Function(String) chosen) async {
    _checkWritable();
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
      try {
        await File(_data(id)).delete();
      } on PathNotFoundException {
        // Already gone
      }
    }
    await _write({'backups': kept});
  }
}
