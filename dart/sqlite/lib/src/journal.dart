// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:math';

import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    platform TEXT NOT NULL
)
''';

/// The changes of a library in a SQLite file (SPEC.md § 6.4, § 7.3): what
/// `MemoryJournal` is, surviving a restart. The positions keep growing and the
/// epoch stays the same for the life of the file, so that a client's `since`
/// token stays good.
///
/// A `MemoryLibrary` takes it as its `log`; a library that is a database of its
/// own records its changes in it, and answers `Journal` from it.
///
/// The server's `ServerOptions.secret` seals the tokens: give the same one each
/// time, or they are refused.
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteJournal implements ChangeLog {
  final StoreFile _file;

  /// How many changes are kept: a token older than the last [keep] is gone, 410.
  final int keep;

  @override
  late final String epoch;

  /// Opens the file at [path], made when it is not there, for the last [keep]
  /// changes. Throws a [StoreSchemaException] for one written by a newer
  /// version, and a `FileSystemException` for a link.
  factory SqliteJournal.open(String path, {int keep = 10000}) {
    if (keep < 1) {
      throw ArgumentError.value(keep, 'keep', '1 or more');
    }
    final file = StoreFile.open(
      path,
      what: 'journal',
      schema: 1,
      tables: _tables,
    );
    try {
      return SqliteJournal._(file, keep);
    } on Object {
      file.close();
      rethrow;
    }
  }

  SqliteJournal._(this._file, this.keep) {
    epoch = _file.write(() {
      _file.execute(
        'INSERT OR IGNORE INTO meta VALUES '
        "('epoch', lower(hex(randomblob(4)))), ('seq', '0'), ('floor', '0')",
      );
      return _meta('epoch');
    });
  }

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  String _meta(String key) => _file
      .select('SELECT value FROM meta WHERE key = ?', [key])
      .single
      .text(0);

  void _setMeta(String key, int value) =>
      _file.execute('UPDATE meta SET value = ? WHERE key = ?', ['$value', key]);

  @override
  int get seq => int.parse(_meta('seq'));

  @override
  int get floor => int.parse(_meta('floor'));

  @override
  void record(ChangeKind kind, String key, String platform) => _file.write(() {
    final position = seq + 1;
    _file.execute('INSERT INTO events VALUES (?, ?, ?, ?)', [
      position,
      kind.name,
      key,
      platform,
    ]);
    _setMeta('seq', position);
    // Never back, when more are kept than before: those are gone
    final cut = max(position - keep, floor);
    _file.execute('DELETE FROM events WHERE position <= ?', [cut]);
    _setMeta('floor', cut);
  });

  @override
  List<(ChangeKind, String)> since(
    int after,
    List<ChangeKind> kinds,
    String? platform,
  ) => [
    for (final row in _file.select(
      'SELECT kind, key FROM events WHERE position > ? '
      'AND kind IN (${List.filled(kinds.length, '?').join(', ')}) '
      'AND (? IS NULL OR platform = ?) ORDER BY position',
      [after, for (final kind in kinds) kind.name, platform, platform],
    ))
      (ChangeKind.values.byName(row.text(0)), row.text(1)),
  ];
}
