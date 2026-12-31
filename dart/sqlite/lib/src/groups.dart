// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE group_documents (
    user TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    device TEXT NOT NULL,
    name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    sealed TEXT NOT NULL,
    change INTEGER NOT NULL,
    PRIMARY KEY (user, homebrew, device, name)
);
CREATE TABLE group_seen (
    device TEXT PRIMARY KEY,
    at TEXT NOT NULL
);
CREATE TABLE group_change (
    last INTEGER NOT NULL
);
INSERT INTO group_change (last) VALUES (0)
''';

/// The sealed documents one account's devices leave each other, in a SQLite
/// file (SPEC.md § 28): what `MemoryGroups` is, surviving a restart.
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteGroups implements GroupStore {
  final StoreFile _file;

  /// Opens the file at [path], made when it is not there. Throws a
  /// [StoreSchemaException] for one written by a newer version, and a
  /// `FileSystemException` for a link.
  SqliteGroups.open(String path)
    : _file = StoreFile.open(path, what: 'groups', schema: 1, tables: _tables);

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  @override
  List<StoredGroupDocument> documents(String user) => [
    for (final row in _file.select(
      'SELECT user, homebrew, device, name, seq, sealed, change '
      'FROM group_documents WHERE user = ?',
      [user],
    ))
      StoredGroupDocument(
        user: row.text(0),
        homebrew: row.text(1),
        device: row.text(2),
        name: row.text(3),
        seq: row.integer(4),
        sealed: row.text(5),
        change: row.integer(6),
      ),
  ];

  @override
  void keep(List<StoredGroupDocument> documents) => _file.write(() {
    var last = change();
    for (final d in documents) {
      _file.execute(
        'INSERT OR REPLACE INTO group_documents '
        '(user, homebrew, device, name, seq, sealed, change) '
        'VALUES (?, ?, ?, ?, ?, ?, ?)',
        [d.user, d.homebrew, d.device, d.name, d.seq, d.sealed, ++last],
      );
    }
    _file.execute('UPDATE group_change SET last = ?', [last]);
  });

  @override
  int change() =>
      _file.select('SELECT last FROM group_change').first.integer(0);

  @override
  void saw(String device, String at) => _file.execute(
    'INSERT OR REPLACE INTO group_seen (device, at) VALUES (?, ?)',
    [device, at],
  );

  @override
  String? seen(String device) {
    final found = _file.select('SELECT at FROM group_seen WHERE device = ?', [
      device,
    ]);
    return found.isEmpty ? null : found.first.text(0);
  }

  @override
  Set<String> users() => {
    for (final row in _file.select('SELECT DISTINCT user FROM group_documents'))
      row.text(0),
  };

  @override
  void erase(String user, {String? homebrew, String? device}) =>
      _file.write(() {
        _file
          ..execute(
            'DELETE FROM group_documents WHERE user = ?1 '
            'AND (?2 IS NULL OR homebrew = ?2) AND (?3 IS NULL OR device = ?3)',
            [user, homebrew, device],
          )
          ..execute(
            'DELETE FROM group_seen WHERE device NOT IN '
            '(SELECT device FROM group_documents)',
          );
      });

  @override
  void clear() => _file.write(() {
    _file
      ..execute('DELETE FROM group_documents')
      ..execute('DELETE FROM group_seen');
  });
}
