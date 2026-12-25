// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL,
    platform TEXT NOT NULL,
    title_id TEXT NOT NULL,
    status TEXT NOT NULL,
    created TEXT NOT NULL,
    name TEXT,
    updated TEXT,
    reason TEXT
);
CREATE INDEX requests_by_user ON requests(user)
''';

const String _columns =
    'id, user, platform, title_id, status, created, name, updated, reason';

StoredRequest _request(StoreRow row) => StoredRequest(
  id: row.text(0),
  user: row.text(1),
  platform: row.text(2),
  titleId: row.text(3),
  status: row.text(4),
  created: row.time(5),
  name: row.textOrNull(6),
  updated: row.timeOrNull(7),
  reason: row.textOrNull(8),
);

/// The requests for games in a SQLite file (SPEC.md § 11): what
/// `MemoryRequests` is, surviving a restart.
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteRequests implements RequestStore {
  final StoreFile _file;

  /// Opens the file at [path], made when it is not there. Throws a
  /// [StoreSchemaException] for one written by a newer version, and a
  /// `FileSystemException` for a link.
  SqliteRequests.open(String path)
    : _file = StoreFile.open(
        path,
        what: 'requests',
        schema: 1,
        tables: _tables,
      );

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  StoredRequest? _one(String where, List<Object?> values) {
    final found = _file.select(
      'SELECT $_columns FROM requests WHERE $where',
      values,
    );
    return found.isEmpty ? null : _request(found.first);
  }

  @override
  List<StoredRequest> requests(String? user) => [
    for (final row in _file.select(
      'SELECT $_columns FROM requests '
      '${user == null ? '' : 'WHERE user = ? '}ORDER BY rowid',
      [?user],
    ))
      _request(row),
  ];

  @override
  void add(StoredRequest request) {
    final updated = request.updated;
    _file.write(
      () => _file.execute(
        'INSERT INTO requests ($_columns) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        [
          request.id,
          request.user,
          request.platform,
          request.titleId,
          request.status,
          writeTime(request.created),
          request.name,
          updated == null ? null : writeTime(updated),
          request.reason,
        ],
      ),
    );
  }

  @override
  StoredRequest? remove(String user, String id) => _file.write(() {
    final found = _one('id = ? AND user = ?', [id, user]);
    _file.execute('DELETE FROM requests WHERE id = ? AND user = ?', [id, user]);
    return found;
  });

  @override
  StoredRequest? setStatus(
    String id,
    String status,
    String? reason,
    int updated,
  ) => _file.write(() {
    _file.execute(
      'UPDATE requests SET status = ?, reason = ?, updated = ? WHERE id = ?',
      [status, reason, writeTime(updated), id],
    );
    return _one('id = ?', [id]);
  });

  @override
  void forget(String user) => _file.write(
    () => _file.execute('DELETE FROM requests WHERE user = ?', [user]),
  );
}
