// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE activity (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    user TEXT NOT NULL,
    kind TEXT NOT NULL,
    time TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    platform TEXT,
    title_id TEXT,
    homebrew TEXT,
    name TEXT
);
CREATE INDEX activity_by_user ON activity(user, seq);
CREATE INDEX activity_by_time ON activity(time)
''';

const String _columns =
    'id, user, kind, time, device, device_id, platform, title_id, homebrew, '
    'name';

/// The accounts' activity in a SQLite file (SPEC.md § 5.8): what
/// `MemoryActivity` is, surviving a restart. Several processes, and several
/// isolates, may each open the same file.
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteActivity implements ActivityStore {
  final StoreFile _file;

  /// Opens the file at [path], made when it is not there. Throws a
  /// [StoreSchemaException] for one written by a newer version, and a
  /// `FileSystemException` for a link.
  SqliteActivity.open(String path)
    : _file = StoreFile.open(
        path,
        what: 'activity',
        schema: 1,
        tables: _tables,
      );

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  @override
  bool add(StoredActivity item, int since) => _file.write(() {
    if (item.kind == 'download' &&
        _file.select(
          'SELECT 1 FROM activity WHERE user = ? AND kind = \'download\' '
          'AND time > ? AND device_id = ? AND platform IS ? AND title_id IS ? '
          'AND homebrew IS ? LIMIT 1',
          [
            item.user,
            writeTime(since),
            item.deviceId,
            item.platform,
            item.titleId,
            item.homebrew,
          ],
        ).isNotEmpty) {
      return false;
    }
    _file
      ..execute(
        'INSERT INTO activity ($_columns) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        [
          item.id,
          item.user,
          item.kind,
          writeTime(item.time),
          item.device,
          item.deviceId,
          item.platform,
          item.titleId,
          item.homebrew,
          item.name,
        ],
      )
      ..execute(
        'DELETE FROM activity WHERE user = ? AND seq <= '
        '(SELECT seq FROM activity WHERE user = ? '
        'ORDER BY seq DESC LIMIT 1 OFFSET ?)',
        [item.user, item.user, activityLimit],
      );
    return true;
  });

  @override
  List<StoredActivity> activity(String user, int since) => [
    for (final row in _file.select(
      'SELECT $_columns, seq FROM activity WHERE user = ? AND time > ? '
      'ORDER BY seq DESC',
      [user, writeTime(since)],
    ))
      StoredActivity(
        id: row.text(0),
        user: row.text(1),
        kind: row.text(2),
        time: row.time(3),
        device: row.text(4),
        deviceId: row.text(5),
        platform: row.textOrNull(6),
        titleId: row.textOrNull(7),
        homebrew: row.textOrNull(8),
        name: row.textOrNull(9),
        seq: row.integer(10),
      ),
  ];

  @override
  void purge(int until) => _file.write(
    () => _file.execute('DELETE FROM activity WHERE time <= ?', [
      writeTime(until),
    ]),
  );

  @override
  void forget(String user) => _file.write(
    () => _file.execute('DELETE FROM activity WHERE user = ?', [user]),
  );
}
