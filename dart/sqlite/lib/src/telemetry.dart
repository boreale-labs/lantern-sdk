// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart' show JsonObject;
import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE telemetry (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    platform TEXT NOT NULL,
    consent TEXT NOT NULL,
    received TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    uses TEXT NOT NULL,
    sections TEXT NOT NULL,
    refused TEXT NOT NULL,
    stopped TEXT NOT NULL,
    size INTEGER NOT NULL,
    since TEXT,
    history_days INTEGER,
    history_size INTEGER NOT NULL,
    document TEXT NOT NULL,
    history TEXT,
    UNIQUE (user, console, homebrew)
);
CREATE TABLE telemetry_ended (
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    consent TEXT NOT NULL,
    PRIMARY KEY (user, console, homebrew)
)
''';

// What the rankings add, to a new file as to one made before them. The schema
// stays the same: who does not know them reads the file all the same.
const String _rankings =
    'CREATE TABLE telemetry_rankings '
    '(one INTEGER PRIMARY KEY CHECK (one = 1), rankings TEXT NOT NULL)';

const String _columns =
    'user, console, homebrew, platform, consent, received, device, device_id, '
    'uses, sections, refused, stopped, size, since, history_days, history_size, '
    'rankings_accounts, seq';

const String _ofKey = 'user = ? AND console = ? AND homebrew = ?';

List<Object?> _values(TelemetryKey key) => [
  key.user,
  key.console,
  key.homebrew,
];

StoredTelemetry _entry(StoreRow row) => StoredTelemetry(
  key: TelemetryKey(row.text(0), row.text(1), row.text(2)),
  platform: row.text(3),
  consent: row.text(4),
  received: row.time(5),
  device: row.text(6),
  deviceId: row.text(7),
  uses: row.words(8),
  sections: row.words(9),
  refused: row.words(10),
  stopped: row.words(11),
  size: row.integer(12),
  since: row.textOrNull(13),
  historyDays: row.integerOrNull(14),
  historySize: row.integer(15),
  rankingsAccounts: row.integerOrNull(16),
  seq: row.integer(17),
);

/// The accounts' telemetry in a SQLite file (SPEC.md § 5.10): what
/// `MemoryTelemetry` is, surviving a restart.
///
/// What is erased is erased from the file too: its pages are overwritten, and
/// its log emptied. Keep the file out of the server's own backups, which would
/// bring back what a person erased (L-5.10-40).
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteTelemetry implements TelemetryStore {
  final StoreFile _file;

  /// Opens the file at [path], made when it is not there. Throws a
  /// [StoreSchemaException] for one written by a newer version, and a
  /// `FileSystemException` for a link.
  SqliteTelemetry.open(String path)
    : _file = StoreFile.open(
        path,
        what: 'telemetry',
        schema: 1,
        tables: _tables,
        added: const {'telemetry_rankings': _rankings},
        columns: const [('telemetry', 'rankings_accounts', 'INTEGER')],
      ) {
    _file.execute('PRAGMA secure_delete = ON');
  }

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  /// A change, then the write-ahead log emptied, so that what was erased leaves
  /// it too; another connection that reads puts it off, no more.
  T _erasing<T>(T Function() change) {
    final done = _file.write(change);
    _file.select('PRAGMA wal_checkpoint(TRUNCATE)');
    return done;
  }

  /// A column of the row of this key; `null` when it is `NULL` or there is no
  /// row.
  String? _one(String column, String table, TelemetryKey key) => _file
      .select('SELECT $column FROM $table WHERE $_ofKey', _values(key))
      .firstOrNull
      ?.textOrNull(0);

  @override
  List<StoredTelemetry> entries([String? user]) => [
    for (final row in _file.select(
      'SELECT $_columns FROM telemetry '
      '${user == null ? '' : 'WHERE user = ? '}ORDER BY seq',
      [?user],
    ))
      _entry(row),
  ];

  @override
  JsonObject? document(TelemetryKey key) {
    final text = _one('document', 'telemetry', key);
    return text == null ? null : jsonDecode(text) as JsonObject;
  }

  @override
  TelemetryHistory? history(TelemetryKey key) {
    final text = _one('history', 'telemetry', key);
    return text == null ? null : TelemetryHistory.fromJson(jsonDecode(text));
  }

  @override
  StoredTelemetry save(
    StoredTelemetry entry,
    JsonObject document, [
    TelemetryHistory? history,
  ]) => entry.at(
    _erasing(() {
      for (final table in const ['telemetry', 'telemetry_ended']) {
        _file.execute('DELETE FROM $table WHERE $_ofKey', _values(entry.key));
      }
      _file.execute(
        'INSERT INTO telemetry ($_columns, document, history) '
        'VALUES (${List.filled(20, '?').join(', ')})',
        [
          ..._values(entry.key),
          entry.platform,
          entry.consent,
          writeTime(entry.received),
          entry.device,
          entry.deviceId,
          entry.uses.join(' '),
          entry.sections.join(' '),
          entry.refused.join(' '),
          entry.stopped.join(' '),
          entry.size,
          entry.since,
          entry.historyDays,
          entry.historySize,
          entry.rankingsAccounts,
          entry.seq == 0 ? null : entry.seq,
          jsonEncode(document),
          if (history == null) null else jsonEncode(history),
        ],
      );
      return _file.lastSeq;
    }),
  );

  @override
  void drop(TelemetryKey key, [String? ended]) => _erasing(() {
    _file.execute('DELETE FROM telemetry WHERE $_ofKey', _values(key));
    if (ended != null) {
      _file.execute(
        'INSERT OR REPLACE INTO telemetry_ended VALUES (?, ?, ?, ?)',
        [..._values(key), ended],
      );
    }
  });

  @override
  String? ended(TelemetryKey key) => _one('consent', 'telemetry_ended', key);

  @override
  void forget(String user) => _erasing(() {
    for (final table in const ['telemetry', 'telemetry_ended']) {
      _file.execute('DELETE FROM $table WHERE user = ?', [user]);
    }
  });

  @override
  JsonObject? rankings() {
    final row = _file
        .select('SELECT rankings FROM telemetry_rankings')
        .firstOrNull;
    return row == null ? null : jsonDecode(row.text(0)) as JsonObject;
  }

  @override
  void keepRankings(JsonObject? rankings) => _erasing(() {
    _file.execute('DELETE FROM telemetry_rankings');
    if (rankings != null) {
      _file.execute('INSERT INTO telemetry_rankings VALUES (1, ?)', [
        jsonEncode(rankings),
      ]);
    }
  });
}
