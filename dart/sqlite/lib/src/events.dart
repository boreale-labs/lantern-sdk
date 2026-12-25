// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:convert';
import 'dart:math';

import 'package:lantern_protocol/lantern_protocol.dart' show Rating;
import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    id TEXT NOT NULL,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    scope TEXT,
    user TEXT,
    platform TEXT,
    title_id TEXT,
    changes TEXT NOT NULL
)
''';

const String _columns =
    'position, id, event, data, scope, user, platform, title_id, changes';

String _changesText(List<LibraryChange> changes) => jsonEncode([
  for (final change in changes)
    {
      'family': change.family,
      'platform': change.platform,
      'title_id': change.titleId,
      'ratings': switch (change.ratings) {
        null => null,
        final ratings => [
          for (final r in ratings)
            {'system': r.system, 'rating': r.rating, 'extra': r.extra},
        ],
      },
    },
]);

LibraryChange _change(Object? raw) => switch (raw) {
  {'family': final String family, 'platform': final String platform} =>
    LibraryChange(
      family,
      platform,
      titleId: switch (raw['title_id']) {
        final String titleId => titleId,
        _ => null,
      },
      ratings: switch (raw['ratings']) {
        final List<Object?> ratings => [for (final r in ratings) _rating(r)],
        _ => null,
      },
    ),
  _ => throw const FormatException('not a change of the library'),
};

Rating _rating(Object? raw) => switch (raw) {
  {'system': final String system, 'rating': final String rating} => Rating(
    system: system,
    rating: rating,
    extra: switch (raw['extra']) {
      final Map<String, Object?> extra => extra,
      _ => const {},
    },
  ),
  _ => throw const FormatException('not a rating'),
};

HubEvent _event(StoreRow row) => HubEvent(
  seq: row.integer(0),
  id: row.text(1),
  event: row.text(2),
  data: switch (jsonDecode(row.text(3))) {
    final Map<String, Object?> data => data,
    _ => throw const FormatException('the data of an event is not an object'),
  },
  audience: EventAudience(
    scope: row.textOrNull(4),
    user: row.textOrNull(5),
    platform: row.textOrNull(6),
    titleId: row.textOrNull(7),
  ),
  changes: switch (jsonDecode(row.text(8))) {
    final List<Object?> changes => [for (final c in changes) _change(c)],
    _ => throw const FormatException('the changes of an event are not a list'),
  },
);

/// The events of a server in a SQLite file (SPEC.md § 18): what `MemoryEvents`
/// is, surviving a restart, and shared by the processes of a server. A client
/// that comes back with the last id it read gets what it missed.
///
/// The server's `ServerOptions.secret` seals the ids: give the same one each
/// time, and to each process, or they are refused.
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteEvents implements EventStore {
  final StoreFile _file;

  @override
  final Duration poll;

  @override
  late final String epoch;

  /// Opens the file at [path], made when it is not there. [poll] is how often
  /// the streams and the long polls look for the events of other processes.
  /// Throws a [StoreSchemaException] for one written by a newer version, and a
  /// `FileSystemException` for a link.
  factory SqliteEvents.open(
    String path, {
    Duration poll = const Duration(milliseconds: 200),
  }) {
    if (poll <= Duration.zero) {
      throw ArgumentError.value(poll, 'poll', 'above zero');
    }
    final file = StoreFile.open(
      path,
      what: 'events',
      schema: 1,
      tables: _tables,
    );
    try {
      return SqliteEvents._(file, poll);
    } on Object {
      file.close();
      rethrow;
    }
  }

  SqliteEvents._(this._file, this.poll) {
    _file.execute('PRAGMA secure_delete = ON');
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
  HubEvent add(HubEvent Function(int seq) make, {required int keep}) =>
      _file.write(() {
        final seq = this.seq + 1;
        final event = make(seq);
        final EventAudience(:scope, :user, :platform, :titleId) =
            event.audience;
        _file.execute(
          'INSERT INTO events ($_columns) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
          [
            seq,
            event.id,
            event.event,
            jsonEncode(event.data),
            scope,
            user,
            platform,
            titleId,
            _changesText(event.changes),
          ],
        );
        _setMeta('seq', seq);
        // Never back, when more are kept than before: those are gone
        final cut = max(seq - keep, floor);
        _file.execute('DELETE FROM events WHERE position <= ?', [cut]);
        _setMeta('floor', cut);
        return event;
      });

  @override
  List<HubEvent> after(int seq) => [
    for (final row in _file.select(
      'SELECT $_columns FROM events WHERE position > ? ORDER BY position',
      [seq],
    ))
      _event(row),
  ];

  @override
  void forget(String user) => _file.erase(() {
    _file.execute('DELETE FROM events WHERE user = ?', [user]);
    for (final row in _file.select(
      "SELECT $_columns FROM events WHERE event = 'message'",
    )) {
      final event = _event(row);
      final left = event.without(user);
      if (left != null && !identical(left, event)) {
        _file.execute('UPDATE events SET data = ? WHERE position = ?', [
          jsonEncode(left.data),
          left.seq,
        ]);
      }
    }
  });
}
