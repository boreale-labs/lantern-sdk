// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE accounts (user TEXT PRIMARY KEY, generation TEXT NOT NULL);
CREATE TABLE collections (
    user TEXT NOT NULL,
    name TEXT NOT NULL,
    rev INTEGER NOT NULL,
    floor INTEGER NOT NULL,
    PRIMARY KEY (user, name)
);
CREATE TABLE items (
    user TEXT NOT NULL,
    collection TEXT NOT NULL,
    key TEXT NOT NULL,
    updated TEXT NOT NULL,
    value TEXT,
    deleted INTEGER NOT NULL,
    rev INTEGER NOT NULL,
    kept TEXT NOT NULL,
    PRIMARY KEY (user, collection, key)
)
''';

const String _columns = 'key, updated, value, deleted, rev, kept';
const String _ofCollection = 'user = ? AND collection = ?';
const String _tooOld = '$_ofCollection AND deleted = 1 AND kept < ?';

/// Milliseconds as the files write them, which sort as the dates do.
String _writeKept(int milliseconds) => DateTime.fromMillisecondsSinceEpoch(
  milliseconds,
  isUtc: true,
).toIso8601String();

StoredSync _item(StoreRow row) {
  final value = row.textOrNull(2);
  return StoredSync(
    key: row.text(0),
    updated: row.text(1),
    value: value == null ? null : jsonDecode(value),
    deleted: row.integer(3) != 0,
    rev: row.integer(4),
    kept: DateTime.parse(row.text(5)).millisecondsSinceEpoch,
  );
}

/// The accounts' sync data in a SQLite file (SPEC.md § 20): what
/// `MemorySyncStore` is, surviving a restart.
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteSync implements SyncStore {
  final StoreFile _file;
  final Entropy _entropy;
  final int Function() _clock;

  /// The milliseconds a deletion is kept: 30 days at least (SPEC.md § 20.5).
  final int retention;

  SqliteSync._(this._file, this.retention, this._clock, this._entropy);

  /// Opens the file at [path], made when it is not there, whose deletions are
  /// kept [retentionDays] days (30 at least). [clock] gives the time in
  /// milliseconds, [entropy] the generations. Throws a [StoreSchemaException]
  /// for a file written by a newer version, and a `FileSystemException` for a
  /// link.
  factory SqliteSync.open(
    String path, {
    int retentionDays = syncTombstoneDays,
    int Function()? clock,
    Entropy entropy = secureEntropy,
  }) {
    if (retentionDays < syncTombstoneDays) {
      throw ArgumentError(
        'deletions are kept $syncTombstoneDays days at least',
      );
    }
    return SqliteSync._(
      StoreFile.open(path, what: 'sync', schema: 1, tables: _tables),
      retentionDays * Duration.millisecondsPerDay,
      clock ?? () => DateTime.now().millisecondsSinceEpoch,
      entropy,
    );
  }

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  String _newGeneration() {
    final raw = Uint8List(9);
    _entropy(raw);
    return 'g_${toBase64Url(raw)}';
  }

  String get _cutoff => _writeKept(_clock() - retention);

  String? _generationOf(String user) => _file
      .select('SELECT generation FROM accounts WHERE user = ?', [user])
      .firstOrNull
      ?.text(0);

  /// The account's generation, given now to one that has none.
  String _generation(String user) {
    final found = _generationOf(user);
    if (found != null) {
      return found;
    }
    final made = _newGeneration();
    _file.execute('INSERT INTO accounts VALUES (?, ?)', [user, made]);
    return made;
  }

  /// The revision and the floor of a collection; `null` when it has no row.
  (int, int)? _stateOf(String user, String name) {
    final row = _file.select(
      'SELECT rev, floor FROM collections WHERE user = ? AND name = ?',
      [user, name],
    ).firstOrNull;
    return row == null ? null : (row.integer(0), row.integer(1));
  }

  /// The revision and the floor of a collection, made when it has no row, once
  /// the deletions kept longer than the retention are gone: they raise the
  /// floor.
  (int, int) _collection(String user, String name) {
    final old = [user, name, _cutoff];
    final gone = _file
        .select('SELECT MAX(rev) FROM items WHERE $_tooOld', old)
        .first
        .integerOrNull(0);
    _file.execute('INSERT OR IGNORE INTO collections VALUES (?, ?, 0, 0)', [
      user,
      name,
    ]);
    if (gone != null) {
      _file
        ..execute('DELETE FROM items WHERE $_tooOld', old)
        ..execute(
          'UPDATE collections SET floor = MAX(floor, ?) '
          'WHERE user = ? AND name = ?',
          [gone, user, name],
        );
    }
    return _stateOf(user, name)!;
  }

  int _count(String user, String collection, {bool live = false}) => _file
      .select(
        'SELECT COUNT(*) FROM items WHERE $_ofCollection'
        '${live ? ' AND deleted = 0' : ''}',
        [user, collection],
      )
      .first
      .integer(0);

  @override
  ({String generation, Map<String, (int, int)> collections}) overview(
    String user,
    List<String> collections,
  ) => _file.write(
    () => (
      generation: _generation(user),
      collections: {
        for (final name in collections)
          name: (_collection(user, name).$1, _count(user, name, live: true)),
      },
    ),
  );

  @override
  SyncRead read(String user, String collection, int? since) {
    // The usual read writes nothing, and waits for no writer
    final quiet = _file.read(() {
      final generation = _generationOf(user);
      final state = _stateOf(user, collection);
      if (generation == null ||
          state == null ||
          _file.select('SELECT 1 FROM items WHERE $_tooOld LIMIT 1', [
            user,
            collection,
            _cutoff,
          ]).isNotEmpty) {
        return null;
      }
      return _items(user, collection, since, generation, state);
    });
    return quiet ??
        _file.write(
          () => _items(
            user,
            collection,
            since,
            _generation(user),
            _collection(user, collection),
          ),
        );
  }

  SyncRead _items(
    String user,
    String collection,
    int? since,
    String generation,
    (int, int) state,
  ) {
    final (rev, floor) = state;
    if (since != null && since > rev) {
      throw ServerProblem.badRequest(
        'This revision was never given: read the collection whole.',
      );
    }
    if (since != null && since < floor) {
      throw ServerProblem.gone(
        'Its deletions are gone: read the collection whole.',
      );
    }
    final rows = _file.select(
      'SELECT $_columns FROM items WHERE $_ofCollection '
      'AND ${since == null ? 'deleted = 0' : 'rev > ?'} ORDER BY rev',
      [user, collection, ?since],
    );
    return (
      generation: generation,
      rev: rev,
      items: [for (final row in rows) _item(row)],
    );
  }

  @override
  SyncRead merge(
    String user,
    String collection,
    String generation,
    List<SyncItem> items, {
    String? ifMatch,
    required int now,
    required int skew,
    required int limit,
  }) => _file.write(() {
    final have = _generation(user);
    var (rev, _) = _collection(user, collection);
    if (generation != have) {
      throw ServerProblem(
        409,
        'conflict',
        'This sync data was deleted since: ask the user again '
            '(SPEC.md § 20.3).',
      );
    }
    if (ifMatch != null && ifMatch.trim() != '"$have-$rev"') {
      throw ServerProblem(
        412,
        'precondition_failed',
        'The collection changed since it was read: read it again.',
        title: 'Precondition failed',
      );
    }
    StoredSync? kept(String key) {
      final row = _file.select(
        'SELECT $_columns FROM items WHERE $_ofCollection AND key = ?',
        [user, collection, key],
      ).firstOrNull;
      return row == null ? null : _item(row);
    }

    final fresh = {
      for (final sent in items)
        if (kept(sent.key) == null) sent.key,
    }.length;
    if (_count(user, collection) + fresh > limit) {
      throw ServerProblem(
        413,
        'too_large',
        'A collection holds $limit items at most here.',
      );
    }
    final out = <StoredSync>[];
    for (final sent in items) {
      final before = kept(sent.key);
      final (after, replaced) = syncMerge(before?.item, sent, now, skew);
      if (before != null && !replaced) {
        out.add(before);
        continue;
      }
      final stored = StoredSync(
        key: sent.key,
        value: sent.isDeleted ? null : sent.value,
        deleted: sent.isDeleted,
        updated: after.updated,
        rev: ++rev,
        kept: now,
      );
      _file.execute(
        'INSERT OR REPLACE INTO items (user, collection, $_columns) '
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        [
          user,
          collection,
          stored.key,
          stored.updated,
          stored.value == null ? null : jsonEncode(stored.value),
          stored.deleted ? 1 : 0,
          stored.rev,
          _writeKept(now),
        ],
      );
      out.add(stored);
    }
    _file.execute(
      'UPDATE collections SET rev = ? WHERE user = ? AND name = ?',
      [rev, user, collection],
    );
    return (generation: have, rev: rev, items: out);
  });

  @override
  void erase(String user, [String? collection]) => _file.write(() {
    for (final (table, name) in const [
      ('items', 'collection'),
      ('collections', 'name'),
    ]) {
      _file.execute(
        'DELETE FROM $table WHERE user = ?'
        '${collection == null ? '' : ' AND $name = ?'}',
        [user, ?collection],
      );
    }
    _file.execute('INSERT OR REPLACE INTO accounts VALUES (?, ?)', [
      user,
      _newGeneration(),
    ]);
  });

  @override
  void forget(String user) => _file.write(() {
    for (final table in const ['items', 'collections', 'accounts']) {
      _file.execute('DELETE FROM $table WHERE user = ?', [user]);
    }
  });
}
