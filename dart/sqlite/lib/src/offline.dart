// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart' show Withdrawn;
import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE permits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device TEXT NOT NULL,
    platform TEXT,
    key TEXT NOT NULL,
    iat INTEGER NOT NULL,
    exp INTEGER NOT NULL,
    root TEXT NOT NULL
);
CREATE INDEX permits_by_root ON permits(root);
CREATE TABLE lists (
    root TEXT NOT NULL PRIMARY KEY,
    files BLOB NOT NULL
);
CREATE TABLE withdrawn (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (kind, name)
);
CREATE TABLE changed (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    at INTEGER NOT NULL
);
CREATE TABLE cards (
    peer TEXT NOT NULL PRIMARY KEY,
    device TEXT NOT NULL,
    exp INTEGER NOT NULL
);
CREATE TABLE accounts (
    user TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
)
''';

/// What a server signed for when it is away, in a SQLite file (SPEC.md § 27):
/// what `MemoryOffline` is, surviving a restart. Give it to
/// `OfflineOptions.store`.
///
/// Each of its changes reaches the disk: a permit that a power cut made the
/// server forget would never be withdrawn.
final class SqliteOffline implements OfflineStore {
  final StoreFile _file;

  /// Opens the file at [path], made when it is not there. Throws a
  /// [StoreSchemaException] for one written by a newer version, and a
  /// `FileSystemException` for a link.
  SqliteOffline.open(String path)
    : _file = StoreFile.open(
        path,
        what: 'offline',
        schema: 1,
        tables: _tables,
      ) {
    _file.execute('PRAGMA synchronous = FULL');
  }

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  @override
  void change(void Function(OfflineState state) work) =>
      _file.write(() => work(_State(_file)));
}

/// What the file holds, inside a transaction.
final class _State implements OfflineState {
  final StoreFile _file;

  _State(this._file);

  @override
  List<StoredPermit> permits() => [
    for (final row in _file.select(
      'SELECT id, device, platform, key, iat, exp, root FROM permits '
      'ORDER BY id',
    ))
      StoredPermit(
        id: row.integer(0),
        device: row.text(1),
        platform: row.textOrNull(2),
        key: row.text(3),
        iat: row.integer(4),
        exp: row.integer(5),
        root: row.text(6),
      ),
  ];

  @override
  List<String> files(String root) {
    final found = _file.select('SELECT files FROM lists WHERE root = ?', [
      root,
    ]);
    if (found.isEmpty) {
      return const [];
    }
    final raw = found.first.bytes(0);
    return [
      for (var at = 0; at + 32 <= raw.length; at += 32)
        _hex(Uint8List.sublistView(raw, at, at + 32)),
    ];
  }

  static String _hex(Uint8List bytes) =>
      [for (final b in bytes) b.toRadixString(16).padLeft(2, '0')].join();

  @override
  void add(StoredPermit permit, List<String> files) {
    final raw = Uint8List(32 * files.length);
    for (var i = 0; i < files.length; i++) {
      for (var j = 0; j < 32; j++) {
        raw[32 * i + j] = int.parse(
          files[i].substring(2 * j, 2 * j + 2),
          radix: 16,
        );
      }
    }
    _file
      ..execute('INSERT OR IGNORE INTO lists (root, files) VALUES (?, ?)', [
        permit.root,
        raw,
      ])
      ..execute(
        'INSERT INTO permits (device, platform, key, iat, exp, root) '
        'VALUES (?, ?, ?, ?, ?, ?)',
        [
          permit.device,
          permit.platform,
          permit.key,
          permit.iat,
          permit.exp,
          permit.root,
        ],
      );
  }

  @override
  void dropPermit(StoredPermit permit) => _file
    ..execute('DELETE FROM permits WHERE id = ?', [permit.id])
    ..execute(
      'DELETE FROM lists WHERE root = ?1 '
      'AND NOT EXISTS (SELECT 1 FROM permits WHERE root = ?1)',
      [permit.root],
    );

  @override
  int withdrawnAt() {
    final found = _file.select('SELECT at FROM changed');
    return found.isEmpty ? 0 : found.first.integer(0);
  }

  @override
  Withdrawn withdrawn() {
    Map<String, int> entries(String kind) => {
      for (final row in _file.select(
        'SELECT name, at FROM withdrawn WHERE kind = ?',
        [kind],
      ))
        row.text(0): row.integer(1),
    };
    return Withdrawn(
      iat: withdrawnAt(),
      keys: entries('key'),
      files: entries('file'),
    );
  }

  @override
  void withdraw(Withdrawn entries) {
    for (final (kind, named) in [
      ('key', entries.keys),
      ('file', entries.files),
    ]) {
      for (final MapEntry(key: name, value: at) in named.entries) {
        _file.execute(
          'INSERT INTO withdrawn (kind, name, at) VALUES (?, ?, ?) '
          'ON CONFLICT(kind, name) DO UPDATE SET at = max(at, excluded.at)',
          [kind, name, at],
        );
      }
    }
    _changed(entries.iat);
  }

  @override
  void forgetWithdrawn(int iat, int before) {
    if (_file.change('DELETE FROM withdrawn WHERE at < ?', [before]) > 0) {
      _changed(iat);
    }
  }

  void _changed(int at) => _file.execute(
    'INSERT OR REPLACE INTO changed (one, at) VALUES (1, ?)',
    [at],
  );

  @override
  List<StoredCard> cards() => [
    for (final row in _file.select(
      'SELECT peer, device, exp FROM cards ORDER BY peer',
    ))
      StoredCard(peer: row.text(0), device: row.text(1), exp: row.integer(2)),
  ];

  @override
  void keepCard(StoredCard card) => _file.execute(
    'INSERT OR REPLACE INTO cards (peer, device, exp) VALUES (?, ?, ?)',
    [card.peer, card.device, card.exp],
  );

  @override
  void dropCard(String peer) =>
      _file.execute('DELETE FROM cards WHERE peer = ?', [peer]);

  @override
  String account(String user, String fresh) {
    _file.execute(
      'INSERT OR IGNORE INTO accounts (user, value) VALUES (?, ?)',
      [user, fresh],
    );
    return _file
        .select('SELECT value FROM accounts WHERE user = ?', [user])
        .first
        .text(0);
  }

  @override
  void forgetAccount(String user) =>
      _file.execute('DELETE FROM accounts WHERE user = ?', [user]);
}
