// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    sender TEXT NOT NULL,
    by TEXT NOT NULL,
    user TEXT,
    client_id TEXT NOT NULL,
    created TEXT NOT NULL,
    body TEXT NOT NULL,
    language TEXT,
    reply_to TEXT,
    subject_kind TEXT,
    subject_platform TEXT,
    subject_ident TEXT,
    level TEXT,
    expires TEXT,
    author TEXT,
    device TEXT,
    hidden INTEGER NOT NULL DEFAULT 0,
    UNIQUE (sender, by, client_id)
);
CREATE INDEX messages_by_user ON messages(user, seq);
CREATE TABLE message_to (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE INDEX message_to_by_user ON message_to(user);
CREATE TABLE message_read (user TEXT PRIMARY KEY, seq INTEGER NOT NULL)
''';

const String _columns =
    'id, sender, by, user, client_id, created, body, language, reply_to, '
    'subject_kind, subject_platform, subject_ident, level, expires, author, '
    'device';

/// Messages in a SQLite file (SPEC.md § 5.9): what `MemoryMessages` is,
/// surviving a restart. Several processes, and several isolates, may each open
/// the same file.
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteMessages implements MessageStore {
  final StoreFile _file;

  /// Opens the file at [path], made when it is not there. Throws a
  /// [StoreSchemaException] for one written by a newer version, and a
  /// `FileSystemException` for a link.
  SqliteMessages.open(String path)
    : _file = StoreFile.open(
        path,
        what: 'messages',
        schema: 1,
        tables: _tables,
      );

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  @override
  StoredMessage add(
    StoredMessage message, [
    List<String> to = const <String>[],
  ]) => _file.write(() {
    final old = find(message.sender, message.by, message.clientId);
    if (old != null) {
      return old;
    }
    final subject = message.subject;
    final expires = message.expires;
    _file.execute(
      'INSERT INTO messages ($_columns) '
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [
        message.id,
        message.sender,
        message.by,
        message.user,
        message.clientId,
        writeTime(message.created),
        message.body,
        message.language,
        message.replyTo,
        subject?.kind,
        subject?.platform,
        subject?.ident,
        message.level,
        expires == null ? null : writeTime(expires),
        message.author,
        message.device,
      ],
    );
    final kept = message.at(_file.lastSeq);
    if (message.user == null) {
      for (final user in to.toSet()) {
        _file.execute('INSERT INTO message_to VALUES (?, ?)', [
          message.id,
          user,
        ]);
      }
    }
    return kept;
  });

  @override
  StoredMessage? find(String sender, String by, String clientId) => _select(
    'sender = ? AND by = ? AND client_id = ?',
    [sender, by, clientId],
  ).firstOrNull;

  @override
  List<StoredMessage> view(String user) => _select(
    '(user = ? AND NOT hidden) OR (user IS NULL AND EXISTS '
    '(SELECT 1 FROM message_to t WHERE t.message = m.id AND t.user = ?))',
    [user, user],
  );

  @override
  List<StoredMessage> every([String? user]) =>
      user == null ? _select('1', const []) : _select('user = ?', [user]);

  @override
  int readUpTo(String user) =>
      _file
          .select('SELECT seq FROM message_read WHERE user = ?', [user])
          .firstOrNull
          ?.integer(0) ??
      0;

  @override
  bool markRead(String user, int seq) => _file.write(() {
    if (seq <= readUpTo(user)) {
      return false;
    }
    _file.execute(
      'INSERT INTO message_read VALUES (?, ?) '
      'ON CONFLICT(user) DO UPDATE SET seq = excluded.seq',
      [user, seq],
    );
    return true;
  });

  @override
  void hide(String user, String id) => _file.write(
    () => _file
      ..execute('UPDATE messages SET hidden = 1 WHERE id = ? AND user = ?', [
        id,
        user,
      ])
      ..execute('DELETE FROM message_to WHERE message = ? AND user = ?', [
        id,
        user,
      ]),
  );

  @override
  void trim(String? user, int kept) => _file.write(
    () => _file.execute(
      'DELETE FROM messages WHERE user IS ? AND seq <= '
      '(SELECT seq FROM messages WHERE user IS ? '
      'ORDER BY seq DESC LIMIT 1 OFFSET ?)',
      [user, user, kept],
    ),
  );

  @override
  void purge(int until, int now) => _file.write(
    () => _file.execute(
      'DELETE FROM messages WHERE created <= ? OR expires <= ?',
      [writeTime(until), writeTime(now)],
    ),
  );

  @override
  void forget(String user) => _file.write(
    () => _file
      ..execute('DELETE FROM messages WHERE user = ?', [user])
      ..execute('DELETE FROM message_to WHERE user = ?', [user])
      ..execute('DELETE FROM message_read WHERE user = ?', [user]),
  );

  List<StoredMessage> _select(String where, List<Object?> parameters) => [
    for (final row in _file.select(
      'SELECT $_columns, seq FROM messages m WHERE $where ORDER BY seq',
      parameters,
    ))
      StoredMessage(
        id: row.text(0),
        sender: row.text(1),
        by: row.text(2),
        user: row.textOrNull(3),
        clientId: row.text(4),
        created: row.time(5),
        body: row.text(6),
        language: row.textOrNull(7),
        replyTo: row.textOrNull(8),
        subject: _subject(
          row.textOrNull(9),
          row.textOrNull(10),
          row.textOrNull(11),
        ),
        level: row.textOrNull(12),
        expires: row.timeOrNull(13),
        author: row.textOrNull(14),
        device: row.textOrNull(15),
        seq: row.integer(16),
      ),
  ];
}

Subject? _subject(String? kind, String? platform, String? ident) =>
    switch ((kind, platform, ident)) {
      ('title', final String platform, final String id) => Subject.title(
        platform,
        id,
      ),
      ('homebrew', final String platform, final String id) => Subject.homebrew(
        platform,
        id,
      ),
      _ => null,
    };
