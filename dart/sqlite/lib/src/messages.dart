// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:convert';
import 'dart:typed_data';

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

// What came after the tables above, with the messages that hold more than a
// text. They are made when they are not there, and the schema stays: a version
// that does not know them opens the file as before, reads the texts, and what
// hangs on a message goes with it.
const String _added = '''
CREATE TABLE IF NOT EXISTS message_parts (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    display TEXT,
    rich TEXT,
    image TEXT,
    actions TEXT
);
CREATE TABLE IF NOT EXISTS message_removed (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_answers (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    choice TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_seen (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_views (user TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS message_images (
    sha256 TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    size INTEGER NOT NULL,
    added TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    data BLOB NOT NULL
)
''';

// What came after those, in the same way: the messages chosen by telemetry,
// with their consoles as a JSON list.
const String _targets = '''
CREATE TABLE IF NOT EXISTS message_targets (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    targets TEXT NOT NULL
)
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
        added: const {'message_images': _added, 'message_targets': _targets},
      );

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  @override
  StoredMessage add(
    StoredMessage message, [
    List<String> to = const <String>[],
    List<Target>? targets,
  ]) => _file.write(() {
    final old = find(message.sender, message.by, message.clientId);
    if (old != null) {
      return old;
    }
    final image = message.image;
    if (image != null &&
        _file.change('UPDATE message_images SET used = 1 WHERE sha256 = ?', [
              image,
            ]) ==
            0) {
      throw UnknownImageException(image);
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
    final parts = [
      message.display,
      _json(message.rich),
      image,
      _json(message.actions),
    ];
    if (parts.any((p) => p != null)) {
      _file.execute('INSERT INTO message_parts VALUES (?, ?, ?, ?, ?)', [
        message.id,
        ...parts,
      ]);
    }
    if (targets != null) {
      _file.execute('INSERT INTO message_targets VALUES (?, ?)', [
        message.id,
        _targetsText(targets),
      ]);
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
  void hide(String user, String id) => _file.write(() {
    _file.execute('UPDATE messages SET hidden = 1 WHERE id = ? AND user = ?', [
      id,
      user,
    ]);
    final gone = _file.change(
      'DELETE FROM message_to WHERE message = ? AND user = ?',
      [id, user],
    );
    if (gone > 0) {
      _file.execute('INSERT INTO message_removed VALUES (?, ?)', [id, user]);
    }
  });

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
  void forget(String user) => _file.write(() {
    _file.execute('DELETE FROM messages WHERE user = ?', [user]);
    for (final table in ['to', 'read', 'removed', 'answers', 'seen', 'views']) {
      _file.execute('DELETE FROM message_$table WHERE user = ?', [user]);
    }
  });

  @override
  bool answer(String user, String id, String choice, int time) => _file.write(
    () =>
        _file.change(
          'INSERT INTO message_answers SELECT id, ?, ?, ? FROM messages '
          'WHERE id = ? ON CONFLICT(message, user) DO UPDATE SET '
          'choice = excluded.choice, time = excluded.time '
          'WHERE choice != excluded.choice',
          [user, choice, writeTime(time), id],
        ) >
        0,
  );

  @override
  Map<String, String> answers(String user) => {
    for (final row in _file.select(
      'SELECT message, choice FROM message_answers WHERE user = ?',
      [user],
    ))
      row.text(0): row.text(1),
  };

  @override
  void shareViews(String user, {required bool share}) => _file.write(() {
    if (share) {
      _file.execute('INSERT OR IGNORE INTO message_views VALUES (?)', [user]);
      return;
    }
    _file
      ..execute('DELETE FROM message_views WHERE user = ?', [user])
      ..execute('DELETE FROM message_seen WHERE user = ?', [user]);
  });

  @override
  bool sharesViews(String user) => _file.select(
    'SELECT 1 FROM message_views WHERE user = ?',
    [user],
  ).isNotEmpty;

  @override
  void stopViews() => _file.write(
    () => _file
      ..execute('DELETE FROM message_views')
      ..execute('DELETE FROM message_seen'),
  );

  @override
  void saw(String user, Set<String> ids, int time) => _file.write(() {
    if (!sharesViews(user)) {
      return;
    }
    for (final id in ids) {
      _file.execute(
        'INSERT INTO message_seen SELECT id, ?, ? FROM messages WHERE id = ? '
        'ON CONFLICT(message, user) DO NOTHING',
        [user, writeTime(time), id],
      );
    }
  });

  @override
  List<Recipient> recipients(String id) => [
    for (final row in _file.select(
      'SELECT u.user, v.user IS NOT NULL, s.time, a.choice, a.time FROM ('
      'SELECT user FROM messages WHERE id = ?1 AND user IS NOT NULL UNION '
      'SELECT user FROM message_to WHERE message = ?1 UNION '
      'SELECT user FROM message_removed WHERE message = ?1) u '
      'LEFT JOIN message_views v ON v.user = u.user '
      'LEFT JOIN message_seen s ON s.message = ?1 AND s.user = u.user '
      'LEFT JOIN message_answers a ON a.message = ?1 AND a.user = u.user '
      'ORDER BY u.user',
      [id],
    ))
      Recipient(
        row.text(0),
        views: row.integer(1) != 0,
        seen: row.timeOrNull(2),
        answer: switch (row.textOrNull(3)) {
          final String choice => (choice: choice, time: row.time(4)),
          _ => null,
        },
      ),
  ];

  @override
  Map<String, List<Target>> targets([String? user]) => {
    for (final row in _file.select(
      'SELECT t.message, t.targets FROM message_targets t '
      'JOIN messages m ON m.id = t.message WHERE ?1 IS NULL OR m.user = ?1',
      [user],
    ))
      row.text(0): [
        for (final target in _objects(row.text(1))!)
          Target(
            console: target['console']! as String,
            homebrew: target['homebrew']! as String,
            device: target['device']! as String,
          ),
      ],
  };

  @override
  void untarget([TelemetryKey? entry]) => _file.write(() {
    for (final MapEntry(key: id, value: found) in targets(
      entry?.user,
    ).entries) {
      final left = [
        if (entry != null)
          for (final t in found)
            if (t.console != entry.console || t.homebrew != entry.homebrew) t,
      ];
      if (left.length != found.length) {
        _file.execute(
          'UPDATE message_targets SET targets = ? WHERE message = ?',
          [_targetsText(left), id],
        );
      }
    }
  });

  @override
  void keepImage(StoredImage image, Uint8List data, int time) => _file.write(
    () => _file.execute(
      'INSERT INTO message_images '
      '(sha256, type, width, height, size, added, data) '
      'VALUES (?, ?, ?, ?, ?, ?, ?) '
      'ON CONFLICT(sha256) DO UPDATE SET added = excluded.added',
      [
        image.sha256,
        image.type,
        image.width,
        image.height,
        image.size,
        writeTime(time),
        data,
      ],
    ),
  );

  @override
  StoredImage? image(String sha256) {
    final row = _file.select(
      'SELECT type, width, height, size FROM message_images '
      'WHERE sha256 = ?',
      [sha256],
    ).firstOrNull;
    return row == null
        ? null
        : StoredImage(
            sha256: sha256,
            type: row.text(0),
            width: row.integer(1),
            height: row.integer(2),
            size: row.integer(3),
          );
  }

  @override
  Uint8List? imageData(String sha256) => _file
      .select('SELECT data FROM message_images WHERE sha256 = ?', [sha256])
      .firstOrNull
      ?.bytes(0);

  @override
  void sweepImages(int before) => _file.write(
    () => _file.execute(
      'DELETE FROM message_images WHERE (used OR added < ?) AND NOT EXISTS '
      '(SELECT 1 FROM message_parts p '
      'WHERE p.image = message_images.sha256)',
      [writeTime(before)],
    ),
  );

  List<StoredMessage> _select(String where, List<Object?> parameters) => [
    for (final row in _file.select(
      'SELECT $_columns, seq, p.display, p.rich, p.image, p.actions '
      'FROM messages m LEFT JOIN message_parts p ON p.message = m.id '
      'WHERE $where ORDER BY seq',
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
        display: row.textOrNull(17),
        rich: _objects(row.textOrNull(18)),
        image: row.textOrNull(19),
        actions: _objects(row.textOrNull(20)),
      ),
  ];
}

String _targetsText(List<Target> targets) => jsonEncode([
  for (final t in targets)
    {'console': t.console, 'homebrew': t.homebrew, 'device': t.device},
]);

String? _json(List<Map<String, Object?>>? value) =>
    value == null ? null : jsonEncode(value);

/// What [_json] wrote; a [FormatException] for anything else.
List<Map<String, Object?>>? _objects(String? text) {
  if (text == null) {
    return null;
  }
  final value = jsonDecode(text);
  if (value is! List) {
    throw const FormatException('a part of a message is not a list');
  }
  return [
    for (final item in value)
      item is Map<String, Object?>
          ? item
          : throw const FormatException('a part of a message is not objects'),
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
