// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The files themselves: what they keep across a restart, the same files as the
// other languages', and who may open and make them.
//
// The tests against the Python library need LANTERN_PYTHON, and are skipped
// without it.

import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';
import 'package:sqlite3/sqlite3.dart';
import 'package:test/test.dart';

import 'support/together.dart';

const int _at = 1794049200; // 2026-11-07T11:00:00Z

// What the Python side writes (typescript/test/fixtures/sqlite_cross.py), and
// what is written here for it to read
const List<StoredActivity> _deeds = [
  StoredActivity(
    id: 'a_1',
    user: 'lea',
    kind: 'download',
    time: _at,
    device: 'console',
    deviceId: 'd_1',
    platform: 'switch',
    titleId: '0100000000000001',
    name: 'Frostline',
  ),
  StoredActivity(
    id: 'a_2',
    user: 'lea',
    kind: 'signed_out',
    time: _at + 1800,
    device: 'tablet',
    deviceId: 'd_2',
  ),
];
const StoredMessage _letter = StoredMessage(
  id: 'm_1',
  sender: 'account',
  by: 'lea',
  user: 'lea',
  clientId: 'client-0000000001',
  created: _at,
  body: 'Is it coming?\nThanks',
  language: 'en',
  subject: Subject.title('switch', '0100000000000001'),
  device: 'console',
);
const StoredMessage _notice = StoredMessage(
  id: 'm_2',
  sender: 'server',
  by: 'ada',
  user: null,
  clientId: 'client-0000000002',
  created: _at + 1800,
  body: 'Tonight.',
  level: 'important',
  expires: 4070908800, // 2099-01-01T00:00:00Z
  author: 'Ada',
);

/// Every field, to compare: the classes have no `==` of their own.
List<Object?> _deed(StoredActivity a) => [
  a.id, a.user, a.kind, a.time, a.device, a.deviceId, //
  a.platform, a.titleId, a.homebrew, a.name, a.seq,
];
List<Object?> _message(StoredMessage m) => [
  m.id, m.sender, m.by, m.user, m.clientId, m.created, m.body, //
  m.language, m.replyTo, m.subject, m.level, m.expires, m.author, //
  m.device, m.seq,
];

void _fillActivity(String path) {
  final store = SqliteActivity.open(path);
  for (final deed in _deeds) {
    expect(store.add(deed, 0), isTrue);
  }
  store.close();
}

void _checkActivity(String path) {
  final store = SqliteActivity.open(path);
  expect(store.activity('lea', 0).map(_deed), [
    _deed(_deeds[1].at(2)),
    _deed(_deeds[0].at(1)),
  ]);
  expect(store.add(_deeds[0], _at - 3600), isFalse, reason: 'already kept');
  store.close();
}

void _fillMessages(String path) {
  final store = SqliteMessages.open(path);
  for (final (at, message) in [_letter, _notice].indexed) {
    final kept = store.add(message, ['lea', 'ada', 'lea']);
    expect(_message(kept), _message(message.at(at + 1)));
  }
  store
    ..markRead('lea', 1)
    ..hide('lea', 'm_1')
    ..close();
}

void _checkMessages(String path) {
  final store = SqliteMessages.open(path);
  final letter = _message(_letter.at(1));
  final notice = _message(_notice.at(2));
  expect(store.every().map(_message), [letter, notice]);
  expect(store.view('lea').map(_message), [notice]);
  expect(store.view('ada').map(_message), [notice]);
  expect(store.view('noa'), isEmpty);
  expect(store.readUpTo('lea'), 1);
  // An order given once is never given again, even with nothing left
  store.purge(_notice.created, _at);
  expect(store.every(), isEmpty);
  expect(store.add(_letter).seq, 3);
  store.close();
}

/// Each store, opened and closed at once.
final Map<String, void Function(String)> _stores = {
  'activity': (path) => SqliteActivity.open(path).close(),
  'messages': (path) => SqliteMessages.open(path).close(),
};

void main() {
  late Directory folder;
  setUp(() => folder = Directory.systemTemp.createTempSync('lantern-store'));
  tearDown(() => folder.deleteSync(recursive: true));

  test('what a file keeps survives a restart', () {
    // A name that a URI would read otherwise
    final name = Platform.isWindows ? 'kept #1 100%41 é' : 'kept? #1 100%41 é';
    final activity = '${folder.path}/activity $name';
    final messages = '${folder.path}/messages $name';
    _fillActivity(activity);
    _checkActivity(activity);
    _fillMessages(messages);
    _checkMessages(messages);
    expect(File(activity).existsSync(), isTrue);
    expect(File(messages).existsSync(), isTrue);
  });

  test('a message about a homebrew, with every field', () {
    const message = StoredMessage(
      id: 'm_1',
      sender: 'server',
      by: 'ada',
      user: 'lea',
      clientId: 'c',
      created: _at,
      body: 'b',
      language: 'fr',
      replyTo: 'm_0',
      subject: Subject.homebrew('switch', 'paper-shelf'),
      level: 'info',
      expires: _at + 1,
      author: 'Ada',
      device: 'console',
    );
    final path = '${folder.path}/messages';
    SqliteMessages.open(path)
      ..add(message)
      ..close();
    final store = SqliteMessages.open(path);
    expect(store.every().map(_message), [_message(message.at(1))]);
    store.close();
  });

  final python = Platform.environment['LANTERN_PYTHON'];
  for (final (kind, fill, check) in [
    ('activity', _fillActivity, _checkActivity),
    ('messages', _fillMessages, _checkMessages),
  ]) {
    test('the Python store and this one read each other\'s $kind', () async {
      Future<String> run(String action, String path) async {
        final done = await Process.run(
          python!,
          [
            '../../typescript/test/fixtures/sqlite_cross.py',
            action,
            kind,
            path,
          ],
          environment: {'PYTHONUTF8': '1', 'PYTHONDONTWRITEBYTECODE': '1'},
        );
        expect(done.exitCode, 0, reason: '${done.stderr}');
        return '${done.stdout}';
      }

      final theirs = '${folder.path}/python';
      final ours = '${folder.path}/dart';
      await run('write', theirs);
      fill(ours);
      final read = await run('read', ours);
      expect(read, contains('_2'));
      expect(read, await run('read', theirs));
      check(theirs);
    }, skip: python == null ? 'LANTERN_PYTHON is not set' : null);
  }

  test('the tables are the Python stores\'', () {
    List<String> layout(String path, [String? tables]) {
      final db = sqlite3.open(path);
      if (tables != null) {
        db.execute(tables);
      }
      final rows = db.select(
        "SELECT name || ': ' || sql FROM sqlite_master "
        'WHERE sql IS NOT NULL ORDER BY name',
      );
      db.close();
      return [for (final row in rows) '${row.values.single}'];
    }

    for (final MapEntry(key: what, value: open) in _stores.entries) {
      final source = File(
        '../../python/src/lantern/server/sqlite_$what.py',
      ).readAsStringSync().replaceAll('\r\n', '\n');
      expect(source, contains('\nSCHEMA = 1\n'));
      final tables = RegExp(
        '_TABLES = """(.*?)"""',
        dotAll: true,
      ).firstMatch(source)![1]!;
      final path = '${folder.path}/$what';
      open(path);
      expect(layout(path), layout('$path-python', tables), reason: what);
    }
  });

  test('a file of a newer version is refused, and left as it is', () {
    for (final MapEntry(key: what, value: open) in _stores.entries) {
      final path = '${folder.path}/$what';
      sqlite3.open(path)
        ..execute('CREATE TABLE later (x)')
        ..userVersion = 99
        ..close();
      final before = File(path).readAsBytesSync();
      expect(
        () => open(path),
        throwsA(
          isA<StoreSchemaException>()
              .having((e) => e.what, 'what', what)
              .having((e) => e.found, 'found', 99)
              .having((e) => e.known, 'known', 1)
              .having((e) => '$e', 'said', contains('schema 99')),
        ),
      );
      expect(File(path).readAsBytesSync(), before);
    }
  });

  test('a file is its owner\'s alone, and never a link', () {
    for (final MapEntry(key: what, value: open) in _stores.entries) {
      final path = '${folder.path}/$what';
      open(path);
      expect(FileStat.statSync(path).mode & 0x1ff, 384, reason: '0600');
      final target = '${folder.path}/$what-target';
      final link = '${folder.path}/$what-link';
      Link(link).createSync(target);
      expect(
        () => open(link),
        throwsA(
          isA<FileSystemException>().having(
            (e) => e.message,
            'message',
            contains('is a link'),
          ),
        ),
      );
      expect(File(target).existsSync(), isFalse);
    }
  }, skip: Platform.isWindows ? 'modes and links are not Windows\'s' : null);

  test('a file that cannot be read', () {
    final other = File('${folder.path}/other')
      ..writeAsStringSync('not a database, whatever its name says');
    for (final open in _stores.values) {
      for (final path in [
        '${folder.path}/nowhere/store',
        folder.path,
        other.path,
        '',
        '${folder.path}/cut\u0000short',
      ]) {
        expect(() => open(path), throwsA(anything), reason: path);
      }
    }
    expect(File('${folder.path}/cut').existsSync(), isFalse);
    expect(other.readAsStringSync(), 'not a database, whatever its name says');

    final path = '${folder.path}/messages';
    _fillMessages(path);
    sqlite3.open(path)
      ..execute("UPDATE messages SET created = 'yesterday'")
      ..close();
    final store = SqliteMessages.open(path);
    expect(store.every, throwsFormatException);
    store.close();
  });

  test('a failed write leaves nothing, and the store still works', () {
    final store = SqliteMessages.open('${folder.path}/messages')..add(_letter);
    const sameId = StoredMessage(
      id: 'm_1',
      sender: 'server',
      by: 'ada',
      user: null,
      clientId: 'another',
      created: _at,
      body: 'b',
    );
    expect(() => store.add(sameId, ['lea']), throwsA(isA<SqliteException>()));
    expect(store.every(), hasLength(1));
    expect(store.add(_notice, ['lea']).id, 'm_2');
    store
      ..close()
      ..close();
  });

  // All of them make each new file at the same moment
  const together = 4;
  void checkTogether() {
    for (var round = 0; round < rounds; round++) {
      final store = SqliteActivity.open('${folder.path}/$round');
      expect(store.activity('lea', 0), hasLength(together), reason: '$round');
      store.close();
    }
  }

  test('several isolates make one file', () async {
    warmUp();
    final path = folder.path;
    final start = DateTime.now().millisecondsSinceEpoch + 1000;
    await Future.wait([
      for (var n = 0; n < together; n++)
        Isolate.run(() => openTogether(path, '$n', start)),
    ]);
    checkTogether();
  });

  test('several processes make one file', () async {
    // Built, not `dart run`: that one copies SQLite's library again over the one
    // this process has loaded, and an older Dart then crashes
    final build = await Process.run(Platform.resolvedExecutable, [
      'build',
      'cli',
      '--target=test/support/opener.dart',
      '--output=${folder.path}/built',
    ]);
    expect(build.exitCode, 0, reason: '${build.stdout}${build.stderr}');
    final program =
        '${folder.path}/built/bundle/bin/opener'
        '${Platform.isWindows ? '.exe' : ''}';
    final processes = <Process>[];
    addTearDown(() => processes.forEach(_kill));
    final outputs = <Stream<String>>[];
    for (var n = 0; n < together; n++) {
      final process = await Process.start(program, [folder.path, '$n']);
      processes.add(process);
      outputs.add(
        process.stdout.transform(utf8.decoder).transform(const LineSplitter()),
      );
    }
    final errors = [
      for (final process in processes)
        process.stderr.transform(utf8.decoder).join(),
    ];
    await Future.wait([
      for (final output in outputs) output.firstWhere((l) => l == 'ready'),
    ]);
    final start = DateTime.now().millisecondsSinceEpoch + 500;
    for (final process in processes) {
      process.stdin.writeln(start);
    }
    for (final (n, process) in processes.indexed) {
      expect(await process.exitCode, 0, reason: await errors[n]);
    }
    checkTogether();
  }, timeout: const Timeout(Duration(minutes: 2)));
}

void _kill(Process process) => process.kill();
