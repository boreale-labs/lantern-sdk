// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// SqliteGroups does what MemoryGroups does (SPEC.md § 28), survives a restart,
// and is the file the Python library's SqliteGroups reads and writes.

import 'dart:io';

import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';
import 'package:test/test.dart';

StoredGroupDocument _document(String user, String device, String name) =>
    StoredGroupDocument(
      user: user,
      homebrew: 'org.example.frostline',
      device: device,
      name: name,
      seq: 7,
      sealed: 'c2VhbGVk',
    );

void main() {
  late Directory folder;
  setUp(() => folder = Directory.systemTemp.createTempSync('lantern-groups'));
  tearDown(() => folder.deleteSync(recursive: true));

  for (final kind in ['memory', 'sqlite']) {
    test(
      '$kind: keeps the last, erases what it is told to (L-28-6, L-28-12)',
      () async {
        final GroupStore store;
        if (kind == 'memory') {
          store = MemoryGroups();
        } else {
          final file = SqliteGroups.open('${folder.path}/groups');
          addTearDown(file.close);
          store = file;
        }
        final start = await store.change();
        await store.keep([
          _document('lea', 'd_1', 'day'),
          _document('lea', 'd_2', 'day'),
          _document('noa', 'd_3', 'day'),
        ]);
        await store.keep([_document('lea', 'd_1', 'day')]);
        await store.saw('d_1', '2026-12-22T19:30:00Z');
        expect(await store.change(), start + 4);
        expect(await store.documents('lea'), hasLength(2));
        expect(await store.users(), {'lea', 'noa'});
        expect(await store.seen('d_1'), '2026-12-22T19:30:00Z');
        await store.erase('lea', device: 'd_1');
        expect((await store.documents('lea')).single.device, 'd_2');
        expect(await store.seen('d_1'), isNull);
        await store.erase('lea', homebrew: 'org.example.frostline');
        expect(await store.users(), {'noa'});
        await store.clear();
        expect(await store.users(), isEmpty);
        // Never a count given before
        expect(await store.change(), start + 4);
      },
    );
  }

  test('a file opened again holds what it held', () {
    final path = '${folder.path}/groups';
    SqliteGroups.open(path)
      ..keep([_document('lea', 'd_1', 'day')])
      ..close();
    final again = SqliteGroups.open(path);
    addTearDown(again.close);
    expect(again.documents('lea').single.seq, 7);
    expect(again.change(), 1);
  });

  final python = Platform.environment['LANTERN_PYTHON'];
  test('the Python library reads and writes the same file', () async {
    final path = '${folder.path}/groups';
    final first = SqliteGroups.open(path)
      ..keep([_document('lea', 'd_1', 'day')]);
    addTearDown(first.close);
    final done = await Process.run(python!, ['test/support/groups.py', path]);
    expect(done.exitCode, 0, reason: '${done.stderr}');
    expect('${done.stdout}'.trim(), 'd_1 day 7 1');
    expect(first.documents('lea').map((d) => d.device).toSet(), {
      'd_1',
      'd_py',
    });
    expect(first.change(), 2);
  }, skip: python == null ? 'LANTERN_PYTHON is not set' : null);
}
