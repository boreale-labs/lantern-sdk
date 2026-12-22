// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What a store does, whatever keeps what it holds: the same tests for the
// stores in memory and for those in files.

import 'dart:io';

import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';
import 'package:test/test.dart';

const int _at = 1796385600; // 2026-12-04T12:00:00Z

void main() {
  late Directory folder;
  setUp(() => folder = Directory.systemTemp.createTempSync('lantern-store'));
  tearDown(() => folder.deleteSync(recursive: true));

  SqliteActivity activityFile() {
    final store = SqliteActivity.open('${folder.path}/activity');
    addTearDown(store.close);
    return store;
  }

  SqliteMessages messagesFile() {
    final store = SqliteMessages.open('${folder.path}/messages');
    addTearDown(store.close);
    return store;
  }

  for (final (where, open) in <(String, ActivityStore Function())>[
    ('memory', MemoryActivity.new),
    ('a file', activityFile),
  ]) {
    test('the activity, in $where', () => _activity(open()));
  }
  for (final (where, open) in <(String, MessageStore Function())>[
    ('memory', MemoryMessages.new),
    ('a file', messagesFile),
  ]) {
    test('the messages, in $where', () => _messages(open()));
  }
}

Future<void> _activity(ActivityStore store) async {
  StoredActivity item({
    String user = 'lea',
    String kind = 'download',
    String deviceId = 'd_1',
    String? titleId = '0100AB1200010000',
    String? homebrew,
    int time = _at,
  }) => StoredActivity(
    id: 'a_1',
    user: user,
    kind: kind,
    time: time,
    device: 'console',
    deviceId: deviceId,
    platform: 'switch',
    titleId: titleId,
    homebrew: homebrew,
  );

  Future<int> count(String user) async =>
      (await store.activity(user, 0)).length;

  expect(await store.add(item(), _at - 3600), isTrue);
  expect(await store.add(item(), _at - 3600), isFalse, reason: 'the same');
  expect(await store.add(item(), _at), isTrue, reason: 'not after since');
  expect(await store.add(item(deviceId: 'd_2'), 0), isTrue);
  expect(await store.add(item(titleId: null, homebrew: 'h'), 0), isTrue);
  expect(await store.add(item(titleId: null, homebrew: 'h'), 0), isFalse);
  expect(await store.add(item(kind: 'save'), 0), isTrue);
  expect(await store.add(item(kind: 'save'), 0), isTrue);

  final items = await store.activity('lea', _at - 1);
  expect(items, hasLength(6));
  for (var i = 1; i < items.length; i++) {
    expect(items[i].seq, lessThan(items[i - 1].seq), reason: 'newest first');
  }
  expect(await store.activity('lea', _at), isEmpty, reason: 'since itself');

  for (var i = 0; i < activityLimit + 5; i++) {
    await store.add(item(user: 'noa', kind: 'save', time: _at + 3600), _at);
  }
  expect(await count('noa'), activityLimit);
  expect(await count('lea'), 6, reason: 'another account is not trimmed');
  await store.purge(_at);
  expect(await count('lea'), 0);
  expect(await count('noa'), activityLimit);
  await store.forget('noa');
  expect(await count('noa'), 0);
}

Future<void> _messages(MessageStore store) async {
  StoredMessage message(
    String id,
    String? user, {
    int created = _at,
    int? expires,
    String? clientId,
  }) => StoredMessage(
    id: id,
    sender: 'server',
    by: 'ada',
    user: user,
    clientId: clientId ?? 'c$id',
    created: created,
    expires: expires,
    body: id,
  );
  String ids(List<StoredMessage> messages) => messages.map((m) => m.id).join();

  final a = await store.add(message('a', 'lea'));
  final b = await store.add(message('b', null), ['lea', 'noa', 'lea']);
  await store.add(message('c', 'noa'));
  await store.add(message('d', 'lea'));
  expect(a.seq, greaterThan(0));
  expect(b.seq, greaterThan(a.seq));

  final again = await store.add(message('z', 'lea', clientId: 'ca'));
  expect((again.id, again.seq), ('a', a.seq), reason: 'the same client id');
  expect((await store.find('server', 'ada', 'ca'))?.id, 'a');
  expect(await store.find('account', 'ada', 'ca'), isNull);

  expect(ids(await store.view('lea')), 'abd');
  expect(ids(await store.view('noa')), 'bc');
  expect(ids(await store.every()), 'abcd');
  expect(ids(await store.every('lea')), 'ad');

  expect(await store.readUpTo('lea'), 0);
  expect(await store.markRead('lea', b.seq), isTrue);
  expect(await store.markRead('lea', a.seq), isFalse);
  expect(await store.markRead('lea', b.seq), isFalse);
  expect(await store.readUpTo('lea'), b.seq);

  for (final id in ['a', 'b', 'c']) {
    await store.hide('lea', id); // c is noa's: nothing of it changes
  }
  expect(ids(await store.view('lea')), 'd');
  expect(ids(await store.view('noa')), 'bc');
  expect(ids(await store.every()), 'abcd');

  await store.add(message('e', null), ['lea']);
  await store.trim(null, 1);
  await store.trim('lea', 5);
  expect(ids(await store.every()), 'acde', reason: 'one announcement kept');
  await store.trim('lea', 1);
  expect(ids(await store.every()), 'cde');

  await store.add(
    message('f', 'noa', created: _at + 3600, expires: _at + 7200),
  );
  await store.forget('lea');
  expect(ids(await store.every()), 'cef');
  expect(await store.view('lea'), isEmpty, reason: 'nor the announcement');
  expect(await store.readUpTo('lea'), 0);

  await store.purge(_at, _at);
  expect(ids(await store.every()), 'f', reason: 'created until then');
  await store.purge(_at, _at + 7200);
  expect(await store.every(), isEmpty, reason: 'expired');
}
