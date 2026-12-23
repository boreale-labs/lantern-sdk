// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What a store does, whatever keeps what it holds: the same tests for the
// stores in memory and for those in files.

import 'dart:io';
import 'dart:typed_data';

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

  SqliteTelemetry telemetryFile() {
    final store = SqliteTelemetry.open('${folder.path}/telemetry');
    addTearDown(store.close);
    return store;
  }

  for (final (where, open) in <(String, TelemetryStore Function())>[
    ('memory', MemoryTelemetry.new),
    ('a file', telemetryFile),
  ]) {
    test('the telemetry, in $where', () => _telemetry(open()));
    test('the agreements that ended, in $where', () => _ended(open()));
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
    test('what a message holds beyond its text, in $where', () async {
      await _parts(open());
    });
    test('answers, views and recipients, in $where', () => _said(open()));
    test('the images, in $where', () => _images(open()));
    test('the consoles a message was chosen for, in $where', () async {
      await _targets(open());
    });
  }
}

const String _first = 'Zk3vQ0s1T9bXhR7mWc2LpA';
const String _shelf = 'org.example.exampleshelf';
const String _notes = 'org.example.frostline-notes';

TelemetryKey _key([String user = 'lea', String homebrew = _shelf]) =>
    TelemetryKey(user, 'k7Xc2Rj9TqLw4VbZs81NfA', homebrew);

StoredTelemetry _sent({
  TelemetryKey? key,
  String consent = _first,
  List<String> uses = const ['view', 'history'],
  String? since,
  int seq = 0,
}) => StoredTelemetry(
  key: key ?? _key(),
  platform: 'switch',
  consent: consent,
  received: _at,
  device: 'Living room Switch',
  deviceId: 'd_1',
  uses: uses,
  sections: const ['system'],
  size: 64,
  since: since,
  seq: seq,
);

Future<void> _telemetry(TelemetryStore store) async {
  const document = {
    'app': {'name': 'Étagère', 'version': '2.7.0'},
  };
  const past = TelemetryHistory(
    play: {
      '2026-W49': {'0100ABCD00010000': 340},
    },
  );
  Future<List<String>> apps([String? user]) async => [
    for (final e in await store.entries(user)) e.key.homebrew,
  ];

  final first = await store.save(_sent(since: '2026-12-01'), document, past);
  expect(first.seq, greaterThan(0));
  expect((await store.entries()).single.since, '2026-12-01');
  expect(await store.document(_key()), document);
  expect((await store.history(_key()))?.toJson(), past.toJson());
  expect(await store.document(_key('ada')), isNull);
  expect(await store.history(_key('ada')), isNull);
  (await store.document(_key()))!.clear();
  expect(await store.document(_key()), document, reason: 'a copy');

  final second = await store.save(_sent(key: _key('lea', _notes)), {});
  expect(second.seq, greaterThan(first.seq));
  // A choice stopped: received no later
  await store.save(_sent(uses: ['view'], seq: first.seq), {});
  expect(await apps(), [_shelf, _notes]);
  expect((await store.entries()).first.uses, ['view']);
  expect(await store.history(_key()), isNull);
  final again = await store.save(_sent(), {});
  expect(again.seq, greaterThan(second.seq));
  expect(await apps('lea'), [_notes, _shelf], reason: 'received again');
  expect(await apps('ada'), isEmpty);
  await store.drop(_key());
  expect(await apps(), [_notes]);
  expect((await store.save(_sent(), {})).seq, greaterThan(again.seq));
}

Future<void> _ended(TelemetryStore store) async {
  await store.save(_sent(), {});
  await store.drop(_key());
  expect(await store.ended(_key()), isNull, reason: 'nobody stopped it');
  await store.save(_sent(), {});
  await store.drop(_key(), _first);
  expect(await store.entries(), isEmpty);
  expect(await store.document(_key()), isNull);
  expect(await store.ended(_key()), _first);
  expect(await store.ended(_key('ada')), isNull);
  await store.save(_sent(consent: 'b8NwYf6JrD1uEo5SaHi7Mg'), {});
  expect(await store.ended(_key()), isNull);

  await store.save(_sent(key: _key('lea', _notes)), {});
  await store.save(_sent(key: _key('ada')), {});
  await store.drop(_key(), _first);
  await store.forget('lea');
  expect((await store.entries()).single.key, _key('ada'));
  expect(await store.ended(_key()), isNull);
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

StoredMessage _rich(
  String id, {
  String? user,
  int? expires,
  String? display,
  List<Map<String, Object?>>? rich,
  String? image,
  List<Map<String, Object?>>? actions,
}) => StoredMessage(
  id: id,
  sender: 'server',
  by: 'ada',
  user: user,
  clientId: 'c$id',
  created: _at,
  expires: expires,
  body: id,
  display: display,
  rich: rich,
  image: image,
  actions: actions,
);

StoredImage _image(String sha256) => StoredImage(
  sha256: sha256,
  type: 'image/png',
  width: 128,
  height: 72,
  size: 3,
);

final Uint8List _bytes = Uint8List.fromList(const [0, 1, 255]);

Future<void> _parts(MessageStore store) async {
  const rich = [
    {
      'kind': 'paragraph',
      'runs': [
        {'text': 'Été', 'bold': true},
      ],
    },
  ];
  const actions = [
    {'kind': 'open_messages'},
  ];
  await store.keepImage(_image('aa'), _bytes, _at);
  await store.add(
    _rich(
      'a',
      user: 'lea',
      display: 'banner',
      rich: rich,
      image: 'aa',
      actions: actions,
    ),
  );
  await store.add(_rich('b', user: 'lea', display: 'list'));
  await store.add(_rich('c', user: 'lea'));
  List<Object?> parts(StoredMessage m) => [
    m.display,
    m.rich,
    m.image,
    m.actions,
  ];
  for (final kept in [await store.view('lea'), await store.every()]) {
    expect(kept.map(parts), [
      ['banner', rich, 'aa', actions],
      ['list', null, null, null],
      [null, null, null, null],
    ]);
  }
  final found = await store.find('server', 'ada', 'ca');
  expect(found == null ? null : parts(found), ['banner', rich, 'aa', actions]);
}

Future<void> _said(MessageStore store) async {
  Future<List<Object?>> whom(String id) async => [
    for (final r in await store.recipients(id))
      (r.user, r.views, r.seen, r.answer),
  ];

  await store.add(_rich('a'), ['noa', 'lea']);
  await store.add(_rich('b', user: 'lea'));
  expect(await whom('a'), [
    ('lea', false, null, null),
    ('noa', false, null, null),
  ]);
  expect(await whom('b'), [('lea', false, null, null)]);
  expect(await whom('gone'), isEmpty);

  expect(await store.answer('lea', 'a', 'yes', _at + 1), isTrue);
  expect(await store.answer('lea', 'a', 'yes', _at + 2), isFalse);
  expect(await store.answer('lea', 'gone', 'yes', _at + 2), isFalse);
  expect(await store.answers('lea'), {'a': 'yes'});
  expect(await store.answers('noa'), isEmpty);
  expect(await store.answer('lea', 'a', 'no', _at + 3), isTrue);
  expect(await store.answers('lea'), {'a': 'no'});

  // Nothing is kept of what an account that did not agree saw
  await store.saw('lea', {'a', 'b'}, _at + 4);
  expect(await store.sharesViews('lea'), isFalse);
  await store.shareViews('lea', share: true);
  await store.shareViews('lea', share: true);
  expect(await store.sharesViews('lea'), isTrue);
  expect((await store.recipients('b')).single.seen, isNull);
  await store.saw('lea', {'a', 'gone'}, _at + 5);
  await store.saw('lea', {'a', 'b'}, _at + 6);
  final said = ('lea', true, _at + 5, (choice: 'no', time: _at + 3));
  expect(await whom('a'), [said, ('noa', false, null, null)]);
  expect((await store.recipients('b')).single.seen, _at + 6);

  // Removed from its view, the account is still one the message went to
  await store.hide('lea', 'a');
  await store.hide('lea', 'a');
  await store.hide('lea', 'b');
  expect(await store.view('lea'), isEmpty);
  expect(await whom('a'), [said, ('noa', false, null, null)]);
  expect(await store.recipients('b'), hasLength(1));

  // It takes its agreement back: what it saw goes, its answers stay
  await store.shareViews('lea', share: false);
  expect(await store.sharesViews('lea'), isFalse);
  await store.shareViews('lea', share: true);
  final again = (await store.recipients('a')).first;
  expect((again.seen, again.answer?.choice), (null, 'no'));

  await store.shareViews('noa', share: true);
  await store.saw('noa', {'a'}, _at + 7);
  await store.stopViews();
  expect(await store.sharesViews('lea'), isFalse);
  expect(await store.sharesViews('noa'), isFalse);
  await store.shareViews('noa', share: true);
  expect((await store.recipients('a')).last.seen, isNull);

  await store.saw('noa', {'a'}, _at + 8);
  await store.answer('noa', 'a', 'yes', _at + 8);
  await store.forget('noa');
  expect((await store.recipients('a')).map((r) => r.user), ['lea']);
  expect(await store.answers('noa'), isEmpty);
  expect(await store.sharesViews('noa'), isFalse);

  await store.purge(_at, _at);
  expect(await store.answers('lea'), isEmpty, reason: 'gone with the message');
  expect(await store.recipients('a'), isEmpty);
}

// [L-5.9-48] [L-5.9-51]
Future<void> _targets(MessageStore store) async {
  Target target(String console, String homebrew, String device) =>
      Target(console: console, homebrew: homebrew, device: device);
  final shelf = target('console-1', _shelf, 'Switch');
  final notes = target('console-1', _notes, 'Switch');
  final other = target('console-2', _shelf, 'Deck');
  Future<Map<String, List<Object?>>> kept([String? user]) async => {
    for (final MapEntry(key: id, value: found) in (await store.targets(
      user,
    )).entries)
      id: [for (final t in found) (t.console, t.homebrew, t.device)],
  };
  List<Object?> are(List<Target> targets) => [
    for (final t in targets) (t.console, t.homebrew, t.device),
  ];

  await store.add(_rich('a', user: 'lea'), const [], [shelf, notes, other]);
  await store.add(_rich('b', user: 'noa'), const [], [shelf]);
  await store.add(_rich('c', user: 'lea'));
  expect(await kept('lea'), {
    'a': are([shelf, notes, other]),
  });
  expect((await kept()).keys, unorderedEquals(['a', 'b']));
  await store.untarget(TelemetryKey('lea', shelf.console, shelf.homebrew));
  expect(await kept(), {
    'a': are([notes, other]),
    'b': are([shelf]),
  });
  await store.untarget();
  expect(await kept(), {'a': isEmpty, 'b': isEmpty});
  await store.forget('noa');
  expect(await kept(), {'a': isEmpty});
}

Future<void> _images(MessageStore store) async {
  Future<List<String>> kept() async => [
    for (final sha256 in ['aa', 'bb', 'cc'])
      if (await store.image(sha256) != null) sha256,
  ];

  await expectLater(
    () async => store.add(_rich('a', user: 'lea', image: 'aa')),
    throwsA(isA<UnknownImageException>()),
  );
  expect(await store.every(), isEmpty, reason: 'nothing was kept');
  expect(await store.image('aa'), isNull);
  expect(await store.imageData('aa'), isNull);

  for (final sha256 in ['aa', 'bb', 'cc']) {
    await store.keepImage(_image(sha256), _bytes, _at);
  }
  final image = await store.image('aa');
  expect(
    (image?.sha256, image?.type, image?.width, image?.height, image?.size),
    ('aa', 'image/png', 128, 72, 3),
  );
  expect(await store.imageData('aa'), _bytes);

  await store.add(_rich('a', user: 'lea', image: 'aa', expires: _at + 60));
  await store.add(_rich('b', user: 'lea', image: 'aa'));
  await store.keepImage(_image('cc'), _bytes, _at + 10); // it came again
  await store.sweepImages(_at);
  expect(await kept(), ['aa', 'bb', 'cc'], reason: 'none came before');
  await store.sweepImages(_at + 10);
  expect(await kept(), ['aa', 'cc'], reason: 'no message ever named it');

  await store.purge(0, _at + 60);
  await store.sweepImages(0);
  expect(await kept(), ['aa', 'cc'], reason: 'another message has it');
  await store.forget('lea');
  await store.sweepImages(0);
  expect(await kept(), ['cc'], reason: 'its last message is gone');
}
