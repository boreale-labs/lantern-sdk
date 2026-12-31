// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What a store does, whatever keeps what it holds: the same tests for the
// stores in memory and for those in files.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';
import 'package:test/test.dart';

import '../../test/support/offline_store.dart';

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

  SqliteAccounts accountsFile() {
    final store = SqliteAccounts.open('${folder.path}/accounts');
    addTearDown(store.close);
    return store;
  }

  for (final (where, open)
      in <(String, (AccountAdmin, Accounts, Tokens) Function())>[
        (
          'memory',
          () {
            final accounts = MemoryAccounts();
            return (accounts, accounts, MemoryTokens());
          },
        ),
        (
          'a file',
          () {
            final all = accountsFile();
            return (all, all, all);
          },
        ),
      ]) {
    test('the accounts, in $where', () async {
      final (admin, accounts, _) = open();
      await _accounts(admin, accounts);
    });
    test('the tokens, in $where', () async {
      final (admin, _, tokens) = open();
      await _tokens(admin, tokens);
    });
    test('the invitations, in $where', () => _invitations(open().$1));
    test('the keys of suspended devices, in $where (L-5.11-11)', () async {
      final (admin, _, tokens) = open();
      await _holds(admin, tokens, tokens as Holds);
    });
    test('why an access is suspended, in $where (§ 5.11)', () async {
      final (admin, _, tokens) = open();
      await _suspensions(admin, tokens, tokens as Holds);
    });
  }
  test(
    'what a file of accounts also does',
    () => _accountsFile(accountsFile()),
  );
  for (final (where, open) in <(String, RequestStore Function())>[
    ('memory', MemoryRequests.new),
    (
      'a file',
      () {
        final store = SqliteRequests.open('${folder.path}/requests');
        addTearDown(store.close);
        return store;
      },
    ),
  ]) {
    test('the requests, in $where', () => _requests(open()));
  }
  var files = 0;
  for (final (where, open) in <(String, OfflineStore Function())>[
    ('memory', MemoryOffline.new),
    (
      'a file',
      () {
        final store = SqliteOffline.open('${folder.path}/offline${files++}');
        addTearDown(store.close);
        return store;
      },
    ),
  ]) {
    test('the permits, in $where', () => checkOfflineStore(open));
  }
  for (final (where, open) in <(String, SyncStore Function(int Function()))>[
    ('memory', (clock) => MemorySyncStore(clock: clock)),
    (
      'a file',
      (clock) {
        final store = SqliteSync.open('${folder.path}/sync', clock: clock);
        addTearDown(store.close);
        return store;
      },
    ),
  ]) {
    test('the sync data, in $where', () => _sync(open(() => _at * 1000)));
    test('the deletions too old, in $where', () => _deletions(open));
  }
  test('a file of sync data keeps its deletions 30 days at least', () {
    final path = '${folder.path}/sync';
    expect(() => SqliteSync.open(path, retentionDays: 29), throwsArgumentError);
    expect(File(path).existsSync(), isFalse);
  });
  for (final (where, open) in <(String, Future<AppBackupStore> Function())>[
    ('memory', () async => MemoryAppBackups()),
    ('a folder', () => FileAppBackups.open('${folder.path}/backups')),
  ]) {
    test("the apps' own backups, in $where", () async {
      await _appBackups(await open());
    });
  }

  // [L-9.5-36]
  test("erasing what was said keeps an index's unknown keys", () async {
    final dir = Directory('${folder.path}/told')..createSync();
    final index = File('${dir.path}/index.json');
    index.writeAsStringSync(
      jsonEncode({
        'schema': 1,
        'x_top': true,
        'backups': [
          {
            'user': 'lea',
            'seq': 1,
            'x_entry': 'kept',
            'parts': ['activity'],
            'app_version': '1.5.0',
          },
        ],
      }),
    );
    await (await FileAppBackups.open(dir.path)).forgetParts();
    expect(jsonDecode(index.readAsStringSync()), {
      'schema': 1,
      'x_top': true,
      'backups': [
        {'user': 'lea', 'seq': 1, 'x_entry': 'kept'},
      ],
    });

    const newer =
        '{"schema": 2, "backups": [{"user": "lea", "parts": ["activity"]}]}';
    index.writeAsStringSync(newer);
    await (await FileAppBackups.open(dir.path)).forgetParts();
    expect(index.readAsStringSync(), newer);
  });

  for (final (where, open) in <(String, Future<SaveStore> Function())>[
    ('memory', () async => MemorySaves()),
    ('a folder', () => FileSaves.open('${folder.path}/saves')),
  ]) {
    test('the save backups, in $where', () async => _saves(await open()));
    test('the uploads, in $where', () async => _uploads(await open()));
    test(
      'the line of a backup, in $where',
      () async => _lineage(await open() as SaveLineageStore),
    );
  }
  for (final (where, open) in <(String, EventStore Function())>[
    ('memory', MemoryEvents.new),
    (
      'a file',
      () {
        final store = SqliteEvents.open('${folder.path}/events');
        addTearDown(store.close);
        return store;
      },
    ),
  ]) {
    test('the events, in $where', () => _events(open()));
    test('an account forgotten, in $where', () => _forgotten(open()));
  }
  for (final (where, open) in <(String, ChangeLog Function(int))>[
    ('memory', (keep) => MemoryJournal(keep: keep)),
    (
      'a file',
      (keep) {
        final log = SqliteJournal.open('${folder.path}/journal', keep: keep);
        addTearDown(log.close);
        return log;
      },
    ),
  ]) {
    test('the changes of a library, in $where', () => _changes(open(3)));
    test('a log keeps one change or more, in $where', () {
      expect(() => open(0), throwsArgumentError);
    });
  }

  for (final (where, open) in <(String, TelemetryStore Function())>[
    ('memory', MemoryTelemetry.new),
    ('a file', telemetryFile),
  ]) {
    test('the telemetry, in $where', () => _telemetry(open()));
    test('the agreements that ended, in $where', () => _ended(open()));
    test('the rankings, in $where', () => _rankings(open()));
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

Future<void> _rankings(TelemetryStore store) async {
  final entry = StoredTelemetry(
    key: _key(),
    platform: 'switch',
    consent: _first,
    received: _at,
    device: 'Living room Switch',
    deviceId: 'd_1',
    uses: const ['rankings'],
    sections: const ['play'],
    size: 64,
    rankingsAccounts: 3,
  );
  expect((await store.save(entry, {})).rankingsAccounts, 3);
  expect((await store.entries()).single.rankingsAccounts, 3);
  expect(await store.rankings(), isNull);
  for (final week in ['2026-W51', '2026-W52']) {
    final kept = {
      'period': [week],
    };
    await store.keepRankings(kept);
    expect(await store.rankings(), kept);
  }
  await store.forget('lea');
  expect(await store.rankings(), isNotNull, reason: 'they name nobody');
  await store.keepRankings(null);
  expect(await store.rankings(), isNull);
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

List<Object?> _account(AccountInfo a) => [
  a.name, a.scopes, a.frozen, a.created, a.ratingCap?.toJson(), //
];

// [L-5.7-7]
Future<void> _holds(AccountAdmin admin, Tokens tokens, Holds holds) async {
  await admin.createUser(const AccountInfo('lea', ['library'], created: _at));
  final key = Uint8List(32)..fillRange(0, 32, 7);
  final other = Uint8List(32);
  final console = TokenRecord(
    id: 'd_1',
    account: 'lea',
    device: 'console',
    scopes: const ['library'],
    created: _at,
    expires: _at + 1, // expired counts too
    key: key,
    suspended: true,
  );
  await tokens.insert('hash-1', console);
  expect(await holds.keySuspended(key), isTrue);
  expect(await holds.keySuspended(other), isFalse);
  await holds.hold(console);
  expect(await tokens.revoke('hash-1'), isTrue);
  expect(await holds.keySuspended(key), isTrue);
  final held = (await holds.holds()).single;
  expect(
    [held.id, held.account, held.device, held.key],
    ['d_1', 'lea', 'console', key],
  );
  expect(await holds.releaseHold('d_1'), isTrue);
  expect(await holds.releaseHold('d_1'), isFalse);
  expect(await holds.keySuspended(key), isFalse);
  expect(await holds.holds(), isEmpty);
}

Future<void> _suspensions(
  AccountAdmin admin,
  Tokens tokens,
  Holds holds,
) async {
  // [L-5.11-4] [L-5.11-11] [L-5.11-13]
  const later = 32503680000; // 3000-01-01
  const why = AccessSuspension(
    reason: 'Back on Monday.',
    language: 'en',
    until: later,
    messages: false,
  );
  final kept = admin as SuspensionAdmin;
  await admin.createUser(const AccountInfo('lea', ['library'], created: _at));
  expect((await kept.suspendUser('lea', why))?.suspension, why);
  expect(await kept.suspendUser('sam', why), isNull);
  Future<AccountInfo?> lea() async =>
      (await admin.users()).singleWhere((a) => a.name == 'lea');
  expect((await lea())?.frozen, isTrue);
  expect((await lea())?.suspension, why);
  await admin.updateUser('lea', scopes: ['library']);
  expect((await lea())?.suspension, why, reason: 'no state: left as it is');
  await admin.updateUser('lea', frozen: true);
  expect((await lea())?.suspension, isNull, reason: 'replaced by none');
  await kept.suspendUser('lea', why);
  await admin.updateUser('lea', frozen: false);
  expect((await lea())?.suspension, isNull, reason: 'erased');
  await kept.suspendUser('lea', const AccessSuspension(until: 1));
  expect((await lea())?.frozen, isFalse, reason: 'over');

  for (final (id, until, held) in [('d_1', later, true), ('d_2', 1, false)]) {
    final key = Uint8List(32)..fillRange(0, 32, until == 1 ? 1 : 2);
    final console = TokenRecord(
      id: id,
      account: 'lea',
      device: 'console',
      scopes: const ['library'],
      created: _at,
      key: key,
      suspended: true,
      suspension: AccessSuspension(reason: 'This console.', until: until),
    );
    await tokens.insert('hash-$id', console);
    final found = await tokens.find('hash-$id');
    expect(found?.suspension, console.suspension);
    expect(found?.suspended, held);
    expect(await holds.keySuspended(key), held);
    await holds.hold(console);
    expect(await tokens.revoke('hash-$id'), isTrue);
    expect(await holds.keySuspended(key), held);
    expect((await holds.holds()).singleWhere((h) => h.id == id).until, until);
  }
}

Future<void> _accounts(AccountAdmin admin, Accounts accounts) async {
  const lea = AccountInfo(
    'lea',
    ['library', 'saves'],
    created: _at,
    ratingCap: RatingCap(age: 12, unrated: 'hide'),
  );
  await admin.createUser(lea);
  await admin.createUser(
    const AccountInfo('noa', ['library'], frozen: true, created: _at),
  );
  await expectLater(
    () async => admin.createUser(const AccountInfo('lea', ['admin'])),
    throwsA(
      isA<AdminException>().having(
        (e) => e.failure,
        'failure',
        AdminFailure.exists,
      ),
    ),
  );
  expect(_account((await accounts.account('lea'))!), _account(lea));
  expect((await accounts.account('noa'))?.frozen, isTrue);
  expect(await accounts.account('sam'), isNull);
  expect((await admin.users()).map((u) => u.name), ['lea', 'noa']);

  final frozen = await admin.updateUser('lea', frozen: true);
  expect(
    [frozen?.frozen, frozen?.scopes, frozen?.ratingCap?.age],
    [
      true,
      ['library', 'saves'],
      12,
    ],
  );
  final cut = await admin.updateUser('lea', scopes: ['library']);
  expect(cut?.frozen, isTrue);
  expect(cut?.scopes, ['library']);
  expect((await admin.updateUser('noa', frozen: false))?.frozen, isFalse);
  expect(await admin.updateUser('sam', frozen: true), isNull);

  expect(await admin.deleteUser('lea'), isTrue);
  expect(await admin.deleteUser('lea'), isFalse);
  expect((await admin.users()).map((u) => u.name), ['noa']);
}

List<Object?> _token(TokenRecord t) => [
  t.id, t.account, t.device, t.scopes, t.created, t.expires, t.key, //
  t.ratingCap?.toJson(), t.invitation, t.app?.toJson(), t.lastUsed, //
  t.suspended,
];

final TokenRecord _whole = TokenRecord(
  id: 'd_1',
  account: 'lea',
  device: 'Console du salon d\'été',
  scopes: const ['library', 'saves'],
  created: _at,
  expires: _at + 60,
  key: Uint8List.fromList(List.filled(32, 7)),
  ratingCap: const RatingCap(age: 7),
  invitation: 'i_1',
  app: const ClientApp(name: 'Paper Shelf', version: '2.1.0'),
  lastUsed: _at + 30,
  suspended: true,
);
const TokenRecord _plain = TokenRecord(
  id: 'd_2',
  account: 'lea',
  device: 'tablet',
  scopes: ['library'],
  created: _at,
);

// [L-5.8-4]
Future<void> _tokens(AccountAdmin admin, Tokens store) async {
  await admin.createUser(const AccountInfo('lea', ['library', 'saves']));
  await store.insert('hash-1', _whole);
  await store.insert('hash-2', _plain);
  expect(_token((await store.find('hash-1'))!), _token(_whole));
  expect(await store.find('hash-3'), isNull);
  expect(
    [for (final (hash, t) in await store.list()) (hash, t.id)],
    [('hash-1', 'd_1'), ('hash-2', 'd_2')],
    reason: 'an expired one too: the server says which still work',
  );

  final used = await store.update('hash-2', lastUsed: _at + 60);
  expect((used?.device, used?.lastUsed), ('tablet', _at + 60));
  const app = ClientApp(name: 'Paper Shelf', version: '3.0.0');
  final named = await store.update('hash-2', device: 'Deck', app: app);
  expect(
    (named?.device, named?.app?.version, named?.lastUsed),
    ('Deck', '3.0.0', _at + 60),
  );
  expect(_token((await store.find('hash-2'))!), _token(named!));
  expect(_token((await store.update('hash-1'))!), _token(_whole));

  expect(await store.revoke('hash-1'), isTrue);
  expect(await store.revoke('hash-1'), isFalse);
  expect(await store.update('hash-1', device: 'back'), isNull);
  expect(await store.find('hash-1'), isNull, reason: 'it did not come back');
}

// [L-5.5-2]
Future<void> _invitations(AccountAdmin store) async {
  await store.createUser(const AccountInfo('lea', ['library']));
  AccountInvitation made(String id, String code, {int devices = 1}) =>
      AccountInvitation(
        id: id,
        code: code,
        user: 'lea',
        scopes: const ['library'],
        expires: _at + 60,
        devices: devices,
        ratingCap: const RatingCap(age: 10),
        note: 'for Noor',
        created: _at,
      );
  await store.createInvitation(made('i_1', 'BCDF-GHJK', devices: 2));
  await store.createInvitation(made('i_2', 'LMNP-QRST'));
  final kept = (await store.invitations()).first;
  expect(
    [kept.id, kept.code, kept.user, kept.scopes, kept.expires, kept.devices],
    [
      'i_1',
      'BCDF-GHJK',
      'lea',
      ['library'],
      _at + 60,
      2,
    ],
  );
  expect(
    [kept.used, kept.ratingCap?.toJson(), kept.note, kept.created],
    [
      0,
      {'age': 10},
      'for Noor',
      _at,
    ],
  );

  for (final code in ['', 'BCDFGHJ', 'BCDFGHJKL', 'BCDFGHJL']) {
    expect(await store.redeem(code, _at), isNull, reason: code);
  }
  expect(await store.redeem('BCDFGHJK', _at + 60), isNull, reason: 'expired');
  expect((await store.redeem('BCDFGHJK', _at))?.used, 1);
  expect((await store.redeem('BCDFGHJK', _at))?.used, 2);
  expect(await store.redeem('BCDFGHJK', _at), isNull, reason: 'used up');
  expect((await store.invitations()).map((i) => i.used), [2, 0]);

  expect(await store.revokeInvitation('i_2'), isTrue);
  expect(await store.revokeInvitation('i_2'), isFalse);
  expect(await store.redeem('LMNPQRST', _at), isNull);
}

void _accountsFile(SqliteAccounts store) {
  store
    ..createUser(const AccountInfo('lea', ['library', 'saves']))
    ..insert('hash-1', _whole)
    ..insert('hash-2', _plain);
  expect(store.account('lea')?.created, isNotNull);

  expect(store.setRatingCap('lea', const RatingCap(age: 3)), isTrue);
  expect(store.account('lea')?.ratingCap?.age, 3);
  expect(store.setRatingCap('lea', null), isTrue);
  expect(store.account('lea')?.ratingCap, isNull);
  expect(store.setRatingCap('sam', null), isFalse);

  expect(store.setSuspended('d_1', suspended: false), isTrue);
  expect(store.find('hash-1')?.suspended, isFalse);
  expect(store.setSuspended('d_2', suspended: true), isTrue);
  expect(store.find('hash-2')?.suspended, isTrue);
  expect(store.setSuspended('d_3', suspended: true), isFalse);

  // Its devices' scopes are cut back with its own, for good
  store
    ..updateUser('lea', scopes: ['library'])
    ..updateUser('lea', scopes: ['library', 'saves']);
  expect(store.find('hash-1')?.scopes, ['library']);

  // Its devices and its invitations go with it
  store
    ..createInvitation(
      const AccountInvitation(
        id: 'i_1',
        code: 'BCDF-GHJK',
        user: 'lea',
        scopes: ['library'],
        expires: _at + 60,
        devices: 1,
        created: _at,
      ),
    )
    ..deleteUser('lea');
  expect(store.list(), isEmpty);
  expect(store.invitations(), isEmpty);
  expect(() => store.insert('hash-1', _whole), throwsA(anything));
  expect(store.list(), isEmpty, reason: 'nobody\'s');
}

List<Object?> _request(StoredRequest r) => [
  r.id, r.user, r.platform, r.titleId, r.name, r.status, r.created, //
  r.updated, r.reason,
];

Future<void> _requests(RequestStore store) async {
  const first = StoredRequest(
    id: 'r_2',
    user: 'lea',
    platform: 'switch',
    titleId: '0100000000000001',
    name: 'Frostline',
    status: 'open',
    created: _at,
  );
  const second = StoredRequest(
    id: 'r_1',
    user: 'noa',
    platform: 'ps5',
    titleId: 'CUSA00001',
    status: 'open',
    created: _at,
  );
  await store.add(first);
  await store.add(second);
  expect((await store.requests(null)).map(_request), [
    _request(first),
    _request(second),
  ]);
  expect((await store.requests('noa')).single.id, 'r_1');

  final declined = await store.setStatus('r_2', 'declined', 'no', _at + 60);
  expect(
    _request(declined!),
    _request(first.withStatus('declined', 'no', _at + 60)),
  );
  expect(_request((await store.requests('lea')).single), _request(declined));
  final done = await store.setStatus('r_2', 'done', null, _at + 120);
  expect((done?.status, done?.reason), ('done', null));
  expect(await store.setStatus('r_3', 'done', null, _at), isNull);

  expect(await store.remove('noa', 'r_2'), isNull, reason: 'another\'s');
  expect((await store.remove('lea', 'r_2'))?.id, 'r_2');
  expect(await store.remove('lea', 'r_2'), isNull);
  await store.forget('noa');
  expect(await store.requests(null), isEmpty);
}

Matcher _refused(int status) =>
    throwsA(isA<ServerProblem>().having((e) => e.status, 'status', status));

SyncItem _wish(String key, String time, {Object? value, bool gone = false}) =>
    SyncItem(
      key: key,
      value: value,
      deleted: gone ? true : null,
      updated: time,
      nulls: !gone && value == null ? const {'value'} : const {},
    );

const String _early = '2026-12-04T11:00:00.000Z';
const String _late = '2026-12-04T11:30:00.000Z';

Future<void> _sync(SyncStore store) async {
  Future<SyncRead> merge(
    String generation,
    List<SyncItem> items, {
    String? ifMatch,
    int limit = 10,
  }) async => store.merge(
    'lea',
    'wishes',
    generation,
    items,
    ifMatch: ifMatch,
    now: _at * 1000,
    skew: 300,
    limit: limit,
  );
  List<Object?> said(SyncRead read) => [
    read.rev,
    for (final i in read.items) (i.key, i.value, i.deleted, i.rev),
  ];

  final (:generation, :collections) = await store.overview('lea', [
    'wishes',
    'installed',
  ]);
  expect(generation, startsWith('g_'));
  expect(collections, {'wishes': (0, 0), 'installed': (0, 0)});

  final first = await merge(generation, [
    _wish('a', _early, value: 1),
    _wish('b', _early, value: 'é'),
    _wish('n', _early),
    _wish('a', _late, value: 2.5),
  ]);
  expect(said(first), [
    4,
    ('a', 1, false, 1),
    ('b', 'é', false, 2),
    ('n', null, false, 3),
    ('a', 2.5, false, 4),
  ]);
  expect(first.items.first.kept, _at * 1000);
  // An older one is not kept: what is there is said back
  final older = await merge(generation, [_wish('a', _early, value: 9)]);
  expect(said(older), [4, ('a', 2.5, false, 4)]);
  await merge(generation, [_wish('b', _late, gone: true)]);

  final whole = await store.read('lea', 'wishes', null);
  expect(whole.generation, generation);
  expect(said(whole), [5, ('n', null, false, 3), ('a', 2.5, false, 4)]);
  expect(whole.items.last.updated, _late);
  expect(said(await store.read('lea', 'wishes', 3)), [
    5,
    ('a', 2.5, false, 4),
    ('b', null, true, 5),
  ]);
  expect((await store.overview('lea', ['wishes'])).collections, {
    'wishes': (5, 2),
  });

  await expectLater(() async => store.read('lea', 'wishes', 6), _refused(400));
  await expectLater(() => merge('g_other', []), _refused(409));
  await expectLater(
    () => merge(generation, [], ifMatch: '"$generation-4"'),
    _refused(412),
  );
  expect((await merge(generation, [], ifMatch: '"$generation-5"')).rev, 5);
  // The deletion counts, and nothing of a refused merge is kept
  await expectLater(
    () => merge(generation, [
      _wish('a', _late, value: 3),
      _wish('c', _late, value: 3),
      _wish('d', _late, value: 3),
    ], limit: 4),
    _refused(413),
  );
  expect((await store.read('lea', 'wishes', null)).rev, 5);
  expect((await merge(generation, [_wish('c', _late)], limit: 4)).rev, 6);

  await store.erase('lea', 'installed');
  final after = await store.read('lea', 'wishes', null);
  expect(after.generation, isNot(generation));
  expect(after.rev, 6);
  await store.erase('lea');
  final erased = await store.read('lea', 'wishes', null);
  expect(erased.generation, isNot(after.generation));
  expect(erased.rev, 0);
  expect(erased.items, isEmpty);
  await store.forget('lea');
  final again = await store.read('lea', 'wishes', null);
  expect(again.generation, isNot(erased.generation));
}

// [L-20.5-2]
Future<void> _deletions(SyncStore Function(int Function()) open) async {
  const day = 86400000;
  var now = _at * 1000;
  final store = open(() => now);
  final generation = (await store.overview('lea', [])).generation;
  await store.merge(
    'lea',
    'wishes',
    generation,
    [_wish('a', _early, gone: true), _wish('b', _early, value: 1)],
    now: now,
    skew: 300,
    limit: 10,
  );
  now += 30 * day;
  expect((await store.read('lea', 'wishes', 0)).items, hasLength(2));
  now += 1;
  await expectLater(() async => store.read('lea', 'wishes', 0), _refused(410));
  expect((await store.read('lea', 'wishes', 1)).items.map((i) => i.key), ['b']);
}

AppBackup _backup(
  String id, {
  String homebrew = _shelf,
  JsonObject extra = const {},
}) => AppBackup(
  platform: 'switch',
  homebrew: homebrew,
  backupId: id,
  created: '2026-12-04T12:00:00Z',
  size: 5,
  sha256: 'ab' * 32,
  device: 'Console du salon d\'été',
  deviceId: 'd_1',
  encryption: const AppEncryption(
    scheme: 'lantern-app-e2e-1',
    keyId: '0a1b2c3d4e5f6071',
  ),
  extra: extra,
);

// [L-9.5-8]
Future<void> _appBackups(AppBackupStore store) async {
  Future<List<String>> ids(String user) async => [
    for (final b in await store.backups(user)) b.entry.backupId,
  ];
  Uint8List bytes(String text) => utf8.encode(text);

  expect(await ids('lea'), isEmpty);
  expect(await store.archive('lea', 'b_1'), isNull);
  await store.keep('lea', _backup('b_1'), bytes('first'));
  await store.keep('noa', _backup('b_2'), bytes('other'));
  await store.keep('lea', _backup('b_3', homebrew: _notes), bytes('third'));
  expect(await ids('lea'), ['b_1', 'b_3']);
  final [first, third] = await store.backups('lea');
  expect(third.seq, greaterThan(first.seq));
  expect(first.entry.toJson(), _backup('b_1').toJson());

  final file = (await store.archive('lea', 'b_1'))!;
  expect(file.size, 5);
  expect(await file.open(0, 5).expand((b) => b).toList(), bytes('first'));
  expect(await file.open(1, 3).expand((b) => b).toList(), bytes('ir'));
  expect(await store.archive('lea', 'b_2'), isNull, reason: 'another\'s');

  await store.drop('lea', {'b_1', 'b_2', 'b_9'});
  expect(await ids('lea'), ['b_3']);
  expect(await ids('noa'), ['b_2']);
  expect(await store.archive('lea', 'b_1'), isNull);
  await store.forget('lea');
  expect(await ids('lea'), isEmpty);
  await store.keep('lea', _backup('b_4'), bytes('again'));
  expect(
    (await store.backups('lea')).single.seq,
    greaterThan(third.seq),
    reason: 'an order is never given again',
  );

  // [L-9.5-32, L-9.5-36]
  final told = AppBackup.fromJson({
    ..._backup('b_9').toJson(),
    'parts': ['activity'],
    'app_version': '1.5.0',
  });
  await store.keep('mila', told, bytes('nine'));
  expect((await store.backups('mila')).single.entry.parts, ['activity']);
  await store.forgetParts();
  await store.forgetParts();
  final kept = (await store.backups('mila')).single.entry;
  expect((kept.backupId, kept.parts, kept.appVersion), ('b_9', null, null));
  expect(kept.toJson(), _backup('b_9').toJson());
  expect(await store.archive('mila', 'b_9'), isNotNull);
}

Save _backupOf(
  String id,
  Uint8List data, {
  Encryption? encryption,
  Map<String, Object?> extra = const {},
}) => Save(
  platform: 'switch',
  titleId: '0100AB1200010000',
  saveId: id,
  created: '2026-12-04T12:00:00Z',
  size: data.length,
  sha256: sha256Hex(data),
  slot: 'main',
  kind: 'account',
  note: "Avant l'été",
  encryption: encryption,
  extra: extra,
);

Future<List<int>> _bytesOf(LibraryFile file) =>
    file.open(0, file.size).expand((b) => b).toList();

// [L-5.7-7]
Future<void> _saves(SaveStore store) async {
  Future<List<String>> ids(String user) async => [
    for (final s in await store.saves(user)) s.saveId,
  ];
  final data = utf8.encode('a first save');
  const sealed = Encryption(
    scheme: 'lantern-save-e2e-1',
    keyId: '0a1b2c3d4e5f6071',
  );

  expect(await ids('lea'), isEmpty);
  expect(await store.archive('lea', 's_1'), isNull);
  expect(await store.dropSave('lea', 's_1'), isFalse);
  await store.keep('lea', _backupOf('s_1', data), data);
  await store.keep('noa', _backupOf('s_2', data), data);
  await store.keep('lea', _backupOf('s_3', data, encryption: sealed), data);
  expect(await ids('lea'), ['s_1', 's_3'], reason: 'the oldest kept first');
  final [first, third] = await store.saves('lea');
  expect(first.toJson(), _backupOf('s_1', data).toJson());
  expect(third.encryption?.toJson(), sealed.toJson());

  final file = (await store.archive('lea', 's_1'))!;
  expect([file.size, file.sha256], [data.length, sha256Hex(data)]);
  expect(file.contentType, 'application/zip');
  expect(await _bytesOf(file), data);
  expect(await file.open(2, 7).expand((b) => b).toList(), data.sublist(2, 7));
  expect(
    (await store.archive('lea', 's_3'))!.contentType,
    'application/octet-stream',
  );
  expect(await store.archive('lea', 's_2'), isNull, reason: "another's");
  expect(await store.dropSave('lea', 's_2'), isFalse, reason: "another's");

  expect(await store.dropSave('lea', 's_1'), isTrue);
  expect(await store.archive('lea', 's_1'), isNull);
  expect(await ids('lea'), ['s_3']);
  await store.forget('lea');
  expect(await ids('lea'), isEmpty);
  expect(await ids('noa'), ['s_2']);
}

Future<void> _uploads(SaveStore store) async {
  final data = Uint8List.fromList(List<int>.generate(40, (i) => i));
  UploadSession session(String id, [String user = 'lea']) => UploadSession(
    id: id,
    user: user,
    save: _backupOf('s_0', data),
    expires: _at + 3600,
  );

  expect(await store.upload('u_1'), isNull);
  expect(await store.uploads(), isEmpty);
  await store.abandon('u_1');
  await store.openUpload(session('u_1'));
  await store.openUpload(session('u_2'));
  await store.openUpload(session('u_3', 'noa'));
  expect(await store.append('u_1', data.sublist(0, 10)), 10);
  expect(await store.append('u_2', data), 40);
  expect(await store.append('u_1', data.sublist(10)), 40);
  final held = (await store.upload('u_1'))!;
  expect(
    [held.id, held.user, held.expires, held.offset],
    ['u_1', 'lea', _at + 3600, 40],
  );
  expect(held.save.toJson(), _backupOf('s_0', data).toJson());
  expect(
    {for (final u in await store.uploads()) u.id: u.offset},
    {'u_1': 40, 'u_2': 40, 'u_3': 0},
  );
  final (digest, head) = await store.uploadDigest('u_1');
  expect(digest, sha256Hex(data));
  expect(head, data.sublist(0, 16));
  final (none, nothing) = await store.uploadDigest('u_3');
  expect((none, nothing.length), (sha256Hex(const []), 0));

  await store.keepUpload('u_1', _backupOf('s_1', data));
  expect(await store.upload('u_1'), isNull);
  expect((await store.saves('lea')).single.saveId, 's_1');
  expect(await _bytesOf((await store.archive('lea', 's_1'))!), data);

  await store.abandon('u_2');
  expect((await store.uploads()).map((u) => u.id), ['u_3']);
  for (final gone in [
    () async => store.append('u_2', data),
    () async => store.uploadDigest('u_2'),
    () async => store.keepUpload('u_2', _backupOf('s_2', data)),
  ]) {
    await expectLater(gone, throwsStateError);
  }
  await store.forget('noa');
  expect(await store.uploads(), isEmpty);
  expect(await store.saves('lea'), hasLength(1));
}

// [L-9.6-1], [L-9.6-3]
Future<void> _lineage(SaveLineageStore store) async {
  final data = Uint8List.fromList(utf8.encode('a save'));
  Save made(String id, List<String>? parents) => Save.fromJson({
    ..._backupOf(id, data).toJson(),
    'parents': ?parents,
    'sealed': 'TFRO',
  });
  await store.keep('lea', made('s_1', const []), data, deviceId: 'd_1');
  await store.keep('lea', made('s_2', null), data);
  await store.openUpload(
    UploadSession(
      id: 'u_1',
      user: 'lea',
      save: made('s_0', const ['s_1']),
      expires: _at + 3600,
      deviceId: 'd_2',
    ),
  );
  final held = (await store.upload('u_1'))!;
  expect(held.deviceId, 'd_2');
  expect(held.save.parents, ['s_1']);
  await store.append('u_1', data);
  await store.keepUpload(
    'u_1',
    made('s_3', const ['s_1']),
    deviceId: held.deviceId,
  );
  final kept = await store.saves('lea');
  expect(
    [for (final s in kept) s.parents],
    [
      <String>[],
      null,
      ['s_1'],
    ],
  );
  expect(kept.map((s) => s.sealed), everyElement('TFRO'));
  expect(await store.senders('lea'), {'s_1': 'd_1', 's_3': 'd_2'});
  await store.dropSave('lea', 's_1');
  expect(await store.senders('lea'), {'s_3': 'd_2'});
  await store.forget('lea');
  expect(await store.senders('lea'), isEmpty);
}

// [L-5.7-7]
void _forgotten(EventStore store) {
  void add(String event, Map<String, Object?> data, [String? user]) =>
      store.add(
        (seq) => HubEvent(
          seq: seq,
          id: 'id-$seq',
          event: event,
          data: data,
          audience: EventAudience(user: user),
        ),
        keep: 10,
      );
  List<List<Object?>> kept(int after) => [
    for (final e in store.after(after)) [e.seq, e.id, e.audience.user, e.data],
  ];

  add('save', {'n': 1}, 'lea');
  add('message', {
    'id': 'm_1',
    'unread': {'lea': 2, 'noa': 1},
    'unread_quiet': {'lea': 1},
  });
  add('save', {'n': 2}, 'noa');
  store
    ..forget('lea')
    ..forget('lea'); // nothing left: no error
  expect([store.seq, store.floor], [3, 0]);
  expect(kept(0), [
    [
      2,
      'id-2',
      null,
      {
        'id': 'm_1',
        'unread': {'noa': 1},
        'unread_quiet': <String, Object?>{},
      },
    ],
    [
      3,
      'id-3',
      'noa',
      {'n': 2},
    ],
  ]);
  add('save', {'n': 3}, 'lea'); // an account made again with the name
  expect(kept(3), [
    [
      4,
      'id-4',
      'lea',
      {'n': 3},
    ],
  ]);
}

// [L-18.1-1]
void _events(EventStore store) {
  HubEvent add(String event, {int keep = 3, EventAudience? audience}) =>
      store.add(
        (seq) => HubEvent(
          seq: seq,
          id: 'id-$seq',
          event: event,
          data: {'schema': 1, 'name': 'été', 'n': seq},
          audience: audience ?? const EventAudience(),
          changes: const [
            LibraryChange('apps', 'switch', titleId: '0100AB1200010000'),
            LibraryChange(
              'homebrew',
              'switch',
              ratings: [Rating(system: 'pegi', rating: '12')],
            ),
          ],
        ),
        keep: keep,
      );
  List<int> places(int after) => [for (final e in store.after(after)) e.seq];

  expect(store.epoch, isNotEmpty);
  expect([store.seq, store.floor, ...store.after(0)], [0, 0]);
  expect(
    add(
      'save',
      audience: const EventAudience(
        scope: 'saves',
        user: 'lea',
        platform: 'switch',
        titleId: '0100AB1200010000',
      ),
    ).seq,
    1,
  );
  final kept = store.after(0).single;
  expect([kept.seq, kept.id, kept.event], [1, 'id-1', 'save']);
  expect(kept.data, {'schema': 1, 'name': 'été', 'n': 1});
  final EventAudience(:scope, :user, :platform, :titleId) = kept.audience;
  expect(
    [scope, user, platform, titleId],
    ['saves', 'lea', 'switch', '0100AB1200010000'],
  );
  final [app, homebrew] = kept.changes;
  expect(
    [app.family, app.platform, app.titleId, app.ratings],
    ['apps', 'switch', '0100AB1200010000', null],
  );
  expect(homebrew.titleId, isNull);
  expect(homebrew.ratings?.single.toJson(), {'system': 'pegi', 'rating': '12'});

  for (var n = 0; n < 4; n++) {
    add('library');
  }
  expect([store.seq, store.floor, ...places(0)], [5, 2, 3, 4, 5]);
  expect(places(4), [5]);
  expect(places(5), isEmpty);
  // Those dropped stay so when more are kept
  add('library', keep: 100);
  expect([store.seq, store.floor, ...places(0)], [6, 2, 3, 4, 5, 6]);
  // An event that cannot be made takes no place
  expect(
    () => store.add((_) => throw StateError('no'), keep: 3),
    throwsStateError,
  );
  expect(add('library', keep: 1).seq, 7);
  expect([store.floor, ...places(0)], [6, 7]);
}

void _changes(ChangeLog log) {
  const every = ChangeKind.values;
  expect(log.epoch, isNotEmpty);
  expect([log.seq, log.floor, ...log.since(0, every, null)], [0, 0]);
  log
    ..record(ChangeKind.added, 'a1', 'switch')
    ..record(ChangeKind.title, 'switch/0100', 'switch')
    ..record(ChangeKind.added, 'a2', 'ps5');
  expect([log.seq, log.floor], [3, 0]);
  expect(log.since(0, [ChangeKind.added], null), [
    (ChangeKind.added, 'a1'),
    (ChangeKind.added, 'a2'),
  ]);
  expect(log.since(0, every, 'switch'), [
    (ChangeKind.added, 'a1'),
    (ChangeKind.title, 'switch/0100'),
  ]);
  expect(log.since(1, [ChangeKind.added], null), [(ChangeKind.added, 'a2')]);
  expect(log.since(3, every, null), isEmpty);

  // The oldest go
  log
    ..record(ChangeKind.removed, 'a1', 'switch')
    ..record(ChangeKind.added, 'a3', 'switch');
  expect([log.seq, log.floor], [5, 2]);
  expect(log.since(0, every, null), [
    (ChangeKind.added, 'a2'),
    (ChangeKind.removed, 'a1'),
    (ChangeKind.added, 'a3'),
  ]);
}
