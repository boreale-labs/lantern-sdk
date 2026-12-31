// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The files themselves: what they keep across a restart, the same files as the
// other languages', and who may open and make them.
//
// The tests against the Python library need LANTERN_PYTHON, and are skipped
// without it.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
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

// The SHA-256 of `a picture`
const String _picture =
    '92b2fa58028958317e408bd84ecfa70f5ee35b121991dbc232c49d166353708b';
const StoredMessage _poll = StoredMessage(
  id: 'm_1',
  sender: 'server',
  by: 'ada',
  user: null,
  clientId: 'client-0000000001',
  created: _at + 1800,
  body: 'Été',
  level: 'quiet',
  display: 'list',
  rich: [
    {
      'kind': 'paragraph',
      'runs': [
        {'text': 'Été', 'bold': true},
      ],
    },
  ],
  image: _picture,
  actions: [
    {
      'kind': 'answer',
      'choices': [
        {'id': 'yes', 'label': 'Oui'},
        {'id': 'no', 'label': 'Non'},
      ],
    },
  ],
);

void _fillRichMessages(String path) {
  final data = Uint8List.fromList(utf8.encode('a picture'));
  final image = StoredImage(
    sha256: _picture,
    type: 'image/png',
    width: 128,
    height: 72,
    size: data.length,
  );
  SqliteMessages.open(path)
    ..keepImage(image, data, _at)
    ..add(_poll, ['lea', 'ada'])
    ..shareViews('lea', share: true)
    ..saw('lea', {'m_1'}, _at + 1860)
    ..answer('lea', 'm_1', 'yes', _at + 1920)
    ..hide('lea', 'm_1')
    ..close();
}

void _checkRichMessages(String path) {
  final store = SqliteMessages.open(path);
  expect(store.view('lea'), isEmpty);
  final poll = store.view('ada').single;
  expect(_message(poll), _message(_poll.at(1)));
  expect(
    [poll.display, poll.rich, poll.image, poll.actions],
    [_poll.display, _poll.rich, _poll.image, _poll.actions],
  );
  expect(store.imageData(_picture), utf8.encode('a picture'));
  expect(store.image(_picture)?.width, 128);
  expect(store.answers('lea'), {'m_1': 'yes'});
  expect(
    [
      for (final r in store.recipients('m_1'))
        (r.user, r.views, r.seen, r.answer),
    ],
    [
      ('ada', false, null, null),
      ('lea', true, _at + 1860, (choice: 'yes', time: _at + 1920)),
    ],
  );
  store.close();
}

const Target _salon = Target(
  console: _console,
  homebrew: _shelf,
  device: 'Console du salon d\'été',
);
const Target _deck = Target(
  console: 'Hq3mUe5YpB0dWt6KoGx9Cr',
  homebrew: 'org.example.frostline-notes',
  device: 'Deck',
);

void _fillTargets(String path) {
  final store = SqliteMessages.open(path);
  for (final (at, targets) in [
    [_salon, _deck],
    [_deck],
    null,
  ].indexed) {
    store.add(
      StoredMessage(
        id: 'm_${at + 1}',
        sender: 'server',
        by: 'ada',
        user: 'lea',
        clientId: 'client-000000000${at + 1}',
        created: _at + 1800,
        body: 'Hello',
      ),
      const [],
      targets,
    );
  }
  store
    ..untarget(TelemetryKey('lea', _deck.console, _deck.homebrew))
    ..close();
}

void _checkTargets(String path) {
  final store = SqliteMessages.open(path);
  expect(store.every(), hasLength(3));
  final kept = store.targets();
  expect(kept.keys, unorderedEquals(['m_1', 'm_2']));
  final salon = kept['m_1']!.single;
  expect(
    [salon.console, salon.homebrew, salon.device],
    [_salon.console, _salon.homebrew, _salon.device],
  );
  expect(kept['m_2'], isEmpty);
  store.close();
}

const String _console = 'k7Xc2Rj9TqLw4VbZs81NfA';
const String _shelf = 'org.example.exampleshelf';
const String _consent = 'Zk3vQ0s1T9bXhR7mWc2LpA';
const TelemetryKey _stopped = TelemetryKey(
  'lea',
  'Hq3mUe5YpB0dWt6KoGx9Cr',
  _shelf,
);
const StoredTelemetry _entry = StoredTelemetry(
  key: TelemetryKey('lea', _console, _shelf),
  platform: 'switch',
  consent: _consent,
  received: 1797967800, // 2026-12-22T19:30:00Z
  device: 'Console du salon',
  deviceId: 'd_1',
  uses: ['view', 'history'],
  sections: ['system'],
  refused: ['apps', 'play'],
  stopped: ['messages'],
  size: 75,
  since: '2026-12-01',
  historySize: 120,
);
const StoredTelemetry _bare = StoredTelemetry(
  key: TelemetryKey('lea', _console, 'org.example.frostline-notes'),
  platform: 'switch',
  consent: _consent,
  received: 1797967800,
  device: 'Console du salon',
  deviceId: 'd_1',
  uses: ['view', 'history'],
  sections: ['system'],
  refused: ['apps', 'play'],
  stopped: ['messages'],
  size: 75,
  historyDays: 30,
);
const Map<String, Object?> _said = {
  'app': {'name': 'Étagère', 'version': '2.7.0'},
  'system': {'version': '23.0.1'},
};
const TelemetryHistory _past = TelemetryHistory(
  changes: [
    TelemetryChange(
      day: '2026-12-01',
      part: 'system',
      after: {'version': '23.0.1'},
    ),
  ],
  play: {
    '2026-W51': {'0100ABCD00010000': 340},
  },
);

List<Object?> _telemetry(StoredTelemetry e) => [
  e.key, e.platform, e.consent, e.received, e.device, e.deviceId, //
  e.uses, e.sections, e.refused, e.stopped, e.size, e.since, //
  e.historyDays, e.historySize, e.seq,
];

void _fillTelemetry(String path) {
  final store = SqliteTelemetry.open(path);
  expect(
    _telemetry(store.save(_entry, _said, _past)),
    _telemetry(_entry.at(1)),
  );
  store
    ..save(_bare, {'app': <String, Object?>{}})
    ..save(
      StoredTelemetry(
        key: _stopped,
        platform: _entry.platform,
        consent: _consent,
        received: _entry.received,
        device: _entry.device,
        deviceId: _entry.deviceId,
        uses: _entry.uses,
        sections: _entry.sections,
        size: 2,
      ),
      const {},
    )
    ..drop(_stopped, _consent)
    ..close();
}

void _checkTelemetry(String path) {
  final store = SqliteTelemetry.open(path);
  expect(store.entries().map(_telemetry), [
    _telemetry(_entry.at(1)),
    _telemetry(_bare.at(2)),
  ]);
  expect(store.document(_entry.key), _said);
  expect(store.document(_bare.key), {'app': <String, Object?>{}});
  expect(store.history(_entry.key)?.toJson(), _past.toJson());
  expect(store.history(_bare.key), isNull);
  expect(store.ended(_stopped), _consent);
  expect(store.ended(_entry.key), isNull);
  store.close();
}

void _fillAccounts(String path) {
  SqliteAccounts.open(path)
    ..createUser(const AccountInfo('lea', ['library', 'saves']))
    ..setRatingCap('lea', const RatingCap(age: 7, unrated: 'hide'))
    ..createUser(const AccountInfo('ada', ['library'], frozen: true))
    ..insert(
      'aa' * 32,
      TokenRecord(
        id: 'd_1',
        account: 'lea',
        device: 'console',
        scopes: const ['library', 'saves'],
        created: _at,
        key: Uint8List.fromList(List.filled(32, 107)),
        ratingCap: const RatingCap(age: 12),
        app: const ClientApp(name: 'Paper Shelf', version: '2.1.0'),
      ),
    )
    ..insert(
      'bb' * 32,
      const TokenRecord(
        id: 'd_2',
        account: 'ada',
        device: 'tablet',
        scopes: ['library'],
        created: _at,
      ),
    )
    ..setSuspended('d_2', suspended: true)
    ..update('bb' * 32, device: 'tablet 2', lastUsed: _at + 3540)
    ..createInvitation(
      const AccountInvitation(
        id: 'i_1',
        code: 'BCDF-GHJK-LMNP-QRST',
        user: 'lea',
        scopes: ['library'],
        expires: 4070908800,
        devices: 2,
        ratingCap: RatingCap(age: 10),
        note: 'for Noor',
        created: _at,
      ),
    )
    ..close();
}

void _checkAccounts(String path) {
  final store = SqliteAccounts.open(path);
  expect(
    [for (final u in store.users()) (u.name, u.frozen, u.ratingCap?.age)],
    [('ada', true, null), ('lea', false, 7)],
  );
  expect(store.account('lea')?.scopes, ['library', 'saves']);
  final (hash, console) = store.list().first;
  expect(
    (console.account, console.device, console.ratingCap?.age),
    ('lea', 'console', 12),
  );
  expect(console.key, List.filled(32, 107));
  expect(console.app?.version, '2.1.0');
  expect(
    [console.suspended, console.lastUsed, console.expires],
    [false, null, null],
  );
  expect(store.find(hash)?.id, console.id);
  final (_, tablet) = store.list().last;
  expect(
    [tablet.device, tablet.suspended, tablet.lastUsed, tablet.key],
    ['tablet 2', true, _at + 3540, null],
  );
  final invitation = store.invitations().single;
  expect(
    [invitation.user, invitation.devices, invitation.note],
    ['lea', 2, 'for Noor'],
  );
  final typed = invitation.code.replaceAll('-', '');
  expect(store.redeem(typed, _at)?.id, invitation.id);
  store.close();
}

void _fillRequests(String path) {
  SqliteRequests.open(path)
    ..add(
      const StoredRequest(
        id: 'r1',
        user: 'lea',
        platform: 'switch',
        titleId: '0100000000000001',
        status: 'open',
        created: _at,
        name: 'Frostline',
      ),
    )
    ..add(
      const StoredRequest(
        id: 'r2',
        user: 'ada',
        platform: 'ps5',
        titleId: 'CUSA00001',
        status: 'open',
        created: _at + 1800,
      ),
    )
    ..setStatus('r2', 'declined', 'not this year', _at + 2700)
    ..close();
}

void _checkRequests(String path) {
  final store = SqliteRequests.open(path);
  final [first, second] = store.requests(null);
  expect(
    [first.id, first.titleId, first.name, first.created, first.updated],
    ['r1', '0100000000000001', 'Frostline', _at, null],
  );
  expect(
    [second.user, second.status, second.reason, second.updated],
    ['ada', 'declined', 'not this year', _at + 2700],
  );
  store.close();
}

final List<StoredPermit> _signed = [
  StoredPermit(
    id: 1,
    device: 't1',
    platform: 'switch',
    key: 'aa' * 32,
    iat: 100,
    exp: 200,
    root: 'bb' * 32,
  ),
  StoredPermit(
    id: 2,
    device: 't2',
    key: 'cc' * 32,
    iat: 110,
    exp: 210,
    root: 'dd' * 32,
  ),
];
const String _vouched = '0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23';

void _fillOffline(String path) {
  SqliteOffline.open(path)
    ..change(
      (state) => state
        ..add(_signed[0], ['11' * 32, '22' * 32])
        ..add(_signed[1], const [])
        ..withdraw(
          Withdrawn(iat: 150, keys: {'ee' * 32: 200}, files: {'11' * 32: 210}),
        )
        ..keepCard(const StoredCard(peer: _vouched, device: 't1', exp: 300)),
    )
    ..close();
}

void _checkOffline(String path) {
  SqliteOffline.open(path)
    ..change((state) {
      List<Object?> permit(StoredPermit p) => [
        p.id, p.device, p.platform, p.key, p.iat, p.exp, p.root, //
      ];
      expect(state.permits().map(permit), _signed.map(permit));
      expect(state.files('bb' * 32), ['11' * 32, '22' * 32]);
      expect(state.files('dd' * 32), isEmpty);
      final gone = state.withdrawn();
      expect(gone.iat, 150);
      expect(gone.keys, {'ee' * 32: 200});
      expect(gone.files, {'11' * 32: 210});
      final card = state.cards().single;
      expect((card.peer, card.device, card.exp), (_vouched, 't1', 300));
    })
    ..close();
}

const String _wished = '2026-11-07T11:00:00.000Z';

void _fillSync(String path) {
  final store = SqliteSync.open(path);
  store
    ..merge(
      'mira',
      'wishes',
      store.overview('mira', []).generation,
      const [
        SyncItem(
          key: 'a',
          updated: _wished,
          value: {
            'x': [1, 2],
          },
        ),
        SyncItem(key: 'b', updated: _wished, value: 1),
      ],
      now: (_at + 3600) * 1000,
      skew: 300,
      limit: 10,
    )
    ..close();
}

void _checkSync(String path) {
  final store = SqliteSync.open(path);
  final read = store.read('mira', 'wishes', null);
  expect(read.generation, startsWith('g_'));
  expect(
    [for (final i in read.items) (i.key, i.rev, i.updated, i.kept)],
    [
      ('a', 1, _wished, (_at + 3600) * 1000),
      ('b', 2, _wished, (_at + 3600) * 1000),
    ],
  );
  expect(
    [for (final i in read.items) i.value],
    [
      {
        'x': [1, 2],
      },
      1,
    ],
  );
  store.close();
}

AppBackup _sealed(String id, String homebrew) => AppBackup(
  platform: 'switch',
  homebrew: homebrew,
  backupId: id,
  created: '2026-11-07T11:00:00Z',
  size: 9,
  sha256: _picture,
  device: 'Console du salon d\'été',
  deviceId: 'd_1',
  encryption: const AppEncryption(
    scheme: 'lantern-app-e2e-1',
    keyId: '0a1b2c3d4e5f6071',
  ),
);

Future<void> _fillAppBackups(String path) async {
  final data = utf8.encode('a picture');
  final store = await FileAppBackups.open(path);
  await store.keep('lea', _sealed('b_1', _shelf), data);
  await store.keep('ada', _sealed('b_2', _shelf), data);
  await store.keep('lea', _sealed('b_3', _deck.homebrew), data);
  await store.drop('ada', {'b_2'});
}

Future<void> _checkAppBackups(String path) async {
  final store = await FileAppBackups.open(path);
  expect(store.backups('ada'), isEmpty);
  expect(
    {for (final b in store.backups('lea')) b.seq: b.entry.toJson()},
    {
      1: _sealed('b_1', _shelf).toJson(),
      3: _sealed('b_3', _deck.homebrew).toJson(),
    },
  );
  final file = (await store.archive('lea', 'b_3'))!;
  expect(
    await file.open(0, file.size).transform(utf8.decoder).join(),
    'a picture',
  );
  expect(File('$path/data/b_2').existsSync(), isFalse);
}

Save _archived(String id) => Save(
  platform: 'switch',
  titleId: '0100ABCD00010000',
  saveId: id,
  created: '2026-11-07T11:00:00Z',
  size: 9,
  sha256: _picture,
  slot: 'main',
  kind: 'account',
  gameVersionCode: 65536,
  note: "Avant l'été",
  device: "Console du salon d'été",
  encryption: const Encryption(
    scheme: 'lantern-save-e2e-1',
    keyId: '0a1b2c3d4e5f6071',
  ),
);

UploadSession _sending(String id) => UploadSession(
  id: id,
  user: 'lea',
  save: _archived('s_0'),
  expires: _at + 3600,
);

Future<void> _fillSaves(String path) async {
  final data = utf8.encode('a picture');
  final store = await FileSaves.open(path);
  await store.keep('lea', _archived('s_1'), data);
  await store.keep('ada', _archived('s_2'), data);
  await store.openUpload(_sending('u_1'));
  await store.append('u_1', data);
  await store.keepUpload('u_1', _archived('s_3'));
  await store.dropSave('ada', 's_2');
  await store.openUpload(_sending('u_2'));
  await store.append('u_2', data.sublist(0, 4));
}

Future<void> _checkSaves(String path) async {
  final store = await FileSaves.open(path);
  expect(store.saves('ada'), isEmpty);
  expect(
    [for (final s in store.saves('lea')) s.toJson()],
    [_archived('s_1').toJson(), _archived('s_3').toJson()],
  );
  for (final id in ['s_1', 's_3']) {
    final file = (await store.archive('lea', id))!;
    expect(
      await file.open(0, file.size).transform(utf8.decoder).join(),
      'a picture',
    );
  }
  expect(File('$path/archives/s_2').existsSync(), isFalse);
  final under = (await store.uploads()).single;
  expect(
    [under.id, under.user, under.expires, under.offset],
    ['u_2', 'lea', _at + 3600, 4],
  );
  expect(under.save.toJson(), _archived('s_0').toJson());
}

HubEvent _happened(int seq) => [
  HubEvent(
    seq: seq,
    id: 's_first',
    event: 'save',
    data: const {'schema': 1, 'title_id': '0100ABCD00010000', 'device': 'été'},
    audience: const EventAudience(
      scope: 'saves',
      user: 'lea',
      platform: 'switch',
      titleId: '0100ABCD00010000',
    ),
  ),
  HubEvent(
    seq: seq,
    id: 's_second',
    event: 'library',
    data: const {'schema': 1},
    audience: const EventAudience(scope: 'library'),
    changes: const [
      LibraryChange('apps', 'switch', titleId: '0100ABCD00010000'),
      LibraryChange(
        'homebrew',
        'switch',
        ratings: [
          Rating(system: 'pegi', rating: '12', extra: {'since': 2026}),
        ],
      ),
    ],
  ),
][seq.isEven ? 1 : 0];

/// Every field of an event, to compare.
List<Object?> _event(HubEvent e) => [
  e.seq, e.id, e.event, e.data, //
  e.audience.scope, e.audience.user, e.audience.platform, e.audience.titleId,
  for (final c in e.changes) ...[
    c.family, c.platform, c.titleId, //
    c.ratings?.map((r) => r.toJson()).toList(),
  ],
];

void _fillEvents(String path) {
  final store = SqliteEvents.open(path);
  for (var n = 0; n < 3; n++) {
    store.add(_happened, keep: 2);
  }
  store.close();
}

void _checkEvents(String path) {
  final store = SqliteEvents.open(path);
  final epoch = store.epoch;
  expect(epoch, matches(RegExp(r'^[0-9a-f]{8}$')));
  expect([store.seq, store.floor], [3, 1]);
  expect(store.after(0).map(_event), [
    for (final seq in [2, 3]) _event(_happened(seq)),
  ]);
  store.close();
  final again = SqliteEvents.open(path);
  expect(again.epoch, epoch, reason: 'an id outlives a restart');
  again.close();
}

void _fillJournal(String path) {
  SqliteJournal.open(path, keep: 10)
    ..record(ChangeKind.added, 'a1', 'switch')
    ..record(ChangeKind.title, 'switch/0100', 'switch')
    ..record(ChangeKind.added, 'a2', 'ps5')
    ..close();
}

void _checkJournal(String path) {
  final log = SqliteJournal.open(path, keep: 10);
  final epoch = log.epoch;
  expect(epoch, matches(RegExp(r'^[0-9a-f]{8}$')));
  expect([log.seq, log.floor], [3, 0]);
  expect(log.since(0, ChangeKind.values, null), [
    (ChangeKind.added, 'a1'),
    (ChangeKind.title, 'switch/0100'),
    (ChangeKind.added, 'a2'),
  ]);
  log.close();
  final again = SqliteJournal.open(path);
  expect(again.epoch, epoch, reason: 'a token outlives a restart');
  again.close();
}

/// A game of a library, with an id of its own.
App _shelved(String id) => App.fromJson({
  'id': id,
  'platform': 'switch',
  'title_id': '0100ABCD00010000',
  'app_id': '0100ABCD00010000',
  'type': 'base',
  'name': 'Frostline',
  'version_code': 0,
  'format': 'nsp',
  'size': 1,
  'sha256': '',
  'file': '',
  'added': '2026-11-07T11:00:00Z',
});

/// Each store, opened and closed at once.
final Map<String, void Function(String)> _stores = {
  'accounts': (path) => SqliteAccounts.open(path).close(),
  'activity': (path) => SqliteActivity.open(path).close(),
  'events': (path) => SqliteEvents.open(path).close(),
  'journal': (path) => SqliteJournal.open(path).close(),
  'messages': (path) => SqliteMessages.open(path).close(),
  'offline': (path) => SqliteOffline.open(path).close(),
  'requests': (path) => SqliteRequests.open(path).close(),
  'sync': (path) => SqliteSync.open(path).close(),
  'telemetry': (path) => SqliteTelemetry.open(path).close(),
};

/// When an upload of [_sending] is gone, as an index says it.
const String _ends = '2026-11-07T12:00:00Z';

/// The schema of those that are not of the first.
const Map<String, int> _schemas = {'accounts': 2};

/// The SQL that a Python store ([source]) names [name].
String _pythonTables(String source, String name) =>
    RegExp('_$name = """(.*?)"""', dotAll: true).firstMatch(source)![1]!;

void main() {
  late Directory folder;
  setUp(() => folder = Directory.systemTemp.createTempSync('lantern-store'));
  tearDown(() => folder.deleteSync(recursive: true));

  test('what a file keeps survives a restart', () async {
    // A name that a URI would read otherwise
    final name = Platform.isWindows ? 'kept #1 100%41 é' : 'kept? #1 100%41 é';
    final activity = '${folder.path}/activity $name';
    final messages = '${folder.path}/messages $name';
    _fillActivity(activity);
    _checkActivity(activity);
    _fillMessages(messages);
    _checkMessages(messages);
    final rich = '${folder.path}/rich $name';
    _fillRichMessages(rich);
    _checkRichMessages(rich);
    final targets = '${folder.path}/targets $name';
    _fillTargets(targets);
    _checkTargets(targets);
    final telemetry = '${folder.path}/telemetry $name';
    _fillTelemetry(telemetry);
    _checkTelemetry(telemetry);
    for (final (kind, fill, check) in [
      ('accounts', _fillAccounts, _checkAccounts),
      ('requests', _fillRequests, _checkRequests),
      ('sync', _fillSync, _checkSync),
      ('events', _fillEvents, _checkEvents),
      ('offline', _fillOffline, _checkOffline),
      ('journal', _fillJournal, _checkJournal),
    ]) {
      final path = '${folder.path}/$kind $name';
      fill(path);
      check(path);
    }
    final backups = '${folder.path}/backups $name';
    await _fillAppBackups(backups);
    await _checkAppBackups(backups);
    final saves = '${folder.path}/saves $name';
    await _fillSaves(saves);
    await _checkSaves(saves);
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
  for (final (kind, fill, check, holds)
      in <
        (
          String,
          FutureOr<void> Function(String),
          FutureOr<void> Function(String),
          String,
        )
      >[
        ('accounts', _fillAccounts, _checkAccounts, 'for Noor'),
        ('app-backups', _fillAppBackups, _checkAppBackups, 'b_3'),
        ('events', _fillEvents, _checkEvents, 's_second'),
        ('journal', _fillJournal, _checkJournal, 'switch/0100'),
        ('saves', _fillSaves, _checkSaves, 'u_2'),
        ('offline', _fillOffline, _checkOffline, _vouched),
        ('requests', _fillRequests, _checkRequests, 'not this year'),
        ('sync', _fillSync, _checkSync, '2026-11-07'),
        ('activity', _fillActivity, _checkActivity, '_2'),
        ('messages', _fillMessages, _checkMessages, '_2'),
        ('rich-messages', _fillRichMessages, _checkRichMessages, _picture),
        ('message-targets', _fillTargets, _checkTargets, _console),
        ('telemetry', _fillTelemetry, _checkTelemetry, _console),
      ]) {
    test('the Python store and this one read each other\'s $kind', () async {
      Future<String> run(String action, String path) async {
        final done = await Process.run(
          python!,
          [
            ...switch (kind) {
              'app-backups' => ['test/support/app_backups.py', action],
              'events' || 'saves' => ['test/support/$kind.py', action],
              _ => [
                '../../typescript/test/fixtures/sqlite_cross.py',
                action,
                kind,
              ],
            },
            path,
          ],
          environment: {'PYTHONUTF8': '1', 'PYTHONDONTWRITEBYTECODE': '1'},
        );
        expect(done.exitCode, 0, reason: '${done.stderr}');
        // What each side draws for itself
        return '${done.stdout}'.replaceAll(
          RegExp(
            r'"(token_hash|generation|epoch)": "[^"]*"|"id": "d_[^"]*"'
            r'|"account": "a_[^"]*"',
          ),
          '"drawn"',
        );
      }

      final theirs = '${folder.path}/python';
      final ours = '${folder.path}/dart';
      await run('write', theirs);
      await fill(ours);
      final read = await run('read', ours);
      expect(read, contains(holds));
      expect(read, await run('read', theirs));
      await check(theirs);
    }, skip: python == null ? 'LANTERN_PYTHON is not set' : null);
  }

  test('the tables are the Python stores\'', () {
    List<String> layout(
      String path, [
      String? tables,
      List<(String, String)> later = const [],
    ]) {
      final db = sqlite3.open(path);
      if (tables != null) {
        db.execute(tables);
      }
      for (final (table, column) in later) {
        final known = db.select(
          'SELECT 1 FROM pragma_table_info(?) WHERE name = ?',
          [table, column],
        );
        if (known.isEmpty) {
          db.execute('ALTER TABLE $table ADD COLUMN $column TEXT');
        }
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
        '../../python/src/lantern/server/'
        '${what == 'offline' ? '' : 'sqlite_'}$what.py',
      ).readAsStringSync().replaceAll('\r\n', '\n');
      expect(source, contains('\nSCHEMA = ${_schemas[what] ?? 1}\n'));
      final tables = [
        _pythonTables(source, 'TABLES'),
        // Those that hold what a message has beyond its text, and the consoles
        // it was chosen for
        if (what == 'messages') ...[
          _pythonTables(source, 'ADDED'),
          _pythonTables(source, 'TARGETS'),
        ],
        // The keys of suspended devices, made at each open
        if (what == 'accounts') _pythonTables(source, 'HOLDS'),
        // What the rankings add, one statement a line
        if (what == 'telemetry')
          for (final m in RegExp(
            r'^    "((?:ALTER|CREATE) .*)",$',
            multiLine: true,
          ).allMatches(source))
            m[1]!,
      ].join(';\n');
      final path = '${folder.path}/$what';
      open(path);
      // The columns added at an open, in every language
      final later = [
        for (final m in RegExp(r'\("(\w+)", "(\w+)"\)').allMatches(
          RegExp(r'^_LATER = .*$', multiLine: true).stringMatch(source) ?? '',
        ))
          (m[1]!, m[2]!),
      ];
      expect(layout(path), layout('$path-python', tables, later), reason: what);
    }
  });

  test('a file from before the parts gains them, and keeps its schema', () {
    final source = File(
      '../../python/src/lantern/server/sqlite_messages.py',
    ).readAsStringSync().replaceAll('\r\n', '\n');
    final path = '${folder.path}/messages';
    sqlite3.open(path)
      ..execute(_pythonTables(source, 'TABLES'))
      ..execute(
        'INSERT INTO messages (id, sender, by, user, client_id, created, body) '
        "VALUES ('m_0', 'server', 'ada', 'lea', 'c', '2026-11-07T11:00:00Z', "
        "'Before')",
      )
      ..userVersion = 1
      ..close();
    final store = SqliteMessages.open(path);
    expect(store.every().single.body, 'Before');
    expect(store.every().single.rich, isNull);
    expect(store.answer('lea', 'm_0', 'yes', _at), isTrue);
    expect(store.recipients('m_0').single.answer?.choice, 'yes');
    expect(store.targets(), isEmpty);
    store.close();
    final db = sqlite3.open(path);
    expect(db.userVersion, 1);
    db.close();
  });

  test('a file of accounts of schema 1 is taken up', () {
    final path = '${folder.path}/accounts';
    sqlite3.open(path)
      ..execute(
        'CREATE TABLE users (name TEXT PRIMARY KEY, scopes TEXT NOT NULL, '
        'state TEXT NOT NULL, created TEXT NOT NULL);'
        'CREATE TABLE devices (id TEXT PRIMARY KEY, '
        'token_hash TEXT NOT NULL UNIQUE, user TEXT NOT NULL '
        'REFERENCES users(name) ON DELETE CASCADE, device TEXT NOT NULL, '
        'scopes TEXT NOT NULL, created TEXT NOT NULL, key BLOB, '
        'rating_cap TEXT, invitation TEXT, expires TEXT, last_used TEXT);'
        "INSERT INTO users VALUES ('lea', '[\"library\"]', 'active', "
        "'2026-11-07T11:00:00Z');"
        'INSERT INTO devices (id, token_hash, user, device, scopes, created) '
        "VALUES ('d_1', 'hash', 'lea', 'console', '[\"library\"]', "
        "'2026-11-07T11:00:00Z')",
      )
      ..userVersion = 1
      ..close();
    for (var opened = 0; opened < 2; opened++) {
      final store = SqliteAccounts.open(path);
      expect(store.account('lea')?.ratingCap, isNull);
      final console = store.find('hash')!;
      expect([console.suspended, console.app], [false, null]);
      expect(store.setSuspended('d_1', suspended: true), isTrue);
      store
        ..setSuspended('d_1', suspended: false)
        ..close();
    }
    final db = sqlite3.open(path);
    expect(db.userVersion, 2);
    db.close();
  });

  test('the suspensions stay in the file (SPEC.md § 5.11)', () {
    final path = '${folder.path}/accounts';
    const why = AccessSuspension(
      reason: 'Plus tard.',
      language: 'fr',
      until: 32503680000,
      messages: false,
    );
    final key = Uint8List(32)..fillRange(0, 32, 7);
    final first = SqliteAccounts.open(path)
      ..createUser(const AccountInfo('lea', ['library']))
      ..suspendUser('lea', why)
      ..insert(
        'hash',
        TokenRecord(
          id: 'd_1',
          account: 'lea',
          device: 'console',
          scopes: const ['library'],
          created: 0,
          key: key,
        ),
      );
    expect(first.setSuspended('d_1', suspended: true, suspension: why), isTrue);
    first
      ..hold(first.find('hash')!)
      ..close();
    final again = SqliteAccounts.open(path);
    expect(again.account('lea')?.suspension, why);
    expect(again.find('hash')?.suspension, why);
    expect(again.holds().single.until, why.until);
    again
      ..setSuspended('d_1', suspended: false)
      ..updateUser('lea', frozen: false);
    expect(again.find('hash')?.suspension, isNull);
    expect(again.account('lea')?.suspension, isNull);
    again.close();
    // What the other languages' stores read: absent keys left out
    final db = sqlite3.open(path);
    expect(db.select('SELECT suspension FROM users').single.values, [null]);
    expect(db.select('SELECT suspension FROM devices').single.values, [null]);
    db.execute("UPDATE holds SET until = '2000-01-01T00:00:00Z'");
    db.close();
    final last = SqliteAccounts.open(path);
    addTearDown(last.close);
    last.revoke('hash');
    expect(last.keySuspended(key), isFalse); // the hold is over
    last.suspendUser('lea', const AccessSuspension(reason: 'Why.'));
    final read = sqlite3.open(path);
    expect(read.select('SELECT suspension FROM users').single.values, [
      '{"reason":"Why."}',
    ]);
    read.close();
  });

  test('a file without the suspensions\' columns gains them', () {
    final path = '${folder.path}/accounts';
    SqliteAccounts.open(path)
      ..createUser(const AccountInfo('lea', ['library'], frozen: true))
      ..close();
    sqlite3.open(path)
      ..execute('ALTER TABLE users DROP COLUMN suspension')
      ..execute('ALTER TABLE devices DROP COLUMN suspension')
      ..execute('ALTER TABLE holds DROP COLUMN until')
      ..close();
    final store = SqliteAccounts.open(path);
    addTearDown(store.close);
    expect(store.account('lea')?.frozen, isTrue);
    expect(store.account('lea')?.suspension, isNull);
    store.suspendUser('lea', const AccessSuspension(reason: 'Why.'));
    expect(store.account('lea')?.suspension?.reason, 'Why.');
    expect(store.holds(), isEmpty);
    final db = sqlite3.open(path);
    expect(db.userVersion, 2);
    db.close();
  });

  test('a key held stays in the file, and goes with its account', () {
    final path = '${folder.path}/accounts';
    SqliteAccounts.open(path).close();
    // A file of before the table gains it at its next open
    sqlite3.open(path)
      ..execute('DROP TABLE holds')
      ..close();
    final key = Uint8List(32)..fillRange(0, 32, 7);
    final first = SqliteAccounts.open(path)
      ..createUser(const AccountInfo('lea', ['library']))
      ..hold(
        TokenRecord(
          id: 'd_1',
          account: 'lea',
          device: 'console',
          scopes: const ['library'],
          created: 0,
          key: key,
        ),
      );
    first.close();
    final again = SqliteAccounts.open(path);
    addTearDown(again.close);
    expect(again.keySuspended(key), isTrue); // L-5.11-11
    expect(again.holds().single.key, key);
    again.deleteUser('lea');
    expect(again.holds(), isEmpty);
    expect(again.keySuspended(key), isFalse);
  });

  group('the folder of the apps\' own backups', () {
    late File index;
    setUp(() => index = File('${folder.path}/index.json'));

    test(
      'one of a newer schema reads as empty, and is left as it is',
      () async {
        const newer = '{"schema": 2, "backups": [{"user": "lea"}]}';
        index.writeAsStringSync(newer);
        final store = await FileAppBackups.open(folder.path);
        expect(store.writable, isFalse);
        expect(store.backups('lea'), isEmpty);
        for (final write in [
          () => store.keep('lea', _sealed('b_1', _shelf), Uint8List(9)),
          () => store.drop('lea', {'b_1'}),
          () => store.forget('lea'),
        ]) {
          await expectLater(
            write,
            throwsA(
              isA<ServerProblem>().having((e) => e.status, 'status', 503),
            ),
          );
        }
        expect(index.readAsStringSync(), newer);
        expect(folder.listSync(), hasLength(1));
      },
    );

    test('what it does not know is kept', () async {
      final entry = {
        ..._sealed('b_1', _shelf).toJson(),
        'user': 'lea',
        'seq': 4,
        'colour': 'blue',
      };
      final strange = [
        3,
        {...entry, 'backup_id': 'b_../../index.json'},
        {...entry, 'size': 'big'},
        {...entry, 'seq': 'first'},
      ];
      index.writeAsStringSync(
        jsonEncode({
          'schema': 1,
          'count': 4,
          'note': 'mine',
          'backups': [entry, ...strange],
        }),
      );
      final store = await FileAppBackups.open(folder.path);
      expect(store.backups('lea').single.entry.extra, isEmpty);
      expect(await store.archive('lea', 'b_1'), isNull, reason: 'no bytes');
      await store.keep('lea', _sealed('b_2', _shelf), Uint8List(9));
      await store.drop('lea', {'b_1'});
      await store.keep('lea', _sealed('b_3', _shelf), Uint8List(9));
      await store.forget('ada');
      final after =
          jsonDecode(index.readAsStringSync()) as Map<String, Object?>;
      expect((after['note'], after['count']), ('mine', 6));
      expect(after['backups'], [
        ...strange,
        for (final (id, seq) in [('b_2', 5), ('b_3', 6)])
          {'user': 'lea', 'seq': seq, ..._sealed(id, _shelf).toJson()},
      ]);
    });

    test('an index that is not one is refused', () async {
      for (final text in ['', '[]', '{}', '{"schema": "1"}']) {
        index.writeAsStringSync(text);
        await expectLater(
          FileAppBackups.open(folder.path),
          throwsA(isA<DocumentException>()),
          reason: text,
        );
      }
    });

    test('a write that fails keeps nothing', () async {
      final store = await FileAppBackups.open(folder.path);
      Directory(index.path).createSync(); // the index cannot be written
      await expectLater(
        store.keep('lea', _sealed('b_1', _shelf), Uint8List(9)),
        throwsA(isA<FileSystemException>()),
      );
      expect(store.backups('lea'), isEmpty);
      index.parent.listSync(recursive: true).whereType<File>().forEach((f) {
        fail('${f.path} is left');
      });
      await expectLater(
        store.keep('lea', _sealed('../b_1', _shelf), Uint8List(9)),
        throwsArgumentError,
      );
    });

    test('its files are their owner\'s alone', () async {
      final target = File('${folder.path}/target')..writeAsStringSync('mine');
      Directory('${folder.path}/data').createSync();
      final data = '${folder.path}/data/b_1';
      Link(data).createSync(target.path);
      final store = await FileAppBackups.open(folder.path);
      await store.keep('lea', _sealed('b_1', _shelf), Uint8List(9));
      expect(target.readAsStringSync(), 'mine', reason: 'not written through');
      for (final path in [index.path, data]) {
        expect(FileStat.statSync(path).mode & 0x1ff, 384, reason: '0600');
      }
      File(data).deleteSync();
      Link(data).createSync(target.path);
      expect(await store.archive('lea', 'b_1'), isNull, reason: 'a link');
    }, skip: Platform.isWindows ? 'modes and links are not Windows\'s' : null);
  });

  group('the folder of the save backups', () {
    late File index;
    setUp(() => index = File('${folder.path}/index.json'));
    final data = utf8.encode('a picture');

    test(
      'one of a newer schema reads as empty, and is left as it is',
      () async {
        const newer =
            '{"schema": 2, "saves": [{"user": "lea"}], "uploads": {"u_1": {}}}';
        index.writeAsStringSync(newer);
        final store = await FileSaves.open(folder.path);
        expect(store.writable, isFalse);
        expect(store.saves('lea'), isEmpty);
        expect(await store.uploads(), isEmpty);
        expect(await store.upload('u_1'), isNull);
        for (final write in [
          () => store.keep('lea', _archived('s_1'), data),
          () => store.dropSave('lea', 's_1'),
          () => store.openUpload(_sending('u_1')),
          () => store.append('u_1', data),
          () => store.keepUpload('u_1', _archived('s_1')),
          () => store.abandon('u_1'),
          () => store.forget('lea'),
        ]) {
          await expectLater(
            write,
            throwsA(
              isA<ServerProblem>().having((e) => e.status, 'status', 503),
            ),
          );
        }
        expect(index.readAsStringSync(), newer);
        expect(folder.listSync(), hasLength(1));
      },
    );

    test('what it does not know is kept', () async {
      final entry = {
        'user': 'lea',
        ..._archived('s_1').toJson(),
        'colour': 'blue',
      };
      final strange = [
        3,
        {...entry, 'user': 'ada', 'save_id': 's_../../index.json'},
        {...entry, 'user': 'ada', 'size': 'big'},
      ];
      final odd = {
        'u_../../index.json': {'user': 'ada', 'save': entry, 'expires': _ends},
        'u_7': {'user': 'ada', 'save': entry, 'expires': 'soon'},
        'u_8': 'nothing',
      };
      index.writeAsStringSync(
        jsonEncode({
          'schema': 1,
          'note': 'mine',
          'saves': [entry, ...strange],
          'uploads': odd,
        }),
      );
      final store = await FileSaves.open(folder.path);
      expect(store.saves('lea').single.extra, isEmpty);
      expect(store.saves('ada'), isEmpty);
      expect(await store.uploads(), isEmpty);
      expect(await store.archive('lea', 's_1'), isNull, reason: 'no bytes');
      await store.keep('lea', _archived('s_2'), data);
      await store.openUpload(_sending('u_1'));
      Object? held() => jsonDecode(index.readAsStringSync());
      expect(held(), {
        'schema': 1,
        'note': 'mine',
        'saves': [
          entry,
          ...strange,
          {'user': 'lea', ..._archived('s_2').toJson()},
        ],
        'uploads': {
          ...odd,
          'u_1': {
            'user': 'lea',
            'save': _archived('s_0').toJson(),
            'expires': _ends,
          },
        },
      });
      await store.forget('lea');
      expect(held(), {
        'schema': 1,
        'note': 'mine',
        'saves': strange,
        'uploads': odd,
      });
      // An account's are erased even where they cannot be read
      await store.forget('ada');
      expect(held(), {
        'schema': 1,
        'note': 'mine',
        'saves': [3],
        'uploads': {'u_8': 'nothing'},
      });
    });

    test('an index that is not one is refused', () async {
      for (final text in ['', '[]', '{}', '{"schema": "1"}']) {
        index.writeAsStringSync(text);
        await expectLater(
          FileSaves.open(folder.path),
          throwsA(isA<DocumentException>()),
          reason: text,
        );
      }
    });

    test('a write that fails changes nothing', () async {
      final store = await FileSaves.open(folder.path);
      await store.openUpload(_sending('u_1'));
      await store.append('u_1', data);
      index.deleteSync();
      Directory(index.path).createSync(); // the index cannot be written
      for (final write in [
        () => store.keep('lea', _archived('s_1'), data),
        () => store.openUpload(_sending('u_2')),
        () => store.keepUpload('u_1', _archived('s_1')),
      ]) {
        await expectLater(write, throwsA(isA<FileSystemException>()));
      }
      expect(store.saves('lea'), isEmpty);
      expect((await store.uploads()).single.offset, 9, reason: 'still there');
      expect(
        folder.listSync(recursive: true).whereType<File>().map((f) => f.path),
        [endsWith('u_1')],
        reason: 'no bytes that nothing names',
      );
      for (final write in [
        () => store.keep('lea', _archived('../s_1'), data),
        () => store.openUpload(_sending('../u_1')),
        () => store.keepUpload('u_1', _archived('../s_1')),
      ]) {
        await expectLater(write, throwsArgumentError);
      }
    });

    test('an upload whose bytes are lost begins again', () async {
      final store = await FileSaves.open(folder.path);
      await store.openUpload(_sending('u_1'));
      await store.append('u_1', data);
      Directory('${folder.path}/uploads').deleteSync(recursive: true);
      expect((await store.upload('u_1'))!.offset, 0);
      expect(await store.append('u_1', data), 9);
      await store.keepUpload('u_1', _archived('s_1'));
      expect(await store.archive('lea', 's_1'), isNotNull);
    });

    test('its files are their owner\'s alone', () async {
      final target = File('${folder.path}/target')..writeAsStringSync('mine');
      final part = '${folder.path}/uploads/u_1';
      final archive = '${folder.path}/archives/s_1';
      for (final path in [part, archive]) {
        Link(path).createSync(target.path, recursive: true);
      }
      final store = await FileSaves.open(folder.path);
      await store.openUpload(_sending('u_1'));
      await store.append('u_1', data);
      expect(FileStat.statSync(part).mode & 0x1ff, 384, reason: '0600');
      await store.keepUpload('u_1', _archived('s_1'));
      for (final path in [index.path, archive]) {
        expect(FileStat.statSync(path).mode & 0x1ff, 384, reason: '0600');
      }
      File(archive).deleteSync();
      Link(archive).createSync(target.path);
      expect(await store.archive('lea', 's_1'), isNull, reason: 'a link');
      await store.openUpload(_sending('u_2'));
      File('${folder.path}/uploads/u_2').deleteSync();
      Link('${folder.path}/uploads/u_2').createSync(target.path);
      await expectLater(
        store.append('u_2', data),
        throwsA(isA<FileSystemException>()),
      );
      expect(target.readAsStringSync(), 'mine', reason: 'not written through');
    }, skip: Platform.isWindows ? 'modes and links are not Windows\'s' : null);
  });

  test('two servers over one file of events', () async {
    final path = '${folder.path}/events';
    expect(
      () => SqliteEvents.open(path, poll: Duration.zero),
      throwsArgumentError,
    );
    expect(File(path).existsSync(), isFalse);
    final one = SqliteEvents.open(path);
    final two = SqliteEvents.open(path);
    expect(two.epoch, one.epoch);
    expect(one.add(_happened, keep: 10).seq, 1);
    expect(two.add(_happened, keep: 10).seq, 2);
    expect(one.after(0).map(_event), two.after(0).map(_event));
    one.close();
    two.close();
  });

  test('two servers over one journal, and one that keeps more', () {
    final path = '${folder.path}/journal';
    final one = SqliteJournal.open(path, keep: 2);
    final two = SqliteJournal.open(path, keep: 2);
    for (final log in [one, two, one]) {
      log.record(ChangeKind.added, 'a', 'switch');
    }
    expect([one.epoch, one.seq, one.floor], [two.epoch, 3, 1]);
    one.close();
    two.close();
    // What is gone stays gone: its token is answered 410, not a part
    final more = SqliteJournal.open(path)
      ..record(ChangeKind.added, 'b', 'switch');
    expect([more.seq, more.floor], [4, 1]);
    more.close();
  });

  test('a library started again goes on from the tokens it gave', () async {
    const base = '/api/lantern';
    Future<(Map<String, Object?>, int)> changes(
      LanternServer server,
      String? since,
    ) async {
      final reply = await server.handle(
        ServerRequest(
          method: 'GET',
          path: '$base/v1/changes',
          query: since == null
              ? ''
              : 'since=${Uri.encodeQueryComponent(since)}',
        ),
      );
      return (
        jsonDecode(utf8.decode(await reply.bytes())) as Map<String, Object?>,
        reply.status,
      );
    }

    // One start: the apps there, and those that went while it was stopped
    Future<(LanternServer, MemoryLibrary, SqliteJournal)> launch(
      List<String> apps, {
      List<String> gone = const [],
    }) async {
      final log = SqliteJournal.open('${folder.path}/journal');
      addTearDown(log.close);
      for (final id in gone) {
        log.record(ChangeKind.removed, id, 'switch');
      }
      final library = MemoryLibrary(base, log: log);
      for (final id in apps) {
        library.addAppBytes(_shelved(id), utf8.encode(id));
      }
      return (
        LanternServer(
          library,
          ServerOptions(
            uid: '5b0a1c1e-7c53-4a5e-9d1c-0a1b2c3d4e5f',
            name: 'Shelf',
            secret: Uint8List.fromList(List<int>.filled(32, 3)),
          ),
        ),
        library,
        log,
      );
    }

    final (first, _, log) = await launch(['a_one', 'a_two']);
    final (start, _) = await changes(first, null);
    log.close();

    final (again, library, _) = await launch(
      ['a_one', 'a_new'],
      gone: ['a_two'],
    );
    final (after, status) = await changes(again, '${start['since']}');
    expect(status, 200);
    expect([
      for (final app in after['added']! as List<Object?>)
        (app! as Map<String, Object?>)['id'],
    ], unorderedEquals(['a_one', 'a_new']));
    expect(after['removed'], ['a_two']);
    library.removeApp('a_new');
    final (last, _) = await changes(again, '${after['since']}');
    expect(
      [last['added'], last['removed']],
      [
        isEmpty,
        ['a_new'],
      ],
    );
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
              .having((e) => e.known, 'known', _schemas[what] ?? 1)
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

  test('a file of telemetry made before the rankings is read, and gains what '
      'they need', () {
    final path = '${folder.path}/telemetry';
    _fillTelemetry(path);
    sqlite3.open(path)
      ..execute('ALTER TABLE telemetry DROP COLUMN rankings_accounts')
      ..execute('DROP TABLE telemetry_rankings')
      ..close();
    for (var n = 0; n < 2; n++) {
      _checkTelemetry(path);
      final store = SqliteTelemetry.open(path);
      expect(store.rankings(), isNull);
      store.keepRankings({'accounts': 1});
      expect(store.rankings(), {'accounts': 1});
      store
        ..keepRankings(null)
        ..close();
    }
  });

  test(
    'the Python store and this one read each other\'s rankings (L-5.10-54)',
    () async {
      const kept = Rankings(
        calculated: '2026-12-21',
        firstWeek: '2026-W48',
        lastWeek: '2026-W51',
        accounts: 3,
        kinds: {
          'most-played': [('switch', '0100ABCD00010000')],
          'rising': [],
        },
      );
      Future<String> run(List<String> arguments) async {
        final done = await Process.run(
          python!,
          ['test/support/rankings.py', ...arguments],
          environment: {'PYTHONUTF8': '1', 'PYTHONDONTWRITEBYTECODE': '1'},
        );
        expect(done.exitCode, 0, reason: '${done.stderr}');
        return '${done.stdout}';
      }

      final theirs = '${folder.path}/python';
      await run(['write', theirs, jsonEncode(kept)]);
      final read = SqliteTelemetry.open(theirs);
      final entry = read.entries().single;
      expect(
        [entry.uses, entry.rankingsAccounts],
        [
          ['rankings'],
          3,
        ],
      );
      expect(Rankings.fromJson(read.rankings())?.toJson(), kept.toJson());
      read.close();

      final ours = '${folder.path}/dart';
      SqliteTelemetry.open(ours)
        ..save(entry.at(0), const {})
        ..keepRankings(kept.toJson())
        ..close();
      expect(jsonDecode(await run(['read', ours])), {
        'accounts': [3],
        'uses': [
          ['rankings'],
        ],
        'rankings': kept.toJson(),
      });
    },
    skip: python == null ? 'LANTERN_PYTHON is not set' : null,
  );

  test('what is erased leaves the file, its pages and its log (L-5.10-29)', () {
    final store = SqliteTelemetry.open('${folder.path}/telemetry');
    bool held(String text) => folder.listSync().whereType<File>().any(
      (file) => latin1.decode(file.readAsBytesSync()).contains(text),
    );
    const marked = 'marker-of-this-console';
    final kept = store.save(_entry, {
      'app': {'name': marked},
    }, _past);
    expect([held(marked), held('0100ABCD00010000')], [true, true]);
    store.save(kept, _said, _past);
    expect([held(marked), held('0100ABCD00010000')], [false, true]);
    store.drop(_entry.key, _consent);
    expect([held('0100ABCD00010000'), held(_consent)], [false, true]);
    store.forget('lea');
    expect(held(_consent), isFalse);
    store.close();
  });

  test('the events of an account forgotten leave the file and its log', () {
    final store = SqliteEvents.open('${folder.path}/events');
    bool held() => folder.listSync().whereType<File>().any(
      (file) => latin1.decode(file.readAsBytesSync()).contains('her-console'),
    );
    store.add(
      (seq) => HubEvent(
        seq: seq,
        id: 'id',
        event: 'save',
        data: const {'device': 'her-console'},
        audience: const EventAudience(user: 'lea'),
      ),
      keep: 10,
    );
    expect(held(), isTrue);
    store.forget('lea');
    expect(held(), isFalse);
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
