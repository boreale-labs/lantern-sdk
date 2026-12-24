// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Telemetry (SPEC.md § 5.10) on the server's side: its owner's settings, the
// routes, and what is kept, for how long.

import 'dart:async';
import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/served.dart';
import 'support/shelf.dart';

const _app = 'org.example.exampleshelf';
const _notes = 'org.example.frostline-notes';
const _console = 'k7Xc2Rj9TqLw4VbZs81NfA';
const _other = 'Hq3mUe5YpB0dWt6KoGx9Cr';
const _first = 'Zk3vQ0s1T9bXhR7mWc2LpA';
const _second = 'b8NwYf6JrD1uEo5SaHi7Mg';
const _title = '0100ABCD00010000';
const _day = 86400;
const _lea = TelemetryKey('lea', _console, _app);
const _elsewhere = TelemetryKey('lea', _other, _app);
const _one = '/$_console/$_app';
const _system = {'model': 'switch-oled', 'version': '23.0.1'};
const _apps = [
  {'title_id': _title, 'app_id': _title, 'type': 'base', 'version_code': 0},
];
const _play = {
  'first_week': '2026-W51',
  'last_week': '2026-W52',
  'partial': ['2026-W52'],
  'titles': [
    {
      'title_id': _title,
      'weeks': {'2026-W51': 340, '2026-W52': 20},
    },
  ],
};
const Map<String, Object?> _history = {
  'uses': ['view', 'history'],
  'history_days': 365,
};

/// Monday of 2026-W52.
final int _monday =
    DateTime.utc(2026, 12, 21, 9, 30, 12).millisecondsSinceEpoch ~/ 1000;

/// A document, with [changes]; without the sections that [less] names.
Map<String, Object?> _document([
  Map<String, Object?> changes = const {},
  List<String> less = const [],
]) => {
  'schema': 1,
  'consent': _first,
  'uses': ['view', 'messages'],
  'refused': <Object?>[],
  'app': {'name': 'ExampleShelf', 'version': '2.7.0'},
  'system': _system,
  'apps': _apps,
  'play': _play,
  ...changes,
}..removeWhere((key, _) => less.contains(key));

TelemetrySettings _uses(
  List<String> uses, {
  List<String> sections = telemetrySections,
  int size = 1 << 20,
  int days = 180,
  int? historyDays = 365,
  int entries = 64,
}) => TelemetrySettings(
  uses: uses,
  sections: sections,
  size: size,
  days: days,
  historyDays: historyDays,
  entries: entries,
);

/// A server with `lea` (two consoles, and `deck` without the scope) and `noa`,
/// its clock in the test's hands.
final class _Desk {
  final Shelf shelf;
  final MemoryTelemetry store;

  _Desk(this.shelf, this.store);

  static Future<_Desk> open([
    TelemetrySettings settings = const TelemetrySettings(uses: telemetryUses),
  ]) async {
    final store = MemoryTelemetry();
    final shelf = await Shelf.start(
      telemetry: store,
      telemetrySettings: settings,
    );
    shelf
      ..now = _monday
      ..pair('lea', 'lea-2')
      ..pair('lea', 'deck', scopes: ['library']);
    return _Desk(shelf, store);
  }

  TelemetryRecords get records => shelf.server.telemetry!;

  Future<Raw> call(String who, String method, [String path = '']) =>
      shelf.call(who, method, '/telemetry$path');

  Future<Raw> send(
    Map<String, Object?> document, {
    String who = 'lea',
    String to = _one,
    String? platform = 'switch',
  }) => shelf.call(who, 'PUT', '/telemetry$to', document, {
    'Lantern-Platform': ?platform,
  });

  Future<TelemetryEntry> sent(
    int status,
    Map<String, Object?> document, {
    String who = 'lea',
    String to = _one,
  }) async {
    final r = await send(document, who: who, to: to);
    expect(r.status, status, reason: r.text);
    return TelemetryEntry.fromJson(r.json);
  }

  Future<Raw> refused(
    int status,
    String code,
    Map<String, Object?> document, {
    String who = 'lea',
    String to = _one,
    String? platform = 'switch',
  }) async {
    final r = await send(document, who: who, to: to, platform: platform);
    expect([r.status, r.json['code']], [status, code], reason: r.text);
    return r;
  }

  Future<List<TelemetryEntry>> list([String who = 'lea']) async {
    final r = await call(who, 'GET');
    expect(r.status, 200, reason: r.text);
    return TelemetryEntries.fromJson(r.json).items;
  }

  Future<TelemetryEntry> entry([String path = _one]) async {
    final r = await call('lea', 'GET', path);
    expect(r.status, 200, reason: r.text);
    return TelemetryEntry.fromJson(r.json);
  }

  Future<int> erase([String path = '', String who = 'lea']) async =>
      (await call(who, 'DELETE', path)).status;

  Future<Map<String, Object?>> hello(String who) async =>
      (await shelf.call(who, 'GET', '/')).json;

  Future<int?> feature() async =>
      map((await hello('lea'))['features'])['telemetry'] as int?;

  /// All that the store holds, as text.
  String everything() => jsonEncode([
    for (final e in store.entries())
      [
        records.entryDocument(e).toJson(),
        store.document(e.key),
        store.history(e.key),
      ],
  ]);
}

Matcher _refuses(String field) =>
    throwsA(isA<DocumentException>().having((e) => e.field, 'field', field));

void main() {
  group('the owner\'s settings', () {
    test('off until a use is named: at 0, nothing said of it, and 404 on every '
        'route (L-5.10-1, L-5.10-3)', () async {
      final desk = await _Desk.open(const TelemetrySettings());
      final said = await desk.hello('lea');
      expect(map(said['features'])['telemetry'], 0);
      expect(said, isNot(contains('telemetry')));
      expect(
        map(said['limits']).keys.where((k) => k.startsWith('telemetry')),
        isEmpty,
      );
      expect((await desk.call('lea', 'GET')).status, 404);
      expect((await desk.send(_document())).status, 404);
      expect(await desk.erase(), 404);
      final account = await desk.shelf.call('lea', 'GET', '/account');
      expect(map(account.json['totals']), isNot(contains('telemetry')));
    });

    test('announced in the specification\'s order; no limit to the history, '
        'none said (L-5.10-1, L-5.10-35)', () async {
      final desk = await _Desk.open(
        _uses(
          ['history', 'view'],
          sections: ['play', 'system'],
          days: 90,
          historyDays: null,
        ),
      );
      Future<Map<String, Object?>> said() async =>
          map((await desk.hello('lea'))['limits']);
      expect((await desk.hello('lea'))['telemetry'], {
        'sections': ['system', 'play'],
        'uses': ['view', 'history'],
      });
      final limits = await said();
      expect(limits['telemetry_size'], 1 << 20);
      expect(limits['telemetry_days'], 90);
      expect(limits, isNot(contains('telemetry_history_days')));
      await desk.records.setSettings(
        _uses(['view', 'history'], historyDays: 7),
      );
      expect((await said())['telemetry_history_days'], 7);
      await desk.records.setSettings(_uses(['view'], historyDays: 7));
      expect(await said(), isNot(contains('telemetry_history_days')));
      final deck = await desk.hello('deck');
      expect(map(deck['features'])['telemetry'], 0);
      expect(deck, isNot(contains('telemetry')));
    });

    test('settings that say what they may not', () async {
      for (final (bad, field) in [
        (_uses(['history']), 'uses'),
        (_uses(['view', 'sale']), 'uses'),
        (_uses(['view'], sections: ['serial']), 'sections'),
        (_uses(['view'], size: 1 << 15), 'size'),
        (_uses(['view'], size: (4 << 20) + 1), 'size'),
        (_uses(['view'], days: 29), 'days'),
        (_uses(['view'], days: 367), 'days'),
        (_uses(['view'], historyDays: 0), 'history_days'),
        (_uses(['view'], entries: 0), 'entries'),
      ]) {
        expect(bad.problem?.$1, 'telemetry_settings.$field');
      }
      final desk = await _Desk.open();
      final before = desk.records.settings;
      expect(
        () => desk.records.setSettings(_uses(['view'], days: 5)),
        _refuses('telemetry_settings.days'),
      );
      expect(desk.records.settings, same(before));
    });

    test('telemetry needs accounts, and uses a store', () {
      LanternServer make({
        ServerAuth? auth,
        TelemetryStore? store,
        TelemetrySettings settings = const TelemetrySettings(uses: ['view']),
      }) => LanternServer(
        MemoryLibrary('/api/lantern'),
        ServerOptions(
          uid: demoUid,
          name: 'Bare shelf',
          auth: auth,
          telemetry: store,
          telemetrySettings: settings,
        ),
      );
      final auth = ServerAuth(MemoryAccounts(), MemoryTokens());
      expect(() => make(store: MemoryTelemetry()), _refuses('auth'));
      expect(() => make(auth: auth), _refuses('telemetry'));
      expect(
        () => make(
          auth: auth,
          store: MemoryTelemetry(),
          settings: _uses(['view'], days: 5),
        ),
        _refuses('telemetry_settings.days'),
      );
      expect(
        make(auth: auth, settings: const TelemetrySettings()).telemetry,
        isNull,
      );
    });
  });

  group('what is kept', () {
    test('the account\'s own, and nobody else\'s (L-5.10-25)', () async {
      final desk = await _Desk.open();
      await desk.sent(201, _document());
      expect((await desk.call('deck', 'GET')).status, 403);
      expect((await desk.call('nobody', 'GET')).status, 401);
      final account = await desk.shelf.call('lea', 'GET', '/account');
      expect(map(account.json['totals'])['telemetry'], 1);
      expect(await desk.list('noa'), isEmpty);
      expect((await desk.call('noa', 'GET', _one)).status, 404);
      expect(await desk.erase('$_one/view', 'noa'), 404);
      expect(await desk.erase(_one, 'noa'), 204);
      expect(await desk.erase('', 'noa'), 204);
      expect(await desk.list('lea-2'), hasLength(1));
    });

    test('whole, in place of the last, without what is not defined (L-5.10-16, '
        'L-5.10-21, L-5.10-22)', () async {
      final desk = await _Desk.open(_uses(['view']));
      final odd = _document({
        'serial': 'fictional',
        'system': {'model': 'switch-oled', 'serial': 'fictional'},
      });
      var got = await desk.sent(201, odd);
      expect(got.uses, ['view']);
      expect(got.sections, ['system', 'apps', 'play']);
      expect(got.received, '2026-12-21T09:30:00Z');
      expect(
        [got.device, got.deviceId, got.platform],
        ['lea', 'd_lea', 'switch'],
      );
      expect(desk.everything(), isNot(contains('fictional')));
      final given = await desk.entry();
      expect({...given.toJson()}..remove('telemetry'), got.toJson());
      final shown = given.telemetry!.toJson();
      expect(shown['play'], _play);
      expect(
        [
          for (final k in ['schema', 'consent', 'uses', 'refused']) shown[k],
        ],
        [
          1,
          _first,
          ['view'],
          <Object?>[],
        ],
      );
      ['schema', 'consent', 'uses', 'refused'].forEach(shown.remove);
      expect(got.size, jsonEncode(shown).length);
      got = await desk.sent(200, _document({'apps': <Object?>[]}, ['play']));
      expect(got.sections, ['system', 'apps']);
      expect((await desk.entry()).telemetry?.apps, isEmpty);
      expect(await desk.list(), hasLength(1));
    });

    test('one for each console and app, the last received first, and none '
        'dropped for the bound', () async {
      final desk = await _Desk.open(_uses(['view'], entries: 3));
      for (final to in [_one, '/$_other/$_app', '/$_console/$_notes']) {
        await desk.sent(201, _document(), to: to);
      }
      await desk.sent(200, _document());
      expect(
        [for (final e in await desk.list()) (e.console, e.homebrew)],
        [(_console, _app), (_console, _notes), (_other, _app)],
      );
      final page = await desk.call('lea', 'GET', '?page_size=2');
      expect([page.json['total'], items(page).length], [3, 2]);
      final rest = await desk.call(
        'lea',
        'GET',
        '?page_size=2&cursor=${page.json['next']}',
      );
      expect([items(rest).length, rest.json['next']], [1, null]);
      await desk.refused(413, 'too_large', _document(), to: '/$_other/$_notes');
      await desk.sent(200, _document());
      expect(await desk.erase(), 204);
      expect(await desk.list(), isEmpty);
    });

    test('documents sent at once are kept one after the other', () async {
      final desk = await _Desk.open(_uses(['view', 'history'], entries: 2));
      final answers = await Future.wait([
        for (final to in [_one, '/$_other/$_app', '/$_console/$_notes', _one])
          desk.send(_document(_history), to: to),
      ]);
      expect([for (final a in answers) a.status]..sort(), [200, 201, 201, 413]);
      expect(await desk.list(), hasLength(2));
    });

    test('what is not taken changes nothing, and is not said back (L-5.10-20, '
        'L-5.10-23)', () async {
      final desk = await _Desk.open(_uses(['view', 'history'], size: 1 << 16));
      await desk.sent(
        201,
        _document({
          'uses': ['view'],
        }),
      );
      final before = desk.everything();
      const bad = 'bad_request';
      await desk.refused(400, bad, _document(), platform: null);
      await desk.refused(400, bad, _document(), to: '/short/$_app');
      await desk.refused(400, bad, _document(), to: '/$_console/frostline');
      await desk.refused(400, bad, _document({'consent': 'short'}));
      await desk.refused(
        400,
        bad,
        _document({
          'uses': ['view', 'history'],
        }),
      );
      await desk.refused(
        403,
        'forbidden',
        _document({
          'uses': ['messages'],
        }),
      );
      await desk.refused(
        413,
        'too_large',
        _document({
          'homebrew': [
            for (var i = 0; i < 400; i++) {'name': 'x' * 200},
          ],
        }),
      );
      await desk.refused(422, 'unsupported_schema', _document({'schema': 2}));
      expect(desk.everything(), before);
      final said = await desk.refused(
        400,
        bad,
        _document({
          'system': {'version': 'Mira\u0007'},
        }),
      );
      expect(said.text, isNot(contains('Mira')));
    });

    test('a document as large as the settings say, above what a request is '
        'without telemetry', () async {
      final desk = await _Desk.open(_uses(['view'], size: 4 << 20));
      final homebrew = [
        for (var i = 0; i < 7000; i++) {'name': '$i'.padLeft(500, 'x')},
      ];
      final entry = await desk.sent(201, _document({'homebrew': homebrew}));
      expect(entry.size, greaterThan(bodyLimit));
      expect((await desk.entry()).telemetry?.homebrew, hasLength(7000));
    });

    test('a cap hides its games (L-5.10-26)', () async {
      final desk = await _Desk.open();
      const unknown = '0100FFFFFFFF0000';
      const games = [game, unknown];
      await desk.sent(
        201,
        _document({
          'apps': [
            for (final t in games)
              {..._apps.single, 'title_id': t, 'app_id': t},
          ],
          'play': {
            ..._play,
            'titles': [
              for (final t in games) {'title_id': t, 'weeks': <String, int>{}},
            ],
          },
        }),
      );
      Future<List<Object?>> seen(String who) async {
        final r = await desk.call(who, 'GET', _one);
        final document = TelemetryEntry.fromJson(r.json).telemetry!;
        return [
          [for (final a in document.apps!) a.titleId],
          [for (final t in document.play!.titles) t.titleId],
        ];
      }

      expect(await seen('lea'), [games, games]);
      desk.shelf.pair('lea', 'child', cap: const RatingCap(age: 0));
      expect(await seen('child'), [
        [unknown],
        [unknown],
      ]);
    });
  });

  group('what is stopped', () {
    test('a choice, for as long as the agreement is the same (L-5.10-28, '
        'L-5.10-30)', () async {
      final desk = await _Desk.open();
      await desk.sent(201, _document());
      for (final choice in ['messages', 'play', 'play']) {
        expect(await desk.erase('$_one/$choice'), 204);
      }
      expect(desk.everything(), isNot(contains(':340')));
      for (var i = 0; i < 2; i++) {
        final entry = await desk.entry();
        expect(entry.uses, ['view']);
        expect(entry.sections, ['system', 'apps']);
        expect(entry.stopped, ['messages', 'play']);
        await desk.sent(200, _document());
      }
      final entry = await desk.sent(200, _document({'consent': _second}));
      expect(entry.stopped, isEmpty);
      expect(entry.uses, ['view', 'messages']);
      expect(await desk.erase('$_one/unknown_choice'), 404);
      expect(await desk.erase('/$_other/$_app/view'), 404);
    });

    test('the last use is all of it (L-5.10-29, L-5.10-31)', () async {
      final desk = await _Desk.open();
      await desk.sent(
        201,
        _document({
          'uses': ['view', 'downloads'],
        }),
      );
      expect(await desk.erase('$_one/view'), 204);
      expect(await desk.list(), isEmpty);
      expect(desk.everything(), '[]');
      await desk.refused(410, 'gone', _document());
      expect(await desk.list(), isEmpty);
      final again = _document({'consent': _second});
      await desk.sent(201, again);
      expect(await desk.erase(_one), 204);
      expect(await desk.erase(_one), 204);
      await desk.refused(410, 'gone', again);
    });

    test(
      'a device gone takes its telemetry, another\'s stays (L-5.10-33)',
      () async {
        final desk = await _Desk.open();
        await desk.sent(201, _document());
        await desk.sent(201, _document(), who: 'lea-2', to: '/$_other/$_app');
        final out = await desk.shelf.call(
          'lea',
          'DELETE',
          '/account/devices/current',
        );
        expect(out.status, 204);
        expect(
          [for (final e in desk.store.entries()) e.key],
          [_elsewhere],
          reason: 'at once, before anything is read',
        );
        await desk.refused(410, 'gone', _document(), who: 'lea-2');
        // Not through the server
        desk.shelf.running.tokens.revoke(tokenHash('tok_lea-2'));
        await desk.records.sweep();
        expect(desk.store.entries(), isEmpty);
        expect(desk.store.ended(_elsewhere), _first);
      },
    );

    test('a document of a device revoked while it was sent is not kept '
        '(L-5.10-33)', () async {
      final desk = await _Desk.open();
      await expectLater(
        desk.records.put(
          _lea,
          readTelemetry(_document()),
          platform: 'switch',
          device: 'Gone',
          deviceId: 'd_gone',
        ),
        throwsA(
          isA<ServerProblem>()
              .having((p) => p.status, 'status', 401)
              .having((p) => p.code, 'code', 'unauthorized'),
        ),
      );
      expect(desk.store.entries(), isEmpty);
    });

    test(
      'an account deleted leaves nothing, even what it stopped (L-5.10-33)',
      () async {
        final desk = await _Desk.open();
        await desk.sent(201, _document());
        await desk.sent(201, _document(), to: '/$_other/$_app');
        await desk.erase('/$_other/$_app');
        final deleted = await desk.shelf.call(
          'ada',
          'DELETE',
          '/admin/users/lea?confirm=lea',
        );
        expect(deleted.status, 204);
        expect(desk.store.entries(), isEmpty);
        expect(desk.store.ended(_elsewhere), isNull);
        desk.shelf.running.accounts.insert(const AccountInfo('lea', all));
        desk.shelf.pair('lea', 'lea');
        await desk.sent(201, _document());
        // Not through the server
        desk.shelf.running.accounts.remove('lea');
        desk.shelf.running.tokens.revoke(tokenHash('tok_lea'));
        await desk.records.sweep();
        expect(desk.store.entries(), isEmpty);
        expect(desk.store.ended(_lea), isNull);
      },
    );
  });

  group('what goes by itself', () {
    test('turned off, it is still read and erased by its user, then at 0 '
        '(L-5.10-5)', () async {
      final desk = await _Desk.open();
      await desk.sent(201, _document());
      await desk.records.setSettings(const TelemetrySettings());
      expect(await desk.feature(), 1);
      expect(map((await desk.hello('lea'))['telemetry'])['uses'], isEmpty);
      expect(await desk.records.entries(use: 'view'), isEmpty);
      final entry = await desk.entry();
      expect(entry.uses, isEmpty);
      expect(entry.telemetry?.toJson(), _document({'uses': <Object?>[]}));
      await desk.refused(403, 'forbidden', _document());
      expect(await desk.erase('$_one/play'), 204);
      expect((await desk.entry()).sections, ['system', 'apps']);
      expect(await desk.erase(), 204);
      expect(await desk.feature(), 0);
      expect((await desk.call('lea', 'GET')).status, 404);
    });

    test('what the owner no longer offers, not what was stopped (L-5.10-42, '
        'L-5.10-30, L-5.10-43)', () async {
      final desk = await _Desk.open();
      await desk.sent(
        201,
        _document({
          'uses': ['view', 'messages', 'history'],
          'history_days': null,
        }),
      );
      await desk.erase('$_one/messages');
      await desk.records.setSettings(
        _uses(['view', 'history'], sections: ['system', 'apps']),
      );
      expect(desk.store.entries().single.sections, ['system', 'apps']);
      expect(desk.everything(), isNot(contains(':340')));
      await desk.records.setSettings(_uses(['view']));
      expect(desk.store.history(_lea), isNull);
      await desk.records.setSettings(_uses(['messages']));
      final bare = await desk.entry();
      expect([bare.uses, bare.sections], [isEmpty, isEmpty]);
      expect(bare.telemetry, isNotNull);
      expect(await desk.list(), hasLength(1));
      expect(desk.everything(), isNot(contains('switch-oled')));
      // messages is stopped, for the same agreement
      await desk.refused(403, 'forbidden', _document());

      // A server that starts with other settings than the last time
      await desk.records.setSettings(_uses(['view', 'history']));
      await desk.sent(200, _document(_history));
      final again = LanternServer(
        MemoryLibrary('/api/lantern'),
        ServerOptions(
          uid: demoUid,
          name: 'Another start',
          auth: desk.shelf.running.auth,
          telemetry: desk.store,
          telemetrySettings: _uses(['view', 'history'], sections: ['system']),
          clock: () => desk.shelf.now,
        ),
      );
      await again.telemetry!.sweep();
      final held = desk.store.history(_lea)!;
      expect({for (final c in held.changes) c.part}, {'app', 'system'});
      expect(held.play, isEmpty);
    });

    test('what is too old, unless its history has no limit on both sides '
        '(L-5.10-34, L-5.10-36)', () async {
      final desk = await _Desk.open(
        _uses(telemetryUses, days: 30, historyDays: null),
      );
      await desk.sent(201, _document());
      final endless = _document({..._history, 'history_days': null});
      await desk.sent(201, endless, to: '/$_other/$_app');
      desk.shelf.now = _monday + 29 * _day;
      expect(await desk.list(), hasLength(2));
      desk.shelf.now = _monday + 31 * _day;
      expect([for (final e in await desk.list()) e.console], [_other]);
      expect(desk.store.ended(_lea), isNull, reason: 'nobody stopped it');
      // The server's own goes down
      await desk.records.setSettings(
        _uses(telemetryUses, days: 30, historyDays: 10),
      );
      expect(desk.store.entries(), isEmpty);
    });
  });

  group('the history', () {
    test('what changed, by the day it came, and whole weeks of play '
        '(L-5.10-36 to L-5.10-38)', () async {
      final desk = await _Desk.open(_uses(telemetryUses, historyDays: null));
      Future<TelemetryHistory> held() async =>
          (await desk.records.history(_lea))!;
      final first = await desk.sent(201, _document(_history));
      expect(first.history?.toJson(), {'since': '2026-12-21', 'days': 365});
      expect((await desk.entry()).telemetry?.historyDays, 365);
      const newer = {'model': 'switch-oled', 'version': '23.1.0'};
      desk.shelf.now += _day;
      await desk.sent(
        200,
        _document({..._history, 'system': newer, 'apps': <Object?>[]}),
      );
      final now = (await desk.records.history(_lea, use: 'view'))!;
      expect(
        [
          for (final c in now.changes)
            if (c.day == '2026-12-22') c.toJson(),
        ],
        [
          {
            'day': '2026-12-22',
            'part': 'system',
            'before': _system,
            'after': newer,
          },
          {'day': '2026-12-22', 'part': 'apps', 'before': _apps.single},
        ],
      );
      expect(now.play, {
        '2026-W51': {_title: 340},
      });
      expect(await desk.records.history(_lea, use: 'statistics'), isNull);
      final entry = (await desk.records.entries(user: 'lea')).single;
      expect(entry.historySize, jsonEncode(now).length);

      final unread = _document({..._history, 'apps': <Object?>[]}, ['system']);
      await desk.sent(200, unread);
      await desk.sent(200, unread);
      final changes = (await held()).changes;
      expect(changes.last.toJson(), {
        'day': '2026-12-22',
        'part': 'system',
        'known': false,
      });
      expect(changes.where((c) => !c.known), hasLength(1));
      expect(await desk.erase('$_one/play'), 204);
      expect((await held()).play, isEmpty);
      await desk.sent(
        200,
        _document(
          {
            ..._history,
            'refused': ['apps'],
          },
          ['apps'],
        ),
      );
      expect(
        [for (final c in (await held()).changes) c.part],
        isNot(contains('apps')),
        reason: 'refused, a section goes from the history too',
      );

      desk.shelf.now += _day;
      final without = await desk.sent(
        200,
        _document({
          'uses': ['view'],
        }),
      );
      expect(without.history, isNull);
      expect(desk.everything(), isNot(contains('before')));
      final again = await desk.sent(200, _document(_history));
      expect(again.history?.since, '2026-12-23');
    });

    test('no history holds what slows a console (L-5.10-64)', () async {
      final desk = await _Desk.open(_uses(telemetryUses, historyDays: null));
      Map<String, Object?> slow(int downloads) => _document({
        ..._history,
        'transfers': {
          'first_week': '2026-W49',
          'last_week': '2026-W52',
          'groups': [
            {
              'link': 'wifi',
              'bars': 1,
              'downloads': downloads,
              'rate': 9400000,
              'slowed_by': {'network': 2},
            },
          ],
        },
      });
      await desk.sent(201, slow(3));
      await desk.sent(200, slow(4));
      final kept = (await desk.entry()).telemetry!.transfers!;
      expect(kept.groups.single.downloads, 4);
      final held = (await desk.records.history(_lea))!;
      expect(held.changes, isNotEmpty);
      final text = jsonEncode(held);
      expect(text, isNot(contains('9400000')));
      expect(text, isNot(contains('transfers')));
    });

    test(
      'of any length, where the server sets none (L-5.10-35, L-5.10-36)',
      () async {
        final desk = await _Desk.open(_uses(telemetryUses, historyDays: null));
        const days = 9007199254740991;
        final asked = _document({..._history, 'history_days': days});
        final entry = await desk.sent(201, asked);
        expect(entry.history?.toJson(), {'since': '2026-12-21', 'days': days});
        desk.shelf.now += _day;
        await desk.sent(200, asked);
        final read = await desk.entry();
        expect(read.telemetry?.historyDays, days);
        expect(read.history?.since, '2026-12-21');
        expect((await desk.records.history(_lea))?.play, isNotEmpty);
      },
    );

    test('is cut to the shorter of both (L-5.10-36)', () async {
      final desk = await _Desk.open(_uses(telemetryUses, historyDays: 100));
      await desk.sent(201, _document(_history));
      desk.shelf.now = _monday + 20 * _day;
      const none = {'apps': <Object?>[]};
      await desk.sent(200, _document({..._history, ...none}, ['play']));
      expect((await desk.entry()).history?.toJson(), {
        'since': '2026-12-21',
        'days': 100,
      });
      await desk.records.setSettings(_uses(telemetryUses, historyDays: 15));
      final held = (await desk.records.history(_lea))!;
      expect({for (final c in held.changes) c.day}, {'2027-01-10'});
      expect(held.play, isEmpty);
      expect((await desk.entry()).history?.toJson(), {
        'since': '2026-12-26',
        'days': 15,
      });
      final short = await desk.sent(
        200,
        _document({..._history, 'history_days': 5, ...none}, ['play']),
      );
      expect(short.history?.toJson(), {'since': '2027-01-05', 'days': 5});
    });
  });

  test('the server\'s own pages read by use (L-5.10-22, L-5.10-27)', () async {
    final desk = await _Desk.open();
    await desk.sent(
      201,
      _document({
        'uses': ['view', 'downloads'],
      }),
    );
    await desk.sent(
      201,
      _document({
        'uses': ['statistics'],
      }),
      who: 'noa',
      to: '/$_other/$_app',
    );
    final records = desk.records;
    Future<List<String>> users([String? use]) async => [
      for (final e in await records.entries(use: use)) e.key.user,
    ];
    expect(await users(), ['noa', 'lea']);
    expect(await users('view'), ['lea']);
    expect((await records.entries(use: 'downloads')).single.deviceId, 'd_lea');
    final document = await records.document(_lea, use: 'view');
    expect(document?.system?.toJson(), _system);
    expect(await records.document(_lea, use: 'statistics'), isNull);
    expect(await records.document(_elsewhere), isNull);
  });

  test(
    'a store that fails answers 500, and the next call still works',
    () async {
      final store = _Failing();
      final shelf = await Shelf.start(telemetry: store);
      store.fails = true;
      expect((await shelf.call('lea', 'GET', '/telemetry')).status, 500);
      store.fails = false;
      expect((await shelf.call('lea', 'GET', '/telemetry')).status, 200);
    },
  );

  test('nothing of telemetry is logged', () async {
    final said = <String>[];
    await runZoned(
      () async {
        final desk = await _Desk.open();
        await desk.sent(201, _document());
        await desk.send(_document({'consent': 'short'}));
        await desk.entry();
        await desk.erase();
      },
      zoneSpecification: ZoneSpecification(
        print: (_, _, _, line) => said.add(line),
      ),
    );
    expect(said, isEmpty);
  });
}

/// A store that a test makes fail.
final class _Failing implements TelemetryStore {
  final MemoryTelemetry _store = MemoryTelemetry();
  bool fails = false;

  @override
  Future<List<StoredTelemetry>> entries([String? user]) async =>
      fails ? throw StateError('the disk is full') : _store.entries(user);

  @override
  JsonObject? document(TelemetryKey key) => _store.document(key);

  @override
  TelemetryHistory? history(TelemetryKey key) => _store.history(key);

  @override
  StoredTelemetry save(
    StoredTelemetry entry,
    JsonObject document, [
    TelemetryHistory? history,
  ]) => _store.save(entry, document, history);

  @override
  void drop(TelemetryKey key, [String? ended]) => _store.drop(key, ended);

  @override
  String? ended(TelemetryKey key) => _store.ended(key);

  @override
  void forget(String user) => _store.forget(user);

  @override
  JsonObject? rankings() => _store.rankings();

  @override
  void keepRankings(JsonObject? rankings) => _store.keepRankings(rankings);
}
