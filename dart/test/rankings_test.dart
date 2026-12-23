// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The rankings of a server's games (SPEC.md § 5.10, § 6.5): the vectors, what an
// app asks and sends for them, how the server counts, keeps and gives them, the
// client that reads them, and the same against Python's two sides.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/scripted.dart';
import 'support/served.dart';
import 'support/servers.dart';
import 'support/shelf.dart' show api, map;

const _shelf = 'org.example.exampleshelf';
const _console = 'k7Xc2Rj9TqLw4VbZs81NfA';
const _other = 'Hq3mUe5YpB0dWt6KoGx9Cr';
const _first = 'Zk3vQ0s1T9bXhR7mWc2LpA';
const _second = 'b8NwYf6JrD1uEo5SaHi7Mg';
const _app = ClientApp(name: 'ExampleShelf', version: '2.7.0');
const _day = 86400;
const _period = {'first_week': '2026-W48', 'last_week': '2026-W51'};
const _lea = TelemetryKey('lea', _console, _shelf);
const _library = ['library', 'account'];

/// The demo's Switch games, in the order of their names.
const _games = [
  '0100CD3400020000', // Copper Moth
  '0100AA7800040000', // Éclat du Verger
  '0100AB1200010000', // Lumen Drift
  '0100EF5600030000', // Quiet Tide
];

/// Monday of 2026-W52.
final int _monday =
    DateTime.utc(2026, 12, 21, 9, 30, 12).millisecondsSinceEpoch ~/ 1000;

final Map<String, Object?> _ranked = map(
  map(
    jsonDecode(File('../spec/vectors/telemetry.json').readAsStringSync()),
  )['rankings'],
);

List<Map<String, Object?>> _listed(Object? value) => [
  for (final item in value! as List<Object?>) map(item),
];

RankedGame _game(Map<String, Object?> v) =>
    (v['platform']! as String, v['title_id']! as String);

Map<String, Object?> _played(
  Iterable<String> games, [
  String week = '2026-W51',
]) => {
  'first_week': '2026-W43',
  'last_week': '2026-W52',
  'partial': ['2026-W43', '2026-W52'],
  'titles': [
    for (final g in games)
      {
        'title_id': g,
        'weeks': {week: 60},
      },
  ],
};

/// A document for the rankings, of a console that played and has these games.
Map<String, Object?> _document(
  Iterable<String> games, {
  int told = 1,
  Map<String, Object?> changes = const {},
}) => {
  'schema': 1,
  'consent': _first,
  'uses': ['rankings'],
  'rankings_accounts': told,
  'refused': <Object?>[],
  'app': {'name': 'ExampleShelf', 'version': '2.7.0'},
  'apps': [
    for (final g in games)
      {'title_id': g, 'app_id': g, 'type': 'base', 'version_code': 0},
  ],
  'play': _played(games),
  ...changes,
};

TelemetrySettings _settings({
  List<String> uses = const ['view', 'rankings'],
  List<String> sections = telemetrySections,
  int accounts = 1,
  List<String> rankings = rankingKinds,
  List<RankedGame> unranked = const [],
}) => TelemetrySettings(
  uses: uses,
  sections: sections,
  rankingsAccounts: accounts,
  rankings: rankings,
  unranked: unranked,
);

/// A server with `lea` (and `deck`, hers, with the scope `library` alone) and
/// `noa`, its clock in the test's hands.
final class _Desk {
  final Running running;
  final LanternLibrary library;
  final TelemetryStore store;
  int now = _monday;

  _Desk._(this.running, this.library, this.store);

  static Future<_Desk> open({
    TelemetrySettings? settings,
    TelemetryStore? store,
    LanternLibrary? library,
    ActivityStore? activity,
    int activityDays = 30,
    Map<String, Map<String, String>> titles = const {},
  }) async {
    final shelves = library ?? await demoLibrary();
    final kept = store ?? MemoryTelemetry();
    _Desk? desk;
    final running = await start(
      pairs: true,
      public: true,
      backups: true,
      clock: () => desk?.now ?? _monday,
      library: shelves,
      telemetry: kept,
      telemetrySettings: settings ?? _settings(),
      activity: activity,
      activityDays: activityDays,
      rankingTitles: titles,
    );
    addTearDown(running.stop);
    desk = _Desk._(running, shelves, kept);
    for (final user in ['lea', 'noa']) {
      running.accounts.insert(AccountInfo(user, _library));
      desk.pair(user, user);
    }
    desk.pair('lea', 'deck', scopes: ['library']);
    return desk;
  }

  LanternServer get server => running.server;
  TelemetryRecords get records => server.telemetry!;

  void pair(
    String user,
    String device, {
    List<String> scopes = _library,
    RatingCap? cap,
  }) => running.tokens.insert(
    tokenHash('tok_$device'),
    TokenRecord(
      id: 'd_$device',
      account: user,
      device: device,
      scopes: scopes,
      created: _monday,
      ratingCap: cap,
    ),
  );

  Future<Raw> call(
    String? who,
    String method,
    String path, {
    Object? json,
    String? language,
  }) => raw(
    running,
    method,
    '$api$path',
    headers: {
      if (who != null) 'Authorization': 'Bearer tok_$who',
      if (method == 'PUT') 'Lantern-Platform': 'switch',
      'Accept-Language': ?language,
    },
    json: json,
  );

  Future<Raw> send(
    Map<String, Object?> document, {
    String who = 'lea',
    String console = _console,
  }) => call(who, 'PUT', '/telemetry/$console/$_shelf', json: document);

  Future<TelemetryEntry> sent(
    int status,
    Map<String, Object?> document, {
    String who = 'lea',
    String console = _console,
  }) async {
    final r = await send(document, who: who, console: console);
    expect(r.status, status, reason: r.text);
    return TelemetryEntry.fromJson(r.json);
  }

  Future<TelemetryEntry> entry() async => TelemetryEntry.fromJson(
    (await call('lea', 'GET', '/telemetry/$_console/$_shelf')).json,
  );

  Future<int> erase([String choice = '']) async => (await call(
    'lea',
    'DELETE',
    '/telemetry/$_console/$_shelf$choice',
  )).status;

  Future<Map<String, Object?>> hello([String? who = 'lea']) async =>
      (await call(who, 'GET', '/')).json;

  Future<List<Map<String, Object?>>> sections([
    String? who = 'lea',
    String query = '',
    String? language,
  ]) async {
    final r = await call(who, 'GET', '/sections$query', language: language);
    expect(r.status, 200, reason: r.text);
    return _listed(r.json['sections']);
  }

  /// The rankings a caller gets, by kind.
  Future<Map<String, Map<String, Object?>>> given([
    String? who = 'lea',
    String query = '',
    String? language,
  ]) async => {
    for (final s in await sections(who, query, language))
      if (s['kind'] case final String kind) kind: s,
  };

  /// The app that stands for a game: its first base here.
  Future<String> appOf(String titleId) async => (await library.apps())
      .firstWhere((a) => a.type == 'base' && a.titleId == titleId)
      .id;

  /// All that the store holds, as text.
  Future<String> everything() async => jsonEncode([
    for (final e in await store.entries())
      [await store.document(e.key), await store.history(e.key)],
  ]);
}

List<Object?> _of(Map<String, Object?>? section) =>
    section!['apps']! as List<Object?>;

Matcher _refuses(String field) =>
    throwsA(isA<DocumentException>().having((e) => e.field, 'field', field));

void main() {
  group('the rule', () {
    for (final v in _listed(_ranked['cases'])) {
      test('${v['name']} (L-5.10-41, L-5.10-44, L-5.10-49, L-5.10-51, '
          'L-5.10-52)', () {
        final downloads = v['downloads'];
        final found = countRankings(
          [
            for (final e in _listed(v['entries']))
              RankingSource(
                account: e['account']! as String,
                platform: e['platform']! as String,
                console: e['console']! as String,
                deviceId: e['device_id']! as String,
                uses: (e['uses']! as List<Object?>).cast(),
                rankingsAccounts: e['rankings_accounts'] as int?,
                play: e['play'],
                apps: e['apps'],
              ),
          ],
          accounts: v['accounts']! as int,
          day: DateTime.parse(_ranked['calculated']! as String),
          names: {
            for (final g in _listed(_ranked['library']))
              _game(g): g['name']! as String,
          },
          downloads: downloads == null
              ? null
              : [
                  for (final d in _listed(downloads))
                    RankedDownload(
                      account: d['account']! as String,
                      deviceId: d['device_id']! as String,
                      day: d['day']! as String,
                      game: _game(d),
                    ),
                ],
        );
        expect({
          for (final MapEntry(:key, value: games) in found.kinds.entries)
            key: [for (final (_, titleId) in games) titleId],
        }, v['rankings']);
        expect({
          'first_week': found.firstWeek,
          'last_week': found.lastWeek,
        }, _ranked['period']);
        expect(found.calculated, _ranked['calculated']);
        expect(
          Rankings.fromJson(jsonDecode(jsonEncode(found)))?.toJson(),
          found.toJson(),
        );
      });
    }

    test('a period is of weeks that are over', () {
      const weeks = ['2026-W48', '2026-W49', '2026-W50', '2026-W51'];
      expect(rankingPeriod(DateTime.utc(2026, 12, 21)), weeks);
      expect(rankingPeriod(DateTime.utc(2026, 12, 27)), weeks);
      expect(rankingPeriod(DateTime.utc(2027, 1, 4), 1).first, '2026-W46');
      expect(
        rankingStart(DateTime.utc(2026, 12, 27, 23)),
        DateTime.utc(2026, 11, 23),
      );
      for (final bad in [
        null,
        <Object?>[],
        <String, Object?>{},
        {'period': <Object?>[]},
      ]) {
        expect(Rankings.fromJson(bad), isNull);
      }
    });
  });

  group('what an app asks and sends', () {
    const offer = HandshakeTelemetry(
      sections: ['system', 'apps', 'play'],
      uses: ['view', 'rankings'],
    );
    TelemetryPlan plan(TelemetryAgreement? agreed, [int? accounts]) =>
        TelemetryPlan(offer, null, agreed, accounts);
    TelemetryAgreement kept(TelemetryAgreement a) =>
        TelemetryAgreement.fromJson(jsonDecode(jsonEncode(a)));

    test('a lower number is another agreement (L-5.10-10, L-5.10-47, '
        'L-5.10-50)', () {
      final first = plan(null, 5);
      expect(first.ask!.rankingsAccounts, 5);
      final agreed = kept(
        first.answered(
          sections: ['system', 'apps'],
          uses: ['view', 'rankings'],
        ),
      );
      expect(agreed.rankingsAccounts, 5);
      final lower = plan(agreed, 3);
      expect(
        [lower.ask!.sections, lower.ask!.uses, lower.ask!.rankingsAccounts],
        [
          isEmpty,
          ['rankings'],
          3,
        ],
      );
      expect(lower.send!.uses, ['view']);
      expect(lower.send!.rankingsAccounts, isNull);

      // What they refused is not asked again, and what they agreed to holds
      // again when the server comes back to it
      final refused = kept(lower.answered());
      expect([refused.consent, refused.rankingsAccounts], [agreed.consent, 5]);
      expect([plan(refused, 3).ask, plan(refused, 4).ask], [null, null]);
      final again = plan(refused, 5).send!;
      expect(again.uses, ['view', 'rankings']);
      expect(again.rankingsAccounts, 5);
      expect(plan(refused).ask!.rankingsAccounts, 1, reason: 'absent, it is 1');

      final accepted = lower.answered(uses: ['rankings']);
      expect(accepted.consent, isNot(agreed.consent));
      expect(plan(accepted, 3).ask, isNull);
      expect(plan(accepted, 3).send!.rankingsAccounts, 3);
      final stopped = accepted.without(['rankings']);
      expect(stopped.rankingsAccounts, isNull);
      expect(plan(stopped, 1).ask, isNull);

      final unknown = TelemetryAgreement.fromJson(
        {...agreed.toJson()}
          ..remove('rankings_accounts')
          ..['told'] = ({...map(agreed.toJson()['told'])}
            ..remove('rankings_accounts')),
      );
      expect(plan(unknown, 50).ask!.uses, ['rankings']);
      expect(
        () => TelemetryAgreement.fromJson({
          ...agreed.toJson(),
          'rankings_accounts': 0,
        }),
        _refuses('agreement.rankings_accounts'),
      );
    });

    test('only what the rankings read leaves for them alone (L-5.10-45, '
        'L-5.10-48)', () async {
      final transport = Scripted(
        (request, _) => document(
          hello({
            'features': {'library': 1, 'telemetry': 1},
            'telemetry': {
              'sections': ['system', 'apps'],
              'uses': ['view', 'rankings'],
            },
            'limits': {
              'page_size': 100,
              'telemetry_size': 1 << 16,
              'telemetry_days': 180,
              'rankings_accounts': 5,
            },
          }),
        ),
      );
      final client = Client(shelf, transport, options(platform: 'switch'));
      final asked = await client.planTelemetry();
      const all = ['system', 'apps'];
      final agreed = asked.answered(sections: all, uses: ['rankings']);
      final made = (await client.planTelemetry(agreed)).document(
        _app,
        system: const TelemetrySystem(model: 'switch-oled'),
        apps: const [],
      )!;
      expect([made.system, made.apps], [null, isEmpty]);
      expect(made.uses, ['rankings']);
      expect(made.rankingsAccounts, 5);
      final both = asked.answered(sections: all, uses: ['view', 'rankings']);
      const system = {
        'system': {'model': 'switch-oled'},
      };
      for (final (beyond, by) in [
        (system, agreed),
        (const {'rankings_accounts': 1}, agreed),
        ({...system, 'consent': both.consent}, both),
      ]) {
        await expectLater(
          client.sendTelemetry(
            _console,
            _shelf,
            Telemetry.fromJson({...made.toJson(), ...beyond}),
            by,
          ),
          throwsA(isA<ConsentRequiredException>()),
        );
      }
      expect(transport.sent.where((r) => r.method == 'PUT'), isEmpty);
    });
  });

  group('the server', () {
    test('announces its owner\'s number, any from 1 (L-5.10-46)', () async {
      final desk = await _Desk.open();
      Future<Object?> said() async =>
          map((await desk.hello())['limits'])['rankings_accounts'];
      for (final n in [1, 3, 5, 10, 7, 250]) {
        await desk.records.setSettings(_settings(accounts: n));
        expect(await said(), n);
      }
      await desk.records.setSettings(_settings(uses: ['view'], accounts: 3));
      expect(await said(), isNull);
      expect(const TelemetrySettings().rankingsAccounts, 5);
    });

    test('refuses settings that say what they may not', () async {
      for (final (bad, field) in [
        (_settings(accounts: 0), 'rankings_accounts'),
        (_settings(rankings: ['most-hated']), 'rankings'),
        (_settings(sections: ['system', 'homebrew']), 'sections'),
      ]) {
        expect(bad.problem?.$1, 'telemetry_settings.$field');
      }
      for (final titles in [
        {
          'most-hated': {'en': 'Most hated'},
        },
        {'rising': <String, String>{}},
        {
          'rising': {'en': ''},
        },
      ]) {
        await expectLater(
          _Desk.open(titles: titles),
          _refuses('ranking_titles'),
        );
      }
    });

    test('gives them to the accounts, in order, beside its own shelves '
        '(L-5.10-52, L-5.10-53, L-5.10-55, L-6.5-3)', () async {
      final desk = await _Desk.open(
        titles: {
          'rising': {'en': 'On the rise', 'fr': 'En hausse'},
        },
      );
      await desk.sent(201, _document(_games.take(3)));
      await desk.sent(201, _document([_games[2]]), who: 'noa', console: _other);
      final want = [
        for (final n in [2, 0, 1]) await desk.appOf(_games[n]),
      ];
      final found = await desk.given();
      expect(found, {
        for (final (kind, title) in [
          ('most-played', 'Most played'),
          ('rising', 'On the rise'),
          ('most-installed', 'Most installed'),
        ])
          kind: {
            'id': 'ranking-$kind',
            'title': title,
            'apps': want,
            'kind': kind,
            if (kind != 'most-installed') 'period': _period,
            'calculated': '2026-12-21',
          },
      });
      expect(
        (await desk.given('lea', '', 'fr-CA'))['rising']!['title'],
        'En hausse',
      );
      expect(
        await desk.given('deck'),
        found,
        reason: 'whoever may read the library, telemetry or not',
      );
      expect(await desk.given(null), isEmpty);
      expect(await desk.sections(null), isNotEmpty);
      expect(await desk.given('lea', '?platform=ps5'), isEmpty);
    });

    test('without a token there is none, even where the library is public '
        '(L-5.10-55)', () async {
      final library = MemoryLibrary(demoBase, families: ['titles']);
      final desk = await _Desk.open(library: library);
      Future<Object?> feature(String? who) async =>
          map((await desk.hello(who))['features'])['sections'];
      expect(await feature(null), 0);
      expect((await desk.call(null, 'GET', '/sections')).status, 401);
      expect((await desk.call(null, 'GET', '/apps')).status, 200);
      expect(await feature('lea'), 1);
      expect(await desk.sections(), isEmpty);
      await desk.records.setSettings(_settings(uses: ['view']));
      expect(await feature('lea'), 0);
      expect((await desk.call('lea', 'GET', '/sections')).status, 404);
    });

    test('does not count among the three what a caller may not see '
        '(L-6.5-3)', () async {
      final desk = await _Desk.open();
      await desk.sent(201, _document(_games.take(3)));
      expect(_of((await desk.given())['most-played']), hasLength(3));
      desk.pair('lea', 'child', cap: const RatingCap(age: 0));
      expect(await desk.given('child'), isEmpty);
    });

    test('counts once a week, and no more once started again (L-5.10-51, '
        'L-5.10-54)', () async {
      final desk = await _Desk.open();
      await desk.sent(201, _document(_games.take(3)));
      final first = (await desk.given())['most-played']!;
      await desk.sent(201, _document([_games[2]]), who: 'noa', console: _other);
      desk.now += 6 * _day;
      expect((await desk.given())['most-played'], first);
      final again = await _Desk.open(store: desk.store, library: desk.library);
      expect((await again.server.rankings())!.calculated, '2026-12-21');
      expect((await again.given())['most-played'], first);
      desk.now += _day;
      final after = (await desk.given())['most-played']!;
      expect(after['calculated'], '2026-12-28');
      expect(after['period'], {
        'first_week': '2026-W49',
        'last_week': '2026-W52',
      });
      expect(_of(after), [
        for (final n in [2, 0, 1]) _of(first)[n],
      ]);
    });

    test('a higher number counts again and a lower one waits (L-5.10-49, '
        'L-5.10-52, L-5.10-54)', () async {
      final games = _games.take(3);
      final desk = await _Desk.open(settings: _settings(accounts: 2));
      const both = {
        'uses': ['view', 'rankings'],
      };
      for (final (who, console) in [('lea', _console), ('noa', _other)]) {
        await desk.sent(
          201,
          _document(games, told: 2, changes: both),
          who: who,
          console: console,
        );
      }
      expect(await desk.given(), hasLength(3));
      await desk.records.setSettings(_settings(accounts: 3));
      expect(await desk.given(), isEmpty, reason: 'at once');
      await desk.records.setSettings(_settings());
      expect(await desk.given(), isEmpty, reason: 'not before the next week');
      final entry = await desk.entry();
      expect(entry.uses, ['view']);
      expect(entry.telemetry!.rankingsAccounts, isNull);
      final alone = await desk.send(
        _document(games, told: 2, changes: {'consent': _second}),
      );
      expect(alone.status, 403, reason: 'nothing is left of it');
      await desk.sent(200, _document(games, changes: {'consent': _second}));
      desk.now += 7 * _day;
      expect((await desk.given()).keys, [
        'most-played',
        'most-installed',
      ], reason: 'a week told in part says nothing of a rise');
    });

    test('keeps nothing else for the rankings alone (L-5.10-22, '
        'L-5.10-44)', () async {
      const uses = ['view', 'rankings', 'history'];
      final desk = await _Desk.open(settings: _settings(uses: uses));
      final games = _games.take(1);
      const system = {
        'system': {'model': 'switch-oled'},
      };
      const both = {...system, 'uses': uses, 'history_days': 30};
      Map<String, Object?> anew(Map<String, Object?> changes) =>
          _document(games, changes: {...changes, 'consent': _second});
      final entry = await desk.sent(
        201,
        _document(games, changes: {...system, 'homebrew': <Object?>[]}),
      );
      expect(entry.uses, ['rankings']);
      expect(entry.sections, ['apps', 'play']);
      expect((await desk.entry()).telemetry!.rankingsAccounts, 1);

      await desk.sent(200, _document(games, changes: both));
      final seen = (await desk.records.document(_lea, use: 'rankings'))!;
      expect([seen.system, seen.homebrew], [null, null]);
      expect(seen.apps, isNotEmpty);
      final viewed = await desk.records.document(_lea, use: 'view');
      expect(viewed!.system, isNotNull);
      expect(await desk.records.history(_lea, use: 'rankings'), isNull);
      expect(await desk.records.history(_lea, use: 'view'), isNotNull);

      // Each way for the other use to end takes what it alone read
      final marked = contains('switch-oled');
      expect(await desk.erase('/view'), 204);
      expect(await desk.everything(), isNot(marked));
      expect((await desk.entry()).sections, ['apps', 'play']);
      await desk.sent(200, anew(both));
      expect(await desk.everything(), marked);
      await desk.sent(
        200,
        anew({
          ...both,
          'uses': ['rankings', 'history'],
        }),
      );
      expect(await desk.everything(), isNot(marked));
      await desk.sent(200, anew(both));
      expect(await desk.everything(), marked);
      await desk.records.setSettings(_settings(uses: ['rankings', 'history']));
      expect(await desk.everything(), isNot(marked));
    });

    test('who stops leaves the next count, and the lists go with the use '
        '(L-5.10-28, L-5.10-56)', () async {
      final desk = await _Desk.open();
      final games = _games.take(3);
      await desk.sent(201, _document(games));
      expect(await desk.given(), hasLength(3));
      expect(await desk.erase('/rankings'), 204);
      expect(await desk.records.entries(user: 'lea'), isEmpty);
      expect(await desk.given(), hasLength(3), reason: 'they name nobody');
      desk.now += 7 * _day;
      expect(await desk.given(), isEmpty);
      await desk.sent(201, _document(games, changes: {'consent': _second}));
      desk.now += 7 * _day;
      expect(await desk.given(), hasLength(2));
      await desk.records.setSettings(_settings(uses: ['view']));
      expect(await desk.given(), isEmpty);
      expect(await desk.store.rankings(), isNull);
      expect(await desk.server.rankings(), isNull);
      await desk.records.setSettings(_settings());
      expect(await desk.given(), isEmpty);
    });

    test('leaves out what its owner does', () async {
      final desk = await _Desk.open();
      await desk.sent(201, _document(_games));
      Future<Iterable<String>> kinds(TelemetrySettings settings) async {
        await desk.records.setSettings(settings);
        return (await desk.given()).keys;
      }

      expect(_of((await desk.given())['rising']), hasLength(4));
      expect(
        await kinds(_settings(rankings: ['most-installed', 'most-played'])),
        ['most-played', 'most-installed'],
      );
      expect(await kinds(_settings(sections: ['play'])), [
        'most-played',
        'rising',
      ]);
      expect(
        await kinds(_settings(unranked: [('switch', _games.first)])),
        hasLength(3),
        reason: 'three of the four are left',
      );
      expect(
        await kinds(
          _settings(unranked: [for (final g in _games.take(2)) ('switch', g)]),
        ),
        isEmpty,
      );
    });

    test(
      'the most downloaded are those of who agreed to it (L-5.10-41)',
      () async {
        const uses = ['rankings', 'downloads'];
        final activity = _Asked();
        final desk = await _Desk.open(
          settings: _settings(uses: uses),
          activity: activity,
          titles: {
            'most-downloaded': {'fr': 'Les plus téléchargés'},
          },
        );
        final games = _games.take(3);
        for (final (user, console, agreed) in [
          ('lea', _console, uses),
          ('noa', _other, ['rankings']),
        ]) {
          for (final g in games) {
            activity.add(
              StoredActivity(
                id: 'a_$user$g',
                user: user,
                kind: 'download',
                time: _monday - 3 * _day,
                device: 'Switch',
                deviceId: 'd_$user',
                platform: 'switch',
                titleId: g,
              ),
              0,
            );
          }
          await desk.sent(
            201,
            _document(games, changes: {'uses': agreed}),
            who: user,
            console: console,
          );
        }
        activity.users.clear();
        final found = (await desk.server.rankings())!;
        expect(found.kinds['most-downloaded'], [
          for (final g in games) ('switch', g),
        ]);
        expect(activity.users, [
          'lea',
        ], reason: 'the activity of the others is not even read');
        expect(
          (await desk.given())['most-downloaded']!['title'],
          'Les plus téléchargés',
        );

        // Kept too few days, or turned off since: no such list
        Future<Iterable<String>> kinds(int days) async {
          final other = await _Desk.open(
            settings: _settings(uses: uses),
            activity: activity,
            activityDays: days,
            store: desk.store,
            library: desk.library,
          );
          return (await other.server.rankings())!.kinds.keys;
        }

        expect(await kinds(0), isNot(contains('most-downloaded')));
        await desk.store.keepRankings(null);
        expect(await kinds(27), isNot(contains('most-downloaded')));
        await desk.store.keepRankings(null);
        expect(await kinds(30), contains('most-downloaded'));
      },
    );

    test('a shelf of the library is no ranking; another kind is given as it '
        'is (L-5.10-57, L-6.5-2)', () async {
      final library = _Shelves(await demoLibrary());
      final desk = await _Desk.open(library: library);
      final apps = [await desk.appOf(_games.first)];
      final mine = Section(
        id: 'mine',
        title: 'Mine',
        apps: apps,
        kind: 'a-kind-to-come',
        calculated: '2026-12-21',
      );
      library.shelves = [
        mine,
        Section(
          id: 'false',
          title: 'Most played',
          apps: apps,
          kind: 'most-played',
          calculated: '2026-12-21',
        ),
      ];
      for (final who in ['lea', null]) {
        expect(await desk.sections(who), [mine.toJson()]);
      }
    });
  });

  group('the client', () {
    test('tells a ranking from a shelf, and keeps the order (L-6.5-1, '
        'L-6.5-2)', () {
      final example = map(
        jsonDecode(
          File('../spec/examples/v1/sections.json').readAsStringSync(),
        ),
      );
      final found = Sections.fromJson(example);
      expect(found.sections.map(rankingOf).toSet(), {
        null,
        'most-played',
        'most-installed',
      });
      expect(found.toJson(), example);
      expect(
        rankingOf(
          const Section(id: 'x', title: 'X', apps: [], kind: 'most-hated'),
        ),
        isNull,
      );
    });

    /// Agrees to the rankings, and says that the console played these games last
    /// week and has them.
    Future<void> share(Client client, int accounts, List<String> games) async {
      final week = weekOf(
        DateTime.now().toUtc().subtract(const Duration(days: 7)),
      );
      final first = await client.planTelemetry();
      expect(first.ask!.uses, contains('rankings'));
      expect(first.ask!.rankingsAccounts, accounts);
      final agreed = first.answered(
        sections: first.ask!.sections,
        uses: ['rankings'],
      );
      final made = (await client.planTelemetry(agreed)).document(
        _app,
        system: const TelemetrySystem(model: 'switch-oled'),
        apps: [
          for (final g in games)
            TelemetryApp(titleId: g, appId: g, type: 'base', versionCode: 0),
        ],
        play: TelemetryPlay(
          firstWeek: week,
          lastWeek: week,
          titles: [
            for (final g in games)
              TelemetryPlayTitles(titleId: g, weeks: {week: 60}),
          ],
        ),
      )!;
      final entry = await client.sendTelemetry(_console, _shelf, made, agreed);
      expect(entry.uses, ['rankings']);
      expect(entry.sections, ['apps', 'play']);
    }

    Future<Map<String, Section>> rankings(Client client) async => {
      for (final s in (await client.sections()).sections) ?rankingOf(s): s,
    };

    test('from the agreement to the lists of the reference server', () async {
      final server = await Served.start('dart/test/support/rankings.py', [
        'serve',
        '2',
      ]);
      addTearDown(server.stop);
      final games = map(server.info['games']);
      final some = (games.keys.toList()..sort()).take(3).toList();
      late Client client;
      for (final token in server.info['tokens']! as List<Object?>) {
        client = Client(
          server.text('url'),
          IoTransport(),
          const ClientOptions(platform: 'switch'),
        )..setToken(token! as String);
        await share(client, 2, some);
      }
      final found = await rankings(client);
      expect(found.keys, ['most-played', 'most-installed']);
      for (final MapEntry(key: kind, value: section) in found.entries) {
        expect(
          section.apps,
          unorderedMatches([
            for (final g in some) isIn(games[g]! as List<Object?>),
          ]),
        );
        expect(section.calculated, isNotNull);
        expect(section.period == null, kind == 'most-installed');
      }
    }, skip: skipWithoutPython);

    test('Python\'s client reads the same of this server', () async {
      final running = await start(
        pairs: true,
        backups: true,
        telemetrySettings: _settings(uses: ['rankings'], accounts: 2),
      );
      addTearDown(running.stop);
      for (final user in ['lea', 'noa']) {
        running.accounts.insert(AccountInfo(user, _library));
        running.tokens.insert(
          tokenHash('tok_$user'),
          TokenRecord(
            id: 'd_$user',
            account: user,
            device: 'console',
            scopes: _library,
            created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
          ),
        );
      }
      final client = clientOf(running)..setToken('tok_lea');
      final games = _games.take(3).toList();
      await share(client, 2, games);
      final done = await Process.run(python!, [
        'test/support/rankings.py',
        'client',
        running.url,
        'tok_noa',
        weekOf(DateTime.now().toUtc().subtract(const Duration(days: 7))),
        ...games,
      ]);
      expect(done.exitCode, 0, reason: '${done.stderr}');
      final ours = await rankings(client);
      expect(ours.keys, ['most-played', 'most-installed']);
      expect(ours['most-played']!.apps, hasLength(3));
      expect(jsonDecode('${done.stdout}'), {
        for (final MapEntry(:key, :value) in ours.entries) key: value.toJson(),
      });
    }, skip: skipWithoutPython);
  });
}

/// The demo's apps, on shelves that the test makes.
final class _Shelves extends LanternLibrary {
  final MemoryLibrary _demo;
  List<Section> shelves = const [];

  _Shelves(this._demo);

  @override
  Future<List<App>> apps() => _demo.apps();

  @override
  Future<LibraryFile> file(String id) => _demo.file(id);

  @override
  bool offers(String family) => family == 'sections';

  @override
  Future<List<Section>> sections(List<String> languages) async => shelves;
}

/// An activity that says whose was read.
final class _Asked implements ActivityStore {
  final MemoryActivity _store = MemoryActivity();
  final List<String> users = [];

  @override
  bool add(StoredActivity item, int since) => _store.add(item, since);

  @override
  List<StoredActivity> activity(String user, int since) {
    users.add(user);
    return _store.activity(user, since);
  }

  @override
  void purge(int until) => _store.purge(until);

  @override
  void forget(String user) => _store.forget(user);
}
