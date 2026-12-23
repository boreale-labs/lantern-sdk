// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Telemetry (SPEC.md § 5.10) on the app's side: the vectors, what an app asks
// and sends, and the client.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';
import 'support/served.dart';
import 'support/shelf.dart';

const _shelf = 'org.example.exampleshelf';
const _console = 'k7Xc2Rj9TqLw4VbZs81NfA';
const _other = 'Hq3mUe5YpB0dWt6KoGx9Cr';
const _first = 'Zk3vQ0s1T9bXhR7mWc2LpA';
const _second = 'b8NwYf6JrD1uEo5SaHi7Mg';
const _game = '0100ABCD00010000';
const _app = ClientApp(name: 'ExampleShelf', version: '2.7.0');
const _system = TelemetrySystem(model: 'switch-oled', version: '23.0.1');
const _play = TelemetryPlay(
  firstWeek: '2026-W51',
  lastWeek: '2026-W52',
  partial: ['2026-W52'],
  titles: [
    TelemetryPlayTitles(
      titleId: _game,
      weeks: {'2026-W51': 340, '2026-W52': 20},
    ),
  ],
);
const _offer = HandshakeTelemetry(
  sections: ['system', 'apps', 'play'],
  uses: ['view', 'statistics', 'history'],
);

Map<String, Object?> get _vectors =>
    map(jsonDecode(File('../spec/vectors/telemetry.json').readAsStringSync()));
Iterable<Map<String, Object?>> _cases(String name) =>
    (_vectors[name]! as List<Object?>).map(map);

/// A choice, to compare: the class has no `==` of its own.
Map<String, Object?>? _said(TelemetryChoice? c) => c == null
    ? null
    : {
        'sections': c.sections,
        'uses': c.uses,
        if (c.uses.contains('history')) 'history_days': c.historyDays,
      };

Matcher _refused(String field, [String said = '']) => throwsA(
  isA<DocumentException>()
      .having((e) => e.field, 'field', field)
      .having((e) => e.message, 'message', contains(said)),
);

void main() {
  test('the vectors of the minutes of a week (L-5.10-17)', () {
    final sent = map(_vectors['sent']);
    expect(_cases('minutes'), isNotEmpty);
    for (final v in _cases('minutes')) {
      final found = minutesPlayed(
        Telemetry.fromJson(sent[v['document']]),
        v['title_id']! as String,
        v['week']! as String,
      );
      expect(
        [found.minutes, found.whole],
        [v['minutes'], v['whole']],
        reason: '${v['name']}',
      );
    }
  });

  test('the vectors of plans (L-5.10-4, L-5.10-6, L-5.10-10)', () {
    expect(_cases('plans'), isNotEmpty);
    for (final v in _cases('plans')) {
      // A use this library does not know yet: it asks nothing of it (L-5.10-4).
      if (v['telemetry'] case {
        'uses': final List<Object?> uses,
      } when uses.contains('rankings')) {
        continue;
      }
      final kept = v['agreed'];
      final found = TelemetryPlan(
        HandshakeTelemetry.fromJson(v['telemetry']),
        v['history_days'] as int?,
        kept == null
            ? null
            : TelemetryAgreement.fromJson({'consent': _first, ...map(kept)}),
      );
      expect(
        [_said(found.ask), _said(found.send)],
        [v['ask'], v['send']],
        reason: '${v['name']}',
      );
    }
  });

  test('the vectors of documents (L-5.10-15, L-5.10-20, L-5.10-21)', () {
    expect(_cases('documents'), isNotEmpty);
    for (final v in _cases('documents')) {
      if (v['kept'] case final Object kept) {
        expect(
          {'schema': 1, ...readTelemetry(v['document']).toJson()},
          kept,
          reason: '${v['name']}',
        );
      } else {
        expect([v['status'], v['code']], [400, 'bad_request']);
        expect(
          () => readTelemetry(v['document']),
          throwsA(isA<DocumentException>()),
          reason: '${v['name']}',
        );
      }
    }
  });

  test('the vectors of entries (L-5.10-43)', () {
    expect(_cases('entries'), isNotEmpty);
    for (final v in _cases('entries')) {
      final entry = map(v['entry']);
      final found = TelemetryEntry.fromJson(entry);
      expect(
        [found.uses, found.telemetry?.uses],
        [entry['uses'], entry['uses']],
        reason: '${v['name']}',
      );
      expect(found.toJson(), entry, reason: '${v['name']}');
    }
  });

  test('what was refused is not asked again, and a consent is drawn only for a '
      'yes (L-5.10-9, L-5.10-10, L-5.10-14)', () {
    final first = TelemetryPlan(_offer, 30);
    expect(first.send, isNull);
    final none = first.answered();
    expect(none.consent, isNull);
    final quiet = TelemetryPlan(_offer, 30, none);
    expect([quiet.ask, quiet.send], [null, null]);

    final some = first.answered(
      sections: ['system'],
      uses: ['view', 'history'],
    );
    expect(some.consent, hasLength(22));
    final then = TelemetryPlan(_offer, 30, some);
    expect(then.ask, isNull);
    expect(then.refused, ['apps', 'play']);
    final sending = {
      'sections': ['system'],
      'uses': ['view', 'history'],
      'history_days': 30,
    };
    expect(_said(then.send), sending);

    // The history is now kept without a limit
    final more = TelemetryPlan(_offer, null, some);
    expect(_said(more.ask), {
      'sections': <String>[],
      'uses': ['history'],
      'history_days': null,
    });
    expect(_said(more.send), sending, reason: 'until they answer, as it was');
    final refused = more.answered();
    expect([refused.consent, refused.historyDays], [some.consent, 30]);
    expect(TelemetryPlan(_offer, null, refused).ask, isNull);
    final accepted = more.answered(uses: ['history']);
    expect(accepted.consent, isNot(some.consent));
    expect(_said(TelemetryPlan(_offer, null, accepted).send), {
      ...sending,
      'history_days': null,
    });
    expect(
      () => then.answered(uses: ['view']),
      _refused('ask', 'nothing to ask'),
    );
    expect(() => first.answered(uses: ['messages']), _refused('uses'));
    expect(() => first.answered(sections: ['homebrew']), _refused('sections'));
  });

  test('an agreement is kept as JSON (L-5.10-13)', () {
    final first = TelemetryPlan(_offer, null);
    final some = first.answered(sections: ['system'], uses: ['view']);
    for (final agreed in [
      const TelemetryAgreement(),
      first.answered(),
      some,
      first.answered(sections: ['system'], uses: ['view', 'history']),
      TelemetryPlan(_offer, 30)
          .answered(sections: ['apps'], uses: ['statistics', 'history'])
          .without(['history']),
    ]) {
      final again = TelemetryAgreement.fromJson(
        jsonDecode(jsonEncode(agreed.toJson())),
      );
      expect(again.toJson(), agreed.toJson());
      expect(
        [again.consent, again.historyDays, again.told.historyDays],
        [agreed.consent, agreed.historyDays, agreed.told.historyDays],
      );
    }
    final kept = some.toJson();
    for (final newer in [
      {...kept, 'schema': 2},
      {'schema': 2},
    ]) {
      expect(
        () => TelemetryAgreement.fromJson(newer),
        throwsA(isA<NewerSchemaException>()),
      );
    }
    expect(TelemetryAgreement.fromJson({...kept, 'later': true}).uses, [
      'view',
    ], reason: 'what it does not know is passed over');
    for (final bad in <Object?>[
      <String, Object?>{},
      <Object?>[],
      null,
      {...kept, 'consent': 'short'},
      {
        ...kept,
        'uses': ['view', 'view'],
      },
      {...kept, 'history_days': -1},
    ]) {
      expect(
        () => TelemetryAgreement.fromJson(bad),
        throwsA(isA<DocumentException>()),
        reason: '$bad',
      );
    }
  });

  test('what was stopped is the user\'s own choice (L-5.10-11, L-5.10-32)', () {
    final agreed = TelemetryPlan(
      _offer,
      30,
    ).answered(sections: ['system', 'play'], uses: ['view', 'history']);
    final entry = TelemetryEntry.fromJson({
      ...map(_cases('entries').first['entry']),
      'stopped': ['play', 'history'],
    });
    final after = agreed.taking(entry);
    expect(
      [after.sections, after.uses, after.historyDays, after.consent],
      [
        ['system'],
        ['view'],
        0,
        agreed.consent,
      ],
    );
    expect(TelemetryPlan(_offer, 30, after).ask, isNull);
    final over = TelemetryPlan(_offer, 30, agreed.ended());
    expect([over.ask, over.send], [null, null]);
  });

  test('a document holds what was agreed to alone (L-5.10-4, L-5.10-16)', () {
    final agreed = TelemetryPlan(
      _offer,
      null,
    ).answered(sections: ['system', 'apps'], uses: ['view', 'history']);
    final plan = TelemetryPlan(_offer, null, agreed);
    final made = plan.document(
      _app,
      system: _system,
      apps: [],
      homebrew: [const TelemetryHomebrew(name: 'Radio')],
      play: _play,
    )!;
    expect(made.toJson(), {
      'schema': 1,
      'consent': agreed.consent,
      'uses': ['view', 'history'],
      'history_days': null,
      'refused': ['play'],
      'app': _app.toJson(),
      'system': _system.toJson(),
      'apps': <Object?>[],
    });
    final unread = plan.document(_app, system: _system)!;
    expect(unread.apps, isNull, reason: 'not known is not empty');
    expect(TelemetryPlan(_offer, null).document(_app), isNull);
    expect(
      () => plan.document(_app, system: TelemetrySystem(version: 'x' * 65)),
      _refused('telemetry.system.version'),
    );
  });

  test('weeks and ids (L-5.10-19)', () {
    expect(weekOf(DateTime(2026, 12, 21)), '2026-W52');
    expect(weekOf(DateTime(2027, 1, 3, 23)), '2026-W53');
    expect(weekOf(DateTime.utc(2027, 1, 4)), '2027-W01');
    expect(weekStart('2026-W52'), DateTime.utc(2026, 12, 21));
    expect(weekStart('0001-W01'), DateTime.utc(1));
    for (final bad in [
      '2026-W54',
      '2027-W53',
      '2026-W00',
      '0000-W10',
      '2026-W52\n',
      '2026-12-21',
    ]) {
      expect(weekStart(bad), isNull, reason: bad);
    }
    expect(weeksBetween('2026-W52', '2027-W01'), [
      '2026-W52',
      '2026-W53',
      '2027-W01',
    ]);
    expect(weeksBetween('2026-W52', 'soon'), isEmpty);
    final ids = {for (var i = 0; i < 50; i++) newConsoleId()};
    expect(ids, hasLength(50));
    expect(ids.every(isConsoleId), isTrue);
  });

  // The client.

  (Client, Scripted) announcing(
    List<String> uses, {
    int? historyDays,
    String? platform = 'switch',
    int feature = 1,
  }) {
    final transport = Scripted(
      (request, _) => request.method == 'GET'
          ? document(
              hello({
                'features': {'library': 1, 'telemetry': feature},
                'telemetry': {
                  'sections': ['system', 'apps'],
                  'uses': uses,
                },
                'limits': {
                  'page_size': 100,
                  'telemetry_size': 1 << 16,
                  'telemetry_days': 180,
                  'telemetry_history_days': ?historyDays,
                },
              }),
            )
          : throw const TransportException('read'),
    );
    return (Client(shelf, transport, options(platform: platform)), transport);
  }

  Matcher noConsent(String said) => throwsA(
    isA<ConsentRequiredException>().having((e) => '$e', 'said', contains(said)),
  );

  test('nothing leaves where it is not announced, nor beyond what was agreed '
      'to (L-5.10-4, L-5.10-6)', () async {
    final (client, transport) = announcing([
      'view',
      'messages',
      'history',
    ], historyDays: 30);
    final first = await client.planTelemetry();
    expect(_said(first.ask), {
      'sections': ['system', 'apps'],
      'uses': ['view', 'messages', 'history'],
      'history_days': 30,
    });
    final agreed = first.answered(
      sections: ['system'],
      uses: ['view', 'history'],
    );
    final made = (await client.planTelemetry(
      agreed,
    )).document(_app, system: _system)!;
    Future<TelemetryEntry> send(Telemetry document, TelemetryAgreement by) =>
        client.sendTelemetry(_console, _shelf, document, by);
    for (final less in [
      first.agreed,
      agreed.ended(),
      agreed.without(['view']),
      agreed.without(['system']),
      agreed.without(['history']),
      TelemetryAgreement(
        consent: _second,
        told: agreed.told,
        accepted: agreed.accepted,
      ),
      TelemetryAgreement(
        consent: agreed.consent,
        told: agreed.told,
        accepted: TelemetryChoice(
          sections: agreed.sections,
          uses: agreed.uses,
          historyDays: 7,
        ),
      ),
    ]) {
      await expectLater(send(made, less), noConsent('telemetry'));
    }
    for (final beyond in <Map<String, Object?>>[
      {
        'uses': ['view', 'messages'],
      },
      {'apps': <Object?>[], 'refused': <Object?>[]},
      {'play': _play.toJson()},
    ]) {
      await expectLater(
        send(Telemetry.fromJson({...made.toJson(), ...beyond}), agreed),
        noConsent('not what its user agreed to'),
      );
    }
    final every = first.answered(sections: ['system', 'apps'], uses: ['view']);
    final big = (await client.planTelemetry(every)).document(
      _app,
      apps: [
        for (var n = 0; n < 900; n++)
          TelemetryApp(
            titleId: _game,
            appId: '$n'.padLeft(16, '0'),
            type: 'dlc',
            versionCode: 0,
          ),
      ],
    )!;
    await expectLater(
      send(big, every),
      _refused('telemetry', '65536 bytes at most'),
    );
    expect(transport.sent.map((r) => r.method).toSet(), {'GET'});

    final (nowhere, _) = announcing(['view', 'history'], platform: null);
    await expectLater(
      nowhere.sendTelemetry(_console, _shelf, made, agreed),
      _refused('platform'),
    );
    for (final (off, _) in [
      announcing([]),
      announcing(['view'], feature: 0),
    ]) {
      final nothing = await off.planTelemetry(agreed);
      expect([nothing.ask, nothing.send], [null, null]);
      await expectLater(
        off.sendTelemetry(_console, _shelf, made, agreed),
        noConsent('no telemetry leaves'),
      );
    }
  });

  test('names the client refuses', () async {
    final (client, transport) = announcing(['view']);
    for (final (console, homebrew, choice, field) in [
      ('short', _shelf, null, 'console'),
      (_console, 'shelf', null, 'homebrew'),
      (_console, _shelf, 'all', 'choice'),
    ]) {
      expect(
        () => client.stopTelemetry(console, homebrew, choice),
        _refused(field),
      );
    }
    expect(transport.sent, isEmpty);
  });

  test('what leaves is the document alone (L-5.10-18)', () async {
    final (client, transport) = announcing(['view']);
    final agreed = (await client.planTelemetry()).answered(
      sections: ['system'],
      uses: ['view'],
    );
    final made = (await client.planTelemetry(
      agreed,
    )).document(_app, system: _system)!;
    final more = Telemetry.fromJson({
      ...made.toJson(),
      'user': 'Mira',
      'system': {..._system.toJson(), 'serial': 'fictional-serial'},
    });
    await expectLater(
      client.sendTelemetry(_console, _shelf, more, agreed),
      throwsA(isA<TransportException>()),
    );
    final request = transport.sent.last;
    expect(request.method, 'PUT');
    expect(jsonDecode(utf8.decode(request.body)), made.toJson());
  });

  test('from the first question to the last erased', () async {
    final client = clientOf((await Shelf.start()).running);
    client.setToken('tok_lea');
    final ask = (await client.planTelemetry()).ask!;
    var agreed = (await client.planTelemetry()).answered(
      sections: ask.sections,
      uses: ask.uses,
    );
    Future<Telemetry> make([List<TelemetryApp>? apps]) async =>
        (await client.planTelemetry(
          agreed,
        )).document(_app, system: _system, apps: apps, play: _play)!;
    var made = await make([]);
    final entry = await client.sendTelemetry(_console, _shelf, made, agreed);
    expect(entry.sections, ['system', 'apps', 'play']);
    expect(entry.history, isNotNull);
    await client.sendTelemetry(_other, _shelf, made, agreed);
    const one = AdminList(pageSize: 1);
    expect((await client.allTelemetry(one)).map((e) => e.console), [
      _other,
      _console,
    ]);
    expect((await client.telemetry(one)).total, 2);
    expect((await client.account()).totals.telemetry, 2);
    final kept = (await client.telemetryEntry(_console, _shelf)).telemetry!;
    final played = minutesPlayed(kept, _game, '2026-W51');
    expect([played.minutes, played.whole], [340, true]);
    final unknown = minutesPlayed(kept, _game, '2026-W40');
    expect([unknown.minutes, unknown.whole], [null, false]);

    await client.stopTelemetry(_console, _shelf, 'play');
    agreed = agreed.taking(await client.telemetryEntry(_console, _shelf));
    expect(agreed.sections, ['system', 'apps', 'homebrew']);
    made = await make();
    expect(
      [made.play, made.refused],
      [
        null,
        ['play'],
      ],
    );
    await client.sendTelemetry(_console, _shelf, made, agreed);

    await client.stopTelemetry(_console, _shelf);
    Matcher problem(ProblemKind kind) =>
        throwsA(isA<ProblemException>().having((e) => e.kind, 'kind', kind));
    await expectLater(
      client.telemetryEntry(_console, _shelf),
      problem(ProblemKind.notFound),
    );
    await expectLater(
      client.sendTelemetry(_console, _shelf, made, agreed),
      problem(ProblemKind.gone),
    );
    agreed = agreed.ended();
    final over = await client.planTelemetry(agreed);
    expect([over.ask, over.send], [null, null]);
    await expectLater(
      client.stopTelemetry(_console, _shelf, 'view'),
      problem(ProblemKind.notFound),
    );
    await client.stopAllTelemetry();
    expect(await client.allTelemetry(), isEmpty);
  });
}
