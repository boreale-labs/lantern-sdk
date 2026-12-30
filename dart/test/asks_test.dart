// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2):
// the specification's vectors (`spec/vectors/asks.json`), the client over a
// scripted transport, and the server.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';
import 'support/served.dart';
import 'support/shelf.dart';

List<Map<String, Object?>> cases(String name) {
  final file = File('../spec/vectors/asks.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  final all = map(jsonDecode(file.readAsStringSync()));
  return [for (final c in all[name]! as List<Object?>) map(c)];
}

List<String> words(Object? v) => (v! as List<Object?>).cast<String>();

int when(Object? text) =>
    DateTime.parse(text! as String).millisecondsSinceEpoch ~/ 1000;

String rfc(int unix) =>
    '${DateTime.fromMillisecondsSinceEpoch(unix * 1000, isUtc: true).toIso8601String().split('.').first}Z';

const Map<String, Object?> asked = {
  'telemetry': {
    'sections': ['system', 'apps', 'play'],
    'uses': ['view', 'statistics', 'history'],
    'required': ['system', 'view'],
    'proposed': ['play', 'statistics'],
    'history_days': 365,
  },
};

const String _poll = '/api/lantern/v1/pairing/p_4Fh2';

/// A client whose clock is [at], over a server that says [asks] in its
/// handshake and answers its polls with [polls], in turn.
(Client, Scripted) clientOf({
  Object? asks,
  Response Function()? pairing,
  List<Response> polls = const [],
  double Function()? at,
}) {
  var polled = 0;
  final script = Scripted((request, _) {
    final path = Uri.parse(request.url).path;
    if (path == '/.well-known/lantern') {
      return document(hello({'asks': ?asks}));
    }
    if (path == '/api/lantern/v1/pairing') {
      return pairing?.call() ?? document(example('pairing-code'));
    }
    if (path == _poll) {
      return polls[polled++];
    }
    return problemAnswer(404, 'not_found');
  });
  final client = Client(
    shelf,
    script,
    ClientOptions(
      platform: 'switch',
      clock: at ?? () => 1793345400,
      entropy: (buffer) => buffer.fillRange(0, buffer.length, 7),
    ),
  );
  return (client, script);
}

Map<String, Object?> sent(Scripted script) => map(
  jsonDecode(
    utf8.decode(script.sent.firstWhere((r) => r.method == 'POST').body),
  ),
);

Response waiting([Object? body]) => body == null
    ? Response.bytes(202, Headers.of({'Content-Length': '0'}), const [])
    : document(body, status: 202);

Response refusal(int status, String code, Map<String, Object?> more) =>
    Response.bytes(
      status,
      Headers.of({'Content-Type': 'application/problem+json'}),
      utf8.encode(
        jsonEncode({
          'schema': 1,
          'type': 'https://lantern.boreale.dev/errors/x',
          'title': code,
          'status': status,
          'code': code,
          ...more,
        }),
      ),
    );

const List<String> _sections = ['system', 'apps', 'play'];
const List<String> _uses = ['view', 'statistics', 'history'];
const String _console = 'k7Xc2Rj9TqLw4VbZs81NfA';
const String _app = 'org.example.exampleshelf';

/// A server that requires `system` and `view`, and proposes `play` and
/// `statistics`, unless [settings] says otherwise.
Future<Shelf> requiring([TelemetrySettings? settings]) => Shelf.start(
  telemetry: MemoryTelemetry(),
  telemetrySettings:
      settings ??
      const TelemetrySettings(
        sections: _sections,
        uses: _uses,
        required: ['system', 'view'],
        proposed: ['play', 'statistics'],
      ),
);

/// The handshake, as [who] reads it; without a token by default.
Future<Raw> wellKnown(Shelf s, [String? who]) => raw(
  s.running,
  'GET',
  '/.well-known/lantern',
  headers: {'Authorization': ?(who == null ? null : 'Bearer tok_$who')},
);

Future<Raw> ask(Shelf s, [Map<String, Object?> more = const {}]) => raw(
  s.running,
  'POST',
  '$api/pairing',
  json: {
    'schema': 1,
    'device': 'Guest console',
    'scopes': ['library', 'account'],
    ...more,
  },
);

Future<Raw> poll(Shelf s, Raw code) =>
    raw(s.running, 'GET', code.json['poll']! as String);

/// What a console tells the server, with the uses [uses].
Future<Raw> tell(
  Shelf s,
  String who, {
  List<String> uses = const ['view'],
  List<String> refused = const [],
}) => s.call(
  who,
  'PUT',
  '/telemetry/$_console/$_app',
  {
    'schema': 1,
    'consent': 'Zk3vQ0s1T9bXhR7mWc2LpA',
    'uses': uses,
    'refused': refused,
    'app': {'name': 'ExampleShelf', 'version': '2.7.0'},
    if (!refused.contains('system'))
      'system': {'model': 'switch-oled', 'version': '23.0.1'},
  },
  {'Lantern-Platform': 'switch'},
);

void main() {
  group('the vectors', () {
    // L-5.10-69, L-5.10-70, L-5.10-71, L-5.10-72
    test('what a client does before it asks for a code', () {
      final all = cases('pairings');
      expect(all, hasLength(greaterThanOrEqualTo(15)));
      for (final c in all) {
        final answer = c['answer'];
        final plan = pairingPlan(
          c['asks'],
          words(c['reads']),
          answer == null ? null : words(answer),
        );
        final name = '${c['name']}';
        expect(plan.screen?.toJson(), c['screen'], reason: name);
        expect(plan.pair, c['pair'], reason: name);
        expect(plan.agreed, c['agreed'], reason: name);
        expect(plan.why, c['why'], reason: name);
        // The same from the document a handshake holds
        final asks = c['asks'];
        if (asks != null) {
          final typed = pairingPlan(
            Asks.fromJson(asks),
            words(c['reads']),
            answer == null ? null : words(answer),
          );
          expect(typed.screen?.toJson(), c['screen'], reason: name);
          expect(typed.agreed, c['agreed'], reason: name);
          expect(typed.why, c['why'], reason: name);
        }
      }
    });

    // L-5.10-73, L-5.10-74: a use that is required, never a section
    test('what a pairing request lacks', () {
      final all = cases('requests');
      expect(all, hasLength(greaterThanOrEqualTo(6)));
      for (final c in all) {
        final lacks = lackingUses(words(c['required']), c['agreed']);
        expect(lacks, c['lacks'], reason: '${c['name']}');
        expect(lacks.isEmpty ? 200 : 403, c['status'], reason: '${c['name']}');
      }
    });

    // L-5.10-75, L-5.10-77, L-5.10-82, L-5.10-83
    test('whether a device meets what is required, and is held', () {
      final all = cases('devices');
      expect(all, hasLength(greaterThanOrEqualTo(11)));
      for (final c in all) {
        final entries = [
          for (final e in (c['entries']! as List<Object?>).map(map))
            StoredTelemetry(
              key: const TelemetryKey('lea', _console, _app),
              platform: 'switch',
              consent: 'Zk3vQ0s1T9bXhR7mWc2LpA',
              received: 0,
              device: 'console',
              deviceId: 'd_1',
              uses: words(e['uses']),
              sections: const [],
              refused: words(e['refused']),
              stopped: words(e['stopped']),
              size: 0,
            ),
        ];
        final required = words(c['required']);
        final name = '${c['name']}';
        expect(meetsRequired(required, entries), c['meets'], reason: name);
        final from = c['held_from'];
        expect(
          heldToRequired(
            required,
            entries,
            when(c['paired']),
            when(c['now']),
            heldFrom: from == null ? null : when(from),
            account: c['account']! as bool,
          ),
          c['held'],
          reason: name,
        );
      }
    });

    // L-5.2-19, L-5.2-20, L-5.2-21
    test('what a client shows while it polls', () {
      final all = cases('polls');
      expect(all, hasLength(greaterThanOrEqualTo(10)));
      for (final c in all) {
        final shown = pairingState(
          c['status']! as int,
          c['body'],
          c['counted'] as int?,
        );
        expect(shown.state, c['state'], reason: '${c['name']}');
        expect(shown.left, c['left'], reason: '${c['name']}');
        expect(pairingStates, contains(shown.state));
      }
    });
  });

  test('asks is read without trust', () {
    for (final bad in <Object?>[
      null,
      'telemetry',
      const [1, 2],
      const {'telemetry': 'all'},
      const {
        'telemetry': {'required': 'view', 'sections': 7},
      },
      const {
        'telemetry': {'required': <Object?>[], 'proposed': null},
        'later': 3,
      },
    ]) {
      final read = readAsks(bad);
      expect(read.required, isEmpty, reason: '$bad');
      expect(read.proposed, isEmpty, reason: '$bad');
      expect(read.older, isFalse, reason: '$bad');
    }
    // A required choice that the lists do not offer is one this version cannot
    // show: it is not asked, and what is not a word is skipped
    final read = readAsks(const {
      'telemetry': {
        'sections': ['system', 7],
        'uses': ['view'],
        'required': ['view', 'play', 3],
        'proposed': ['system', 'view'],
      },
    });
    expect(read.required, ['view']);
    expect(read.proposed, ['system']);
    expect(read.older, isFalse);
  });

  group('a client and what the server requires', () {
    // L-5.10-72: only what is required and was accepted, and nothing where
    // nothing is required
    test('agreed goes to a server that requires, and to no other', () async {
      final (client, script) = clientOf(asks: asked);
      final plan = pairingPlanOf(
        await client.handshake(),
        const ['system', 'play'],
        const ['system', 'view', 'play'],
      );
      expect(plan.pair, isTrue);
      await client.pair('Console', ['library'], agreed: plan.agreed);
      expect(sent(script)['agreed'], ['system', 'view']);

      // More than is required was accepted: the rest is not sent
      final (more, moreScript) = clientOf(asks: asked);
      await more.pair(
        'Console',
        ['library'],
        agreed: ['history', 'view', 'system', 'statistics'],
      );
      expect(sent(moreScript)['agreed'], ['system', 'view']);

      // The app does not read the section: the use alone
      final (unread, unreadScript) = clientOf(asks: asked);
      await unread.pair('Console', ['library'], agreed: ['view']);
      expect(sent(unreadScript)['agreed'], ['view']);

      for (final nothing in <Object?>[
        null,
        const {
          'telemetry': {
            'sections': _sections,
            'uses': _uses,
            'required': <String>[],
            'proposed': ['play'],
          },
        },
      ]) {
        final (other, otherScript) = clientOf(asks: nothing);
        await other.pair('Console', ['library'], agreed: ['system', 'view']);
        expect(sent(otherScript).containsKey('agreed'), isFalse);
      }
    });

    // L-5.10-70, L-5.10-71: refused, or required by a version this one does
    // not know
    test('no code is asked for, and nothing is sent', () async {
      for (final (asks, agreed, why) in <(Object?, List<String>?, String)>[
        (asked, null, 'refused'),
        (asked, const <String>[], 'refused'),
        (asked, const ['system'], 'refused'),
        (
          const {
            'telemetry': {
              'sections': _sections,
              'uses': _uses,
              'required': ['view', 'heartbeat'],
              'proposed': <String>[],
            },
          },
          const ['view', 'heartbeat'],
          'older',
        ),
        (
          const {
            'telemetry': {
              'sections': _sections,
              'uses': _uses,
              'required': <String>[],
              'proposed': <String>[],
            },
            'saves': {
              'required': ['keep'],
            },
          },
          const ['keep'],
          'older',
        ),
      ]) {
        final (client, script) = clientOf(asks: asks);
        await expectLater(
          client.pair('Console', ['library'], agreed: agreed),
          throwsA(isA<NotAgreedException>().having((e) => e.why, 'why', why)),
        );
        expect(script.paths, ['/.well-known/lantern'], reason: '$agreed');
      }
    });

    // L-5.10-73, L-5.10-75: `403` `agreement_required` with `asks`, at the
    // pairing and on any route after
    test("the server's refusal says what it asks", () async {
      final (client, _) = clientOf(
        pairing: () => refusal(403, 'agreement_required', {'asks': asked}),
      );
      await expectLater(
        client.pair('Console', ['library']),
        throwsA(
          isA<ProblemException>()
              .having((e) => e.kind, 'kind', ProblemKind.agreementRequired)
              .having((e) => e.code, 'code', 'agreement_required')
              .having((e) => readAsks(e.asks).required, 'required', [
                'system',
                'view',
              ]),
        ),
      );
      final held = Scripted(
        (request, _) => Uri.parse(request.url).path == '/.well-known/lantern'
            ? document(hello({'asks': asked}))
            : refusal(403, 'agreement_required', {'asks': asked}),
      );
      final paired = Client(shelf, held, options())..setToken('et_token', null);
      await expectLater(
        paired.apps(),
        throwsA(
          isA<ProblemException>()
              .having((e) => e.kind, 'kind', ProblemKind.agreementRequired)
              .having((e) => e.asks?.telemetry?.proposed, 'proposed', [
                'play',
                'statistics',
              ]),
        ),
      );
      // Another 403 has none
      expect(problemError(403, utf8.encode('{}')).asks, isNull);
    });
  });

  group('a client while a device pairs', () {
    // L-5.2-19, L-5.2-21: the server's `expires` at each 202 that has one, the
    // device's own count between
    test('the state and the time left while it waits', () async {
      var now = 1000.0;
      final (client, _) = clientOf(
        at: () => now,
        polls: [
          waiting(),
          waiting({'schema': 1, 'state': 'waiting', 'expires': 412}),
          waiting({'schema': 1, 'state': 'seen', 'expires': 300}),
          waiting({'schema': 1, 'state': 'checked', 'expires': 9000}),
          document(example('pairing-token')),
        ],
      );
      final pairing = await client.pair('Console', ['library']);
      expect(pairing.progress(now), const PairingProgress('waiting', 600));
      now += 13;
      // An older server: no body, the device counts alone
      expect(await client.pollPairing(pairing), isNull);
      expect(pairing.progress(now), const PairingProgress('waiting', 587));
      now += 5;
      expect(await client.pollPairing(pairing), isNull);
      expect(pairing.progress(now), const PairingProgress('waiting', 412));
      expect(pairing.deadline, now + 412);
      now += 2.5;
      expect(pairing.progress(now), const PairingProgress('waiting', 410));
      now += 2.5;
      expect(await client.pollPairing(pairing), isNull);
      expect(pairing.progress(now), const PairingProgress('seen', 300));
      expect(pairing.progress(now).over, isFalse);
      now += 5;
      // A state of a later version is waiting; a time that cannot be is not
      // read
      expect(await client.pollPairing(pairing), isNull);
      expect(pairing.state, 'waiting');
      expect(pairing.progress(now), const PairingProgress('waiting', 295));
      now += 5;
      expect(await client.pollPairing(pairing), isNotNull);
      expect(pairing.progress(now), const PairingProgress('paired'));
      expect(pairing.progress(now).over, isTrue);
    });

    // L-5.2-20: `refused` or `expired` when the server says so
    test('the end says which it was', () async {
      for (final (more, state) in <(Map<String, Object?>, String)>[
        (const {'pairing': 'refused'}, 'refused'),
        (const {'pairing': 'expired'}, 'expired'),
        (const {}, 'ended'),
        (const {'pairing': 'approved'}, 'ended'),
        (const {'pairing': 7}, 'ended'),
      ]) {
        final (client, _) = clientOf(polls: [refusal(410, 'gone', more)]);
        final pairing = await client.pair('Console', ['library']);
        await expectLater(
          client.pollPairing(pairing),
          throwsA(
            isA<ProblemException>().having(
              (e) => e.kind,
              'kind',
              ProblemKind.gone,
            ),
          ),
        );
        expect(pairing.progress(1793345400), PairingProgress(state));
        expect(pairing.progress(1793345400).over, isTrue);
      }
      // What is not a 410 ends nothing
      final (client, _) = clientOf(polls: [problemAnswer(429, 'slow_down')]);
      final pairing = await client.pair('Console', ['library']);
      await expectLater(
        client.pollPairing(pairing),
        throwsA(isA<ProblemException>()),
      );
      expect(pairing.state, 'waiting');
    });

    // L-5.2-21: counted from the last `expires` read
    test("the code expires by the device's own count", () async {
      var now = 5000.0;
      final (client, _) = clientOf(
        at: () => now,
        polls: [
          waiting({'schema': 1, 'state': 'seen', 'expires': 30}),
        ],
      );
      final pairing = await client.pair('Console', ['library']);
      await client.pollPairing(pairing);
      now += 29.2;
      expect(pairing.expired(now), isFalse);
      expect(pairing.progress(now), const PairingProgress('seen', 1));
      now += 0.8;
      expect(pairing.expired(now), isTrue);
      expect(pairing.left(now), 0);
      expect(pairing.progress(now), const PairingProgress('expired'));
      // The server's 0 is the end too
      expect(
        pairingState(202, {'state': 'seen', 'expires': 0}).state,
        'expired',
      );
    });
  });

  group('a server and what its owner asks for', () {
    // L-5.10-67: no `asks` by default, and a pairing as before
    test('nothing is proposed nor required until the owner says so', () async {
      final s = await Shelf.start(telemetry: MemoryTelemetry());
      expect(const TelemetrySettings().required, isEmpty);
      expect(const TelemetrySettings().proposed, isEmpty);
      expect(s.server.telemetry!.asks, isNull);
      final said = await wellKnown(s);
      expect(said.json.containsKey('asks'), isFalse);
      final code = await ask(s);
      expect(code.status, 200, reason: code.text);
      expect(await s.server.heldDevices(), isEmpty);
    });

    // L-4.2-19, L-5.10-65, L-5.10-66: before any token, with what an account
    // reads in `telemetry` and `limits`
    test('asks is the same for every caller', () async {
      final from = when('2027-03-01T00:00:00Z');
      final s = await requiring(
        TelemetrySettings(
          sections: _sections,
          uses: const ['history', 'view', 'statistics', 'rankings'],
          // In any order: `asks` gives the specification's
          required: const ['view', 'system'],
          proposed: const ['statistics', 'play'],
          historyDays: 90,
          rankingsAccounts: 3,
          heldFrom: from,
        ),
      );
      final nobody = (await wellKnown(s)).json;
      final lea = (await wellKnown(s, 'lea')).json;
      final asks = map(nobody['asks']);
      expect(asks, lea['asks']);
      expect(asks, {
        'telemetry': {
          'sections': _sections,
          'uses': ['view', 'statistics', 'rankings', 'history'],
          'required': ['system', 'view'],
          'proposed': ['play', 'statistics'],
          'history_days': 90,
          'rankings_accounts': 3,
          'held_from': '2027-03-01T00:00:00Z',
        },
      });
      // What a token alone reads stays its own (L-5.10-1)
      expect(nobody.containsKey('telemetry'), isFalse);
      final mine = map(lea['telemetry']);
      final limits = map(lea['limits']);
      final telemetry = map(asks['telemetry']);
      expect(telemetry['sections'], mine['sections']);
      expect(telemetry['uses'], mine['uses']);
      expect(telemetry['history_days'], limits['telemetry_history_days']);
      expect(telemetry['rankings_accounts'], limits['rankings_accounts']);

      // Absent as they are in `limits`: a history without a limit, no rankings
      await s.server.telemetry!.setSettings(
        const TelemetrySettings(
          sections: _sections,
          uses: _uses,
          proposed: ['history'],
          historyDays: null,
        ),
      );
      final later = (await wellKnown(s)).json;
      expect(later['asks'], {
        'telemetry': {
          'sections': _sections,
          'uses': _uses,
          'required': <String>[],
          'proposed': ['history'],
        },
      });
    });

    // L-5.10-68: one of view, statistics, messages and rankings at least
    test('choices that do not stand', () async {
      for (final bad in const [
        TelemetrySettings(uses: _uses, required: ['system']),
        TelemetrySettings(uses: _uses, required: ['history', 'system']),
        TelemetrySettings(uses: _uses, required: ['view', 'messages']),
        TelemetrySettings(uses: _uses, proposed: ['rankings']),
        TelemetrySettings(
          sections: ['system'],
          uses: _uses,
          required: ['view', 'play'],
        ),
        TelemetrySettings(uses: _uses, required: ['view'], proposed: ['view']),
        TelemetrySettings(required: ['view']),
        TelemetrySettings(uses: _uses, required: ['view'], heldFrom: -1),
      ]) {
        expect(bad.problem, isNotNull, reason: '${bad.required}');
        expect(
          () => TelemetryRecords(
            MemoryTelemetry(),
            devices: ([_]) async => const {},
            exists: (_) async => true,
            clock: () => 0,
            settings: bad,
          ),
          throwsA(isA<DocumentException>()),
        );
      }
      expect(
        () => telemetryAsked(const ['system'], const [], _sections, _uses),
        throwsA(isA<DocumentException>()),
      );
      final (required, proposed) = telemetryAsked(
        const ['view', 'system'],
        const ['play'],
        _sections,
        _uses,
      );
      expect(required, ['system', 'view']);
      expect(proposed, ['play']);
      // Nothing changes when the new settings do not stand
      final s = await requiring();
      await expectLater(
        Future.sync(
          () => s.server.telemetry!.setSettings(
            const TelemetrySettings(uses: _uses, required: ['system']),
          ),
        ),
        throwsA(isA<DocumentException>()),
      );
      expect(s.server.telemetry!.settings.required, ['system', 'view']);
    });

    // L-5.10-73, L-5.10-74: `403` `agreement_required` with `asks` and no
    // code, an invitation's too, and not spent; never for a section
    test('a pairing without what is required', () async {
      final s = await requiring(
        const TelemetrySettings(
          sections: _sections,
          uses: _uses,
          required: ['system', 'view', 'history'],
        ),
      );
      final asks = (await wellKnown(s)).json['asks'];
      for (final lacking in <Map<String, Object?>>[
        const {}, // as an older client sends
        const {'agreed': <String>[]},
        const {
          'agreed': ['system', 'view'],
        },
        const {
          'agreed': ['system', 'history'],
        },
      ]) {
        final refused = await ask(s, lacking);
        expect(refused.status, 403, reason: refused.text);
        expect(refused.json['code'], 'agreement_required');
        expect(refused.json['asks'], asks);
        expect(refused.json['detail'], contains('update it'));
        expect(refused.json.containsKey('poll'), isFalse);
      }
      expect(s.server.pairings(), isEmpty);
      for (final malformed in <Object?>[
        'view',
        const [1],
        const ['view', 'view'],
        const ['View'],
        const {'view': true},
      ]) {
        final bad = await ask(s, {'agreed': malformed});
        expect(bad.status, 400, reason: '$malformed');
      }
      // An invitation's too, which is not spent
      final made = await s.call('ada', 'POST', '/admin/invitations', {
        'schema': 1,
        'user': 'lea',
        'scopes': ['library', 'account'],
        'expires': rfc(s.now + 3600),
        'devices': 1,
      });
      expect(made.status, 201, reason: made.text);
      final invitation = made.json['code'];
      final spent = await ask(s, {'invitation': invitation});
      expect(spent.status, 403, reason: spent.text);
      expect(spent.json['asks'], asks);
      final invited = await ask(s, {
        'invitation': invitation,
        'agreed': ['view', 'history'],
      });
      expect(invited.status, 200, reason: invited.text);
      expect((await poll(s, invited)).status, 200);

      // Without the section, which the app may not read; and more than is
      // required, which is not kept
      final code = await ask(s, {
        'agreed': ['view', 'history', 'statistics', 'later_choice'],
      });
      expect(code.status, 200, reason: code.text);
      final pending = s.server.pairings().single;
      expect(pending.agreed, ['view', 'history']);
      expect(pending.seen, isFalse);
      // Whoever approves sees it: the administration, and the server's page
      final listed = await s.call('ada', 'GET', '/admin/pairings');
      expect(map(items(listed).single)['agreed'], ['view', 'history']);
      final page = await raw(
        s.running,
        'GET',
        '/pair?code=${code.json['code']}',
      );
      expect(page.text, contains('Agreed to share'));
      expect(page.text, contains('view, history'));
      expect(page.text, contains('10 min 00 s'));
      // Nobody signed in saw it
      expect(s.server.pairings().single.seen, isFalse);
    });

    // L-5.10-75, L-5.10-76: `403` everywhere but on the handshake, the
    // account's routes and telemetry, and as before once it meets it again
    test('a device is held to what is required', () async {
      final s = await requiring();
      Future<int> status(String path, [String method = 'GET']) async =>
          (await s.call('lea', method, path)).status;
      expect(await status('/apps'), 200);
      s.now += 86400;
      final refused = await s.call('lea', 'GET', '/apps');
      expect(refused.status, 403, reason: refused.text);
      expect(refused.json['code'], 'agreement_required');
      expect(refused.json['asks'], (await wellKnown(s, 'lea')).json['asks']);
      for (final path in ['/titles/$game', '/messages', '/saves']) {
        expect(await status(path), 403, reason: path);
      }
      // Its user still sees what the server has, agrees again, or signs out
      for (final path in ['/account', '/account/devices', '/telemetry']) {
        expect(await status(path), 200, reason: path);
      }
      expect(
        await s.server.held(
          const Caller(state: CallerState.active, scopes: []),
        ),
        isFalse,
      );
      expect([for (final d in await s.server.heldDevices()) d.id]..sort(), [
        'd_lea',
        'd_noa',
      ]);
      expect(
        [for (final d in await s.server.heldDevices(user: 'noa')) d.id],
        ['d_noa'],
      );

      // From the moment it meets it again
      expect((await tell(s, 'lea')).status, 201);
      expect(await status('/apps'), 200);
      expect([for (final d in await s.server.heldDevices()) d.id], ['d_noa']);
      // A required section refused, a required use no longer in effect
      expect((await tell(s, 'lea', refused: ['system'])).status, 200);
      expect(await status('/apps'), 403);
      expect((await tell(s, 'lea')).status, 200);
      expect(await status('/apps'), 200);
      expect((await tell(s, 'lea', uses: ['statistics'])).status, 200);
      expect(await status('/apps'), 403);
      // Holding erases nothing and revokes nothing
      expect(items(await s.call('lea', 'GET', '/telemetry')), hasLength(1));
      // Signing out stays possible
      expect(await status('/account/devices/current', 'DELETE'), 204);

      // Required no more: no one is held from that moment
      await s.server.telemetry!.setSettings(
        const TelemetrySettings(sections: _sections, uses: _uses),
      );
      expect((await s.call('noa', 'GET', '/apps')).status, 200);
      expect(await s.server.heldDevices(), isEmpty);
    });

    // L-5.10-77, L-5.10-82, L-5.10-83
    test('who is never held', () async {
      final s = await requiring();
      // Within a day of its pairing, without an entry
      s.now += 86399;
      expect((await s.call('lea', 'GET', '/apps')).status, 200);
      s.now += 1;
      expect((await s.call('lea', 'GET', '/apps')).status, 403);
      // A token without the scope `account` can send no entry
      expect((await s.call('ada', 'GET', '/apps')).status, 200);
      s.pair('lea', 'deck', scopes: ['library']);
      s.now += 10 * 86400;
      expect((await s.call('deck', 'GET', '/apps')).status, 200);
      // For a choice that the server only proposes
      expect((await tell(s, 'lea')).status, 201);
      expect((await s.call('lea', 'GET', '/apps')).status, 200);

      // Paired by `held_from`, before that time; one paired after is held
      final from = s.now + 7 * 86400;
      await s.server.telemetry!.setSettings(
        TelemetrySettings(
          sections: _sections,
          uses: _uses,
          required: const ['system', 'view', 'history'],
          heldFrom: from,
        ),
      );
      expect((await s.call('lea', 'GET', '/apps')).status, 200);
      s.now = from - 1;
      expect((await s.call('lea', 'GET', '/apps')).status, 200);
      s.now = from;
      expect((await s.call('lea', 'GET', '/apps')).status, 403);
      s
        ..now = from + 1
        ..pair('noa', 'late')
        ..now = from + 86400;
      expect((await s.call('late', 'GET', '/apps')).status, 200);
      s.now += 1;
      expect((await s.call('late', 'GET', '/apps')).status, 403);
    });

    // L-5.2-19: `waiting`, then `seen` once someone gave the code, and the
    // seconds left; nothing of who
    test('a poll says where the pairing stands', () async {
      final s = await requiring();
      final code = await ask(s, {
        'agreed': ['view'],
      });
      expect(code.status, 200, reason: code.text);
      final first = await poll(s, code);
      expect(first.status, 202);
      expect(first.headers['cache-control'], 'no-store');
      expect(first.json, {'schema': 1, 'state': 'waiting', 'expires': 600});
      final id = s.server.pairings().single.id;
      expect(s.server.pairingLeft(id), 600);
      s.now += 188;
      // Typing the code on the page, signed out, is not deciding
      await raw(s.running, 'GET', '/pair?code=${code.json['code']}');
      expect((await poll(s, code)).json, {
        'schema': 1,
        'state': 'waiting',
        'expires': 412,
      });
      expect(s.server.sawPairing(id), isTrue);
      expect(s.server.sawPairing('pr_none'), isFalse);
      expect(s.server.pairings().single.seen, isTrue);
      s.now += 112;
      final seen = await poll(s, code);
      expect(seen.status, 202);
      expect(seen.json, {'schema': 1, 'state': 'seen', 'expires': 300});
      expect(s.server.pairingLeft(id), 300);
      expect(s.server.pairingLeft('pr_none'), isNull);
      await s.server.approvePairing(id, 'lea');
      s.now += 2;
      final token = await poll(s, code);
      expect(token.status, 200);
      expect(token.json.containsKey('state'), isFalse);
      expect(s.server.pairingLeft(id), isNull);
    });

    // L-5.2-20: `refused` or `expired` for as long as the server remembers,
    // then nothing
    test('a 410 says how the pairing ended', () async {
      final s = await requiring();
      Future<Raw> start() => ask(s, {
        'agreed': ['view'],
      });
      final refused = await start();
      expect(s.server.refusePairing(s.server.pairings().single.id), isTrue);
      for (var i = 0; i < 2; i++) {
        final gone = await poll(s, refused);
        expect(gone.status, 410, reason: gone.text);
        expect(gone.json['pairing'], 'refused');
        s.now += 300;
      }
      s.now += 1;
      final forgotten = await poll(s, refused);
      expect(forgotten.status, 410);
      expect(forgotten.json.containsKey('pairing'), isFalse);

      final expired = await start();
      s.now += 600;
      for (var i = 0; i < 2; i++) {
        final gone = await poll(s, expired);
        expect(gone.status, 410, reason: gone.text);
        expect(gone.json['pairing'], 'expired');
        s.now += 299;
      }
      s.now += 2;
      expect((await poll(s, expired)).json.containsKey('pairing'), isFalse);

      // One that was collected, or that the server does not know, has none
      final collected = await start();
      await s.server.approvePairing(s.server.pairings().single.id, 'lea');
      expect((await poll(s, collected)).status, 200);
      final again = await poll(s, collected);
      expect(again.status, 410);
      expect(again.json.containsKey('pairing'), isFalse);
      final unknown = await raw(s.running, 'GET', '$api/pairing/p_unknown');
      expect(unknown.status, 410);
      expect(unknown.json.containsKey('pairing'), isFalse);
      // A token never collected says nothing
      final kept = await start();
      await s.server.approvePairing(s.server.pairings().single.id, 'lea');
      s.now += 601;
      expect((await poll(s, kept)).json.containsKey('pairing'), isFalse);
    });

    // L-5.10-69 to L-5.10-73, L-5.2-19 to L-5.2-21, from end to end
    test('a client pairs with a server that requires', () async {
      final s = await requiring();
      final transport = IoTransport();
      addTearDown(() => transport.close(force: true));
      final client = Client(
        s.running.url,
        transport,
        const ClientOptions(platform: 'switch'),
      );
      double now() => DateTime.now().millisecondsSinceEpoch / 1000;
      const reads = ['system', 'play'];
      final first = pairingPlanOf(await client.handshake(), reads);
      expect(first.pair, isFalse);
      expect(first.screen!.toJson(), {
        'required': ['system', 'view'],
        'unread': <String>[],
        'proposed': ['play', 'statistics'],
        'optional': ['history'],
        'history_days': 365,
      });
      await expectLater(
        client.pair('Console', ['library', 'account']),
        throwsA(isA<NotAgreedException>()),
      );
      expect(s.server.pairings(), isEmpty);
      final plan = pairingPlanOf(await client.handshake(), reads, const [
        'system',
        'view',
        'play',
      ]);
      expect(plan.agreed, ['system', 'view']);
      final pairing = await client.pair('Console', [
        'library',
        'account',
      ], agreed: plan.agreed);
      final pending = s.server.pairings().single;
      expect(pending.agreed, ['system', 'view']);
      expect(await client.pollPairing(pairing), isNull);
      expect(pairing.progress(now()).state, 'waiting');
      expect(pairing.progress(now()).left, inInclusiveRange(598, 600));
      s.server.sawPairing(pending.id);
      s.now += 100;
      expect(await client.pollPairing(pairing), isNull);
      expect(pairing.progress(now()).state, 'seen');
      expect(pairing.progress(now()).left, inInclusiveRange(498, 500));
      s.server.refusePairing(pending.id);
      s.now += 2;
      await expectLater(
        client.pollPairing(pairing),
        throwsA(isA<ProblemException>()),
      );
      expect(pairing.progress(now()), const PairingProgress('refused'));

      // A new code, approved this time; the device is paired, and not held
      final next = await client.pair('Console', [
        'library',
        'account',
      ], agreed: plan.agreed);
      await s.server.approvePairing(s.server.pairings().single.id, 'lea');
      expect(await client.pollPairing(next), isNotNull);
      expect(next.progress(now()), const PairingProgress('paired'));
      expect((await client.apps()).items, isNotEmpty);
      // A day later, without an entry: held, and the client reads what is asked
      s.now += 86400;
      await expectLater(
        client.apps(),
        throwsA(
          isA<ProblemException>()
              .having((e) => e.kind, 'kind', ProblemKind.agreementRequired)
              .having((e) => readAsks(e.asks).required, 'required', [
                'system',
                'view',
              ]),
        ),
      );
      expect((await client.handshake()).asks, isNotNull);
    });
  });
}
