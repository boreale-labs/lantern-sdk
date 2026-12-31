// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The services a server requires and proposes (SPEC.md § 5.12) and saves
// closed to new ones (§ 9.1): the vectors, the client before it asks for a code
// and before it sends a save, and the server.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';
import 'support/served.dart';
import 'support/shelf.dart' show api, items, map;

const String _title = '0100000000010000';

const Map<String, Object?> _asks = {
  'services': {
    'required': ['app_backups'],
    'proposed': ['saves'],
  },
};

List<Map<String, Object?>> _cases(String name) {
  final file = File('../spec/vectors/asks.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  final all = map(jsonDecode(file.readAsStringSync()));
  return [for (final c in all[name]! as List<Object?>) map(c)];
}

List<String> _words(Object? v) => (v! as List<Object?>).cast<String>();

/// A client over a server that says [asks] and [limits] in its handshake, and
/// gives a code to whoever asks.
(Client, Scripted) _clientOf({
  Object? asks,
  Map<String, Object?> limits = const {},
}) {
  final script = Scripted((request, _) {
    final path = Uri.parse(request.url).path;
    if (path == '/.well-known/lantern') {
      return document(
        hello({
          'asks': ?asks,
          'features': {'library': 1, 'pairing': 1, 'saves': 1},
          'limits': {...map(example('handshake')['limits']), ...limits},
        }),
      );
    }
    if (path == '/api/lantern/v1/pairing') {
      return document(example('pairing-code'));
    }
    return problemAnswer(404, 'not_found');
  });
  final client = Client(
    'https://shelf.example.org/',
    script,
    ClientOptions(platform: 'switch', clock: () => 1793345400),
  );
  return (client, script);
}

Map<String, Object?> _sent(Scripted script) => map(
  jsonDecode(
    utf8.decode(script.sent.lastWhere((r) => r.method == 'POST').body),
  ),
);

Future<Running> _serve({Map<String, ServiceLevel> services = const {}}) async {
  final running = await start(pairs: true, backups: true);
  addTearDown(running.stop);
  running.server.services = services;
  return running;
}

/// A token of [account], with [scopes].
String _issue(Running r, String account, List<String> scopes) {
  r.tokens.insert(
    tokenHash('tok_$account'),
    TokenRecord(
      id: 'd_$account',
      account: account,
      device: 'Deck',
      scopes: scopes,
      created: 1800000000,
    ),
  );
  return 'tok_$account';
}

Future<Raw> _pair(Running r, [Map<String, Object?> more = const {}]) => raw(
  r,
  'POST',
  '$api/pairing',
  json: {
    'schema': 1,
    'device': 'Deck',
    'scopes': ['library', 'saves'],
    ...more,
  },
);

Future<Map<String, Object?>> _hello(Running r, [String? token]) async =>
    (await raw(
      r,
      'GET',
      '/.well-known/lantern',
      headers: {'Authorization': ?(token == null ? null : 'Bearer $token')},
    )).json;

void main() {
  // L-5.12-6 to L-5.12-8, L-5.12-13
  test('what a client does of the services before it asks for a code', () {
    final all = _cases('services');
    expect(all, hasLength(greaterThanOrEqualTo(9)));
    for (final c in all) {
      final answer = c['answer'];
      for (final asks in [
        c['asks'],
        if (c['asks'] != null) Asks.fromJson(c['asks']),
      ]) {
        final plan = servicesPlan(
          asks,
          _words(c['offers']),
          answer == null ? null : _words(answer),
        );
        final name = '${c['name']}';
        expect(plan.screen?.toJson(), c['screen'], reason: name);
        expect(plan.pair, c['pair'], reason: name);
        expect(plan.agreedServices, c['agreed_services'], reason: name);
        expect(plan.why, c['why'], reason: name);
      }
    }
  });

  // L-5.10-71 is for what a client does not know: `services` it reads
  test('services are not a member of a later version', () {
    final said = readAsks(_asks);
    expect(
      [said.older, said.required, said.proposed],
      [false, <String>[], <String>[]],
    );
    expect(pairingPlan(_asks, const ['system']).pair, isTrue);
    for (final bad in const [
      {'services': 'all of them'},
      {
        'services': {'required': 'saves'},
      },
    ]) {
      expect(servicesPlan(bad, const ['saves']).pair, isTrue);
    }
  });

  group('the client', () {
    // L-5.12-8
    test(
      'sends the required services of the scopes it asks, and no other',
      () async {
        var (client, script) = _clientOf(asks: _asks);
        await client.pair(
          "Lea's Switch",
          ['library', 'app_backups', 'saves'],
          agreedServices: ['saves', 'app_backups'],
        );
        expect(_sent(script)['agreed_services'], ['app_backups']);
        await client.pair(
          "Lea's Switch",
          ['library', 'saves'],
          agreedServices: ['saves'],
        );
        expect(_sent(script), isNot(contains('agreed_services')));
        for (final asks in [
          null,
          {
            'services': {
              'required': <String>[],
              'proposed': ['saves'],
            },
          },
        ]) {
          (client, script) = _clientOf(asks: asks);
          await client.pair(
            "Lea's Switch",
            ['library', 'saves'],
            agreedServices: ['saves'],
          );
          expect(_sent(script), isNot(contains('agreed_services')));
        }
      },
    );

    // L-5.12-7, L-5.12-13
    test('asks for no code without a required service', () async {
      const later = {
        'services': {
          'required': ['wishes'],
          'proposed': <String>[],
        },
      };
      for (final (asks, agreed, why) in const [
        (_asks, null, 'refused'),
        (_asks, ['saves'], 'refused'),
        (later, ['wishes'], 'older'),
      ]) {
        final (client, script) = _clientOf(asks: asks);
        await expectLater(
          client.pair("Lea's Switch", [
            'library',
            'app_backups',
          ], agreedServices: agreed),
          throwsA(isA<NotAgreedException>().having((e) => e.why, 'why', why)),
        );
        expect(script.sent.where((r) => r.method != 'GET'), isEmpty);
      }
    });

    // L-9.1-5
    test('sends no save to a server closed to new ones', () async {
      final (client, script) = _clientOf(limits: {'saves_new': false});
      final archive = Uint8List.fromList([80, 75, 5, 6, ...List.filled(18, 0)]);
      expect(await client.savesOpen(), isFalse);
      for (final send in [
        () => client.saveUpload(_title, archive),
        () => client.uploadStart(_title, archive),
        () => client.saveUploadResumable(_title, archive),
      ]) {
        await expectLater(send(), throwsA(isA<DocumentException>()));
      }
      expect(script.sent.where((r) => r.method != 'GET'), isEmpty);
      final (open, _) = _clientOf();
      expect(await open.savesOpen(), isTrue);
    });
  });

  group('the server', () {
    // L-4.2-19, L-5.12-1
    test('says in asks the services offered and open', () async {
      final r = await _serve();
      final server = r.server;
      expect(await _hello(r), isNot(contains('asks')));
      expect(server.services, isEmpty);
      server.services = {
        'app_backups': ServiceLevel.required,
        'saves': ServiceLevel.proposed,
      };
      expect((await _hello(r))['asks'], _asks);
      server.appBackupsMode = AppBackupsMode.closed;
      server.savesNew = false;
      expect(await _hello(r), isNot(contains('asks')));
      server.services = {'saves': ServiceLevel.optional};
      expect(server.services, isEmpty);
    });

    test('refuses a level that does not stand', () async {
      final r = await _serve();
      for (final bad in ['telemetry', 'messages', 'wishes']) {
        expect(
          () => r.server.services = {bad: ServiceLevel.optional},
          throwsA(isA<DocumentException>()),
        );
      }
      final without = await start(pairs: true);
      addTearDown(without.stop);
      for (final name in requirableServices) {
        expect(
          () => without.server.services = {name: ServiceLevel.required},
          throwsA(isA<DocumentException>()),
        );
      }
    });

    // L-5.12-9
    test('what a pairing request lacks of the services', () async {
      final all = _cases('service_requests');
      expect(all, hasLength(greaterThanOrEqualTo(5)));
      for (final c in all) {
        final required = _words(c['required']);
        final r = await _serve(
          services: {for (final s in required) s: ServiceLevel.required},
        );
        final agreed = c['agreed_services'];
        final got = await _pair(r, {
          'scopes': c['scopes'],
          'agreed_services': ?agreed,
        });
        final name = '${c['name']}';
        expect(got.status, c['status'], reason: name);
        if (_words(c['lacks']).isNotEmpty) {
          expect(got.json['code'], 'agreement_required', reason: name);
          expect(got.json['asks'], (await _hello(r))['asks'], reason: name);
          expect(r.server.pairings(), isEmpty, reason: name);
        } else {
          expect(r.server.pairings().single.agreedServices, [
            for (final s in required)
              if (agreed != null && _words(agreed).contains(s)) s,
          ], reason: name);
        }
      }
    });

    test('refuses agreed_services that is no list of services', () async {
      final r = await _serve();
      for (final bad in <Object?>[
        'saves',
        ['saves', 'saves'],
        ['Saves'],
        null,
      ]) {
        expect((await _pair(r, {'agreed_services': bad})).status, 400);
      }
    });

    // L-5.12-9
    test('spends no invitation, and says what was agreed', () async {
      final r = await _serve(services: {'saves': ServiceLevel.required});
      final admin = _issue(r, 'mila', ['library', 'admin', 'saves']);
      final made = await raw(
        r,
        'POST',
        '$api/admin/invitations',
        headers: {'Authorization': 'Bearer $admin'},
        json: {
          'schema': 1,
          'user': 'mila',
          'scopes': ['library', 'saves'],
          'devices': 1,
          'expires':
              '${DateTime.now().toUtc().add(const Duration(days: 1)).toIso8601String().split('.').first}Z',
        },
      );
      expect(made.status, 201, reason: made.text);
      final invitation = {'invitation': made.json['code']};
      expect((await _pair(r, invitation)).status, 403);
      expect(r.accounts.invitations().single.used, 0);
      final paired = await _pair(r, {
        ...invitation,
        'agreed_services': ['saves'],
      });
      expect(paired.status, 200, reason: paired.text);
      expect(r.accounts.invitations().single.used, 1);

      final waiting = await _serve(services: {'saves': ServiceLevel.required});
      final token = _issue(waiting, 'mila', ['library', 'admin']);
      expect(
        (await _pair(waiting, {
          'agreed_services': ['saves'],
        })).status,
        200,
      );
      final listed = await raw(
        waiting,
        'GET',
        '$api/admin/pairings',
        headers: {'Authorization': 'Bearer $token'},
      );
      expect(items(listed).single['agreed_services'], ['saves']);
    });

    // L-5.12-10
    test('never holds a paired device for a service', () async {
      final r = await _serve(services: {'saves': ServiceLevel.required});
      final token = _issue(r, 'mila', ['library', 'saves']);
      final got = await raw(
        r,
        'GET',
        '$api/saves',
        headers: {'Authorization': 'Bearer $token'},
      );
      expect(got.status, 200, reason: got.text);
    });

    // L-9.1-4
    test('takes no new save once closed, and keeps those there are', () async {
      final r = await _serve(services: {'saves': ServiceLevel.proposed});
      final token = _issue(r, 'mila', ['library', 'saves']);
      r.server.savesNew = false;
      final hello = await _hello(r, token);
      expect(map(hello['limits'])['saves_new'], isFalse);
      expect(map(hello['features']), contains('saves'));
      final archive = Uint8List.fromList([80, 75, 5, 6, ...List.filled(18, 0)]);
      for (final (path, type, body) in [
        ('/saves/$_title', 'application/zip', archive),
        (
          '/saves/$_title/uploads',
          'application/json',
          utf8.encode(jsonEncode({'schema': 1, 'size': 1, 'sha256': '0' * 64})),
        ),
      ]) {
        final got = await raw(
          r,
          'POST',
          '$api$path',
          headers: {
            'Authorization': 'Bearer $token',
            'Content-Type': type,
            'Lantern-Platform': 'switch',
            'Content-Digest': contentDigest(body),
          },
          body: body,
        );
        expect(got.status, 403, reason: got.text);
        expect(got.json['code'], 'forbidden');
      }
      final listed = await raw(
        r,
        'GET',
        '$api/saves',
        headers: {'Authorization': 'Bearer $token'},
      );
      expect(listed.status, 200);
      r.server.savesNew = true;
      expect(
        map((await _hello(r, token))['limits']),
        isNot(contains('saves_new')),
      );
    });
  });
}
