// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Requirements of the specification that need more than one route to be seen:
// each test names the ones it holds the server to. The C# library has the same
// ones (ServerRequirementsTests.cs).

import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'server_families_test.dart' show list, map, tokenOf;
import 'support/served.dart';

const String api = '$demoBase/v1';
const String wanted = '0100999900000000'; // a title the library does not have

Map<String, String> auth(String token) => {'Authorization': 'Bearer $token'};

void main() {
  late Running running;
  late String admin;
  var now = 1800000000;

  setUp(() async {
    now = 1800000000;
    running = await start(
      pairs: true,
      backups: true,
      sync: true,
      clock: () => now,
      tune: (a) => a
        ..pairInterval = 5
        ..pairRate = (100, 60)
        ..pairAttempts = (100, 600),
    );
    admin = tokenOf(running, 'phone', ['library', 'admin']);
  });
  tearDown(() => running.stop());

  Future<Raw> call(String method, String path, String token, [Object? json]) =>
      raw(
        running,
        method,
        '$api$path',
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
        json: json,
      );

  Future<Raw> pair(List<String> scopes, [String? invitation]) => raw(
    running,
    'POST',
    '$api/pairing',
    json: {
      'schema': 1,
      'device': 'Guest',
      'scopes': scopes,
      'invitation': ?invitation,
    },
  );

  /// A device of [account], which it adds, with every scope a console asks.
  String deviceOf(String account, String id) {
    const scopes = ['library', 'saves', 'requests', 'sync.read', 'sync.write'];
    running.accounts.insert(AccountInfo(account, scopes));
    running.tokens.insert(
      tokenHash('tok_$id'),
      TokenRecord(
        id: 'd_$id',
        account: account,
        device: id,
        scopes: scopes,
        created: 0,
      ),
    );
    return 'tok_$id';
  }

  Future<String> invite(String user, {int devices = 2}) async {
    final expires = DateTime.fromMillisecondsSinceEpoch(
      (now + 3600) * 1000,
      isUtc: true,
    ).toIso8601String().replaceFirst('.000Z', 'Z');
    final made = await call('POST', '/admin/invitations', admin, {
      'schema': 1,
      'user': user,
      'scopes': ['library'],
      'expires': expires,
      'devices': devices,
    });
    expect(made.status, 201, reason: made.text);
    return made.json['code']! as String;
  }

  // L-5.2-15
  test('a poll refused does not push the next one back', () async {
    final started = await pair(['library']);
    final poll = started.json['poll']! as String;
    expect((await raw(running, 'GET', poll)).status, 202);
    final refused = await raw(running, 'GET', poll);
    expect(refused.status, 429);
    final wait = int.parse(refused.headers['retry-after']!);
    expect(wait, greaterThan(1));
    // a poll a second: each refusal counts down to the same moment
    for (var left = wait - 1; left > 0; left--) {
      now += 1;
      final again = await raw(running, 'GET', poll);
      expect(again.status, 429);
      expect(again.headers['retry-after'], '$left');
    }
    now += 1;
    expect((await raw(running, 'GET', poll)).status, 202);
  });

  // L-5.5-2
  test('an invitation redeemed by many at once stops at its count', () async {
    final code = await invite('mila', devices: 3);
    final answers = await Future.wait([
      for (var i = 0; i < 12; i++) pair(['library'], code),
    ]);
    final statuses = [for (final a in answers) a.status];
    expect(statuses.where((s) => s == 200), hasLength(3));
    expect(statuses.where((s) => s == 410), hasLength(9));
  });

  // L-5.7-4
  test('an approval grants no more than was asked and is held', () async {
    running.accounts.insert(const AccountInfo('lea', ['library']));
    Future<(String, String)> ask() async {
      final started = await pair(['library', 'saves']);
      final waiting = await call('GET', '/admin/pairings', admin);
      final id = map(list(waiting.json['items']).single)['id']! as String;
      return (started.json['poll']! as String, id);
    }

    Future<Raw> approve(String id, Map<String, Object?> more) => call(
      'POST',
      '/admin/pairings/$id',
      admin,
      {'schema': 1, 'decision': 'approve', ...more},
    );

    // `cheats.write` is mila's to give, but was not asked for
    final (first, one) = await ask();
    final more = await approve(one, {
      'user': 'mila',
      'scopes': ['library', 'cheats.write'],
    });
    expect(more.status, 204, reason: more.text);
    expect((await raw(running, 'GET', first)).json['scopes'], ['library']);

    // `saves` was asked for, but is not lea's to give
    final (second, two) = await ask();
    expect((await approve(two, {'user': 'lea'})).status, 204);
    expect((await raw(running, 'GET', second)).json['scopes'], ['library']);
  });

  // L-5.7-7
  test('an account deleted is gone whole, at once', () async {
    final token = deviceOf('lea', 'lea');
    final code = await invite('lea');
    expect(
      (await call('POST', '/requests', token, {
        'schema': 1,
        'title_id': wanted,
      })).status,
      201,
    );
    final sync = await call('GET', '/sync', token);
    final generation = sync.json['generation'];
    final written = await call('PATCH', '/sync/wishes', token, {
      'schema': 1,
      'generation': generation,
      'items': [
        {
          'key': 'switch/$wanted',
          'value': {'platform': 'switch', 'title_id': wanted},
          'updated': '2026-10-30T09:00:00.000Z',
        },
      ],
    });
    expect(written.status, 200, reason: written.text);

    expect(
      (await call('DELETE', '/admin/users/lea?confirm=lea', admin)).status,
      204,
    );
    expect((await call('GET', '/apps', token)).status, 401);
    expect((await pair(['library'], code)).status, 410);
    expect(
      (await call('PATCH', '/admin/users/lea', admin, {
        'schema': 1,
        'state': 'frozen',
      })).status,
      404,
    );

    // The next account of that name inherits nothing
    final next = deviceOf('lea', 'lea2');
    final fresh = await call('GET', '/sync/wishes', next);
    expect(list(fresh.json['items']), isEmpty);
    expect(
      (await call('GET', '/sync', next)).json['generation'],
      isNot(generation),
    );
    final requests = await call('GET', '/requests', next);
    expect(list(requests.json['requests']), isEmpty);
  });

  // L-11-2, L-11-3, L-11-5
  test('a request belongs to its account, and a refusal is final', () async {
    final mine = tokenOf(running, 'console', ['library', 'requests']);
    final theirs = deviceOf('lea', 'lea');
    final ask = {'schema': 1, 'title_id': wanted};
    final made = await call('POST', '/requests', mine, ask);
    expect(made.status, 201, reason: made.text);
    final id = made.json['id']! as String;
    expect((await call('DELETE', '/requests/$id', theirs)).status, 404);

    const reason = 'Only the games this household owns.';
    expect(
      (await call('POST', '/admin/requests/$id', admin, {
        'schema': 1,
        'decision': 'decline',
        'reason': reason,
      })).status,
      200,
    );
    final told = await call('GET', '/requests', mine);
    expect(map(list(told.json['requests']).single)['reason'], reason);

    // Asked again, the title is a new request; the first stays declined
    final again = await call('POST', '/requests', mine, ask);
    expect(again.status, 201);
    expect(again.json['id'], isNot(id));
    final both = await call('GET', '/requests', mine);
    expect(
      {
        for (final r in list(both.json['requests']))
          map(r)['id']: map(r)['status'],
      },
      {id: 'declined', again.json['id']: 'open'},
    );
    expect((await call('DELETE', '/requests/$id', mine)).status, 204);
  });

  // L-20.5-1
  test('sync data erased leaves no item, no deletion, no generation', () async {
    final token = tokenOf(running, 'console', ['sync.read', 'sync.write']);
    final before =
        (await call('GET', '/sync', token)).json['generation']! as String;
    for (final change in [
      {
        'value': {'platform': 'switch', 'title_id': wanted},
        'updated': '2026-10-30T09:00:00.000Z',
      },
      {'deleted': true, 'updated': '2026-10-30T10:00:00.000Z'},
    ]) {
      final written = await call('PATCH', '/sync/wishes', token, {
        'schema': 1,
        'generation': before,
        'items': [
          {'key': 'switch/$wanted', ...change},
        ],
      });
      expect(written.status, 200, reason: written.text);
    }
    final told = await call('GET', '/sync/wishes?since=0', token);
    expect(list(told.json['items']), hasLength(1));

    expect((await call('DELETE', '/sync/wishes', token)).status, 204);
    final after = await call('GET', '/sync/wishes?since=0', token);
    expect(after.status, 200, reason: after.text);
    expect(list(after.json['items']), isEmpty);
    expect(after.json['generation'], isNot(before));
  });
}
