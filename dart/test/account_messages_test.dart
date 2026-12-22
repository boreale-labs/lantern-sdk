// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// One's own account and its activity (SPEC.md § 5.8), and messages with the
// administrators (§ 5.9): the server as it answers, then the client over it and
// over a script.

import 'dart:async';
import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/scripted.dart' as scripted;
import 'support/scripted.dart' show Scripted, document, hello, shelf;
import 'support/served.dart';

const String api = '$demoBase/v1';
const String game = '0100AB1200010000';
const String absent = '0500ABCDEF120000';
const List<String> all = [
  'library',
  'saves',
  'requests',
  'account',
  'messages',
];

Map<String, Object?> map(Object? v) =>
    (v! as Map<Object?, Object?>).cast<String, Object?>();
List<Map<String, Object?>> items(Raw r) => [
  for (final i in r.json['items']! as List<Object?>) map(i),
];

/// A server with two accounts, `lea` and `noa`, each with a device, and an
/// administrator, `ada`.
final class Shelf {
  final Running running;
  final Map<String, String> ids = <String, String>{};
  int now = 1800000000;
  int _drawn = 0;

  Shelf._(this.running);

  static Future<Shelf> start({
    ActivityStore? activity,
    int activityDays = 30,
    MessageStore? messages,
    MessageLimits limits = const MessageLimits(),
    EventOptions? events,
  }) async {
    late Shelf shelf;
    final running = await _start(
      () => shelf.now,
      activity,
      activityDays,
      messages,
      limits,
      events,
    );
    shelf = Shelf._(running);
    addTearDown(running.stop);
    for (final (name, scopes) in [
      ('lea', all),
      ('noa', all),
      ('ada', const ['library', 'admin']),
    ]) {
      running.accounts.insert(AccountInfo(name, scopes, created: shelf.now));
      shelf.pair(name, name, scopes: scopes);
    }
    return shelf;
  }

  static Future<Running> _start(
    int Function() clock,
    ActivityStore? activity,
    int activityDays,
    MessageStore? messages,
    MessageLimits limits,
    EventOptions? events,
  ) {
    var ready = false;
    final started = startServer(
      () => ready ? clock() : 1800000000,
      activity,
      activityDays,
      messages,
      limits,
      events,
    );
    return started.whenComplete(() => ready = true);
  }

  LanternServer get server => running.server;

  void pair(
    String user,
    String device, {
    List<String> scopes = all,
    RatingCap? cap,
    ClientApp? app,
  }) {
    running.tokens.insert(
      tokenHash('tok_$device'),
      TokenRecord(
        id: ids[device] = 'd_$device',
        account: user,
        device: device,
        scopes: scopes,
        created: now,
        ratingCap: cap,
        app: app,
      ),
    );
  }

  Future<Raw> call(
    String who,
    String method,
    String path, [
    Object? json,
    Map<String, String> headers = const {},
  ]) => raw(
    running,
    method,
    path.startsWith('/api') ? path : '$api$path',
    headers: {'Authorization': 'Bearer tok_$who', ...headers},
    json: json,
  );

  String cid() => 'client-id-${'${++_drawn}'.padLeft(10, '0')}';

  Future<Raw> write([
    String text = 'Hello',
    Map<String, Object?> more = const {},
    String who = 'lea',
  ]) => call(who, 'POST', '/messages', {
    'schema': 1,
    'client_id': cid(),
    'body': text,
    ...more,
  });

  Future<Raw> answer(String text, Map<String, Object?> more) => call(
    'ada',
    'POST',
    '/admin/messages',
    {'schema': 1, 'client_id': cid(), 'body': text, ...more},
  );
}

Future<Running> startServer(
  int Function() clock,
  ActivityStore? activity,
  int activityDays,
  MessageStore? messages,
  MessageLimits limits,
  EventOptions? events,
) => start(
  pairs: true,
  backups: true,
  clock: clock,
  activity: activity,
  activityDays: activityDays,
  messages: messages,
  messageLimits: limits,
  events: events,
);

void main() {
  group('the account (SPEC.md § 5.8)', () {
    test('says what each scope reads of it', () async {
      // [L-5.8-1] [L-5.8-2]
      final s = await Shelf.start();
      s.pair('lea', 'phone', scopes: const ['library']);
      final whole = (await s.call('lea', 'GET', '/account')).json;
      expect(whole['name'], 'lea');
      expect(whole['state'], 'active');
      expect(whole['scopes'], all);
      expect(map(whole['device'])['current'], isTrue);
      expect(map(whole['device'])['device'], 'lea');
      expect(whole['totals'], {
        'devices': 2,
        'saves': 0,
        'requests': 0,
        'messages': 0,
        'unread': 0,
      });
      final little = (await s.call('phone', 'GET', '/account')).json;
      expect(little.containsKey('scopes'), isFalse);
      expect(little['totals'], isEmpty);
      expect(map(little['device'])['scopes'], ['library']);
      final features = map((await s.call('phone', 'GET', '')).json['features']);
      expect(features['account'], 1);
      expect(features['messages'], 0);
      for (final path in ['/account/devices', '/account/activity']) {
        final refused = await s.call('phone', 'GET', path);
        expect(refused.json['code'], 'forbidden');
      }
      expect((await raw(s.running, 'GET', '$api/account')).status, 401);
    });

    test('asks an anonymous caller of a public library for a token', () async {
      final public = await start(pairs: true, public: true, backups: true);
      addTearDown(public.stop);
      for (final path in ['/account', '/account/devices', '/messages']) {
        expect((await raw(public, 'GET', '$api$path')).status, 401);
      }
      final gone = await raw(public, 'DELETE', '$api/account/devices/current');
      expect(gone.status, 401);
      final hello = (await raw(public, 'GET', api)).json;
      expect(map(hello['features'])['account'], 0);
      expect(map(hello['limits'])['activity_days'], 30);
    });

    test('lists its own devices alone', () async {
      // [L-5.8-3] [L-5.8-4]
      final s = await Shelf.start();
      s.pair(
        'lea',
        'phone',
        app: const ClientApp(name: 'Paper Shelf', version: '2.1.0'),
        cap: const RatingCap(age: 12),
      );
      s.running.accounts.insert(
        AccountInfo('lea', all, ratingCap: const RatingCap(age: 7)),
      );
      s.now += 95;
      final page = await s.call('lea', 'GET', '/account/devices');
      expect(page.json['total'], 2);
      final byName = {for (final d in items(page)) d['device']: d};
      expect(byName.keys.toSet(), {'lea', 'phone'});
      final phone = byName['phone']!;
      expect(phone.containsKey('current'), isFalse);
      expect(byName['lea']!['current'], isTrue);
      expect(phone['app'], {'name': 'Paper Shelf', 'version': '2.1.0'});
      expect(map(phone['rating_cap'])['age'], 7);
      expect(phone.containsKey('last_used'), isFalse);
      expect(byName['lea']!['last_used'], endsWith(':00Z'));
      for (final hidden in ['key', 'remote', 'address', 'user']) {
        expect(phone.containsKey(hidden), isFalse);
      }
    });

    test('notes when a token last came once a minute', () async {
      final s = await Shelf.start();
      await s.call('lea', 'GET', '/account');
      final first = s.running.tokens.find(tokenHash('tok_lea'))!.lastUsed;
      expect(first! % 60, 0);
      s.now += 60;
      await s.call('lea', 'GET', '/account');
      final then = s.running.tokens.find(tokenHash('tok_lea'))!.lastUsed;
      expect(then, first + 60);
    });

    test('renames the device, and refuses a name that is not one', () async {
      // [L-5.8-5]
      final s = await Shelf.start();
      const path = '/account/devices/current';
      for (final bad in <Map<String, Object?>>[
        {},
        {'device': ''},
        {'device': '  '},
        {'device': 'a\nb'},
        {'device': 'é' * 257},
        {'device': 3},
        {
          'app': {'name': 'Paper Shelf'},
        },
        {
          'app': {'name': 'a\u0007', 'version': '1'},
        },
      ]) {
        final r = await s.call('lea', 'PATCH', path, {'schema': 1, ...bad});
        expect(r.json['code'], 'bad_request', reason: '$bad');
      }
      final r = await s.call('lea', 'PATCH', path, {
        'schema': 1,
        'device': 'Living room',
        'app': {'name': 'Paper Shelf', 'version': '3'},
      });
      expect(r.status, 200);
      expect(r.json['device'], 'Living room');
      expect(map(r.json['app'])['version'], '3');
      expect(r.json['id'], s.ids['lea']);
      final after = (await s.call('lea', 'GET', '/account')).json;
      expect(map(after['device'])['device'], 'Living room');
    });

    for (final frozen in [false, true]) {
      test('signs a device out${frozen ? ', frozen' : ''}', () async {
        // [L-5.8-6] [L-5.8-7]
        final s = await Shelf.start();
        s.pair('lea', 'phone');
        if (frozen) {
          s.running.accounts.setFrozen('lea', true);
          final r = await s.call('lea', 'GET', '/account');
          expect(r.json['code'], 'account_frozen');
        }
        const path = '/account/devices/current';
        expect((await s.call('lea', 'DELETE', path)).status, 204);
        final again = await s.call('lea', 'DELETE', path);
        expect(again.json['code'], 'unauthorized');
        expect(
          [
            for (final (_, r) in s.running.tokens.list())
              if (r.account == 'lea') r.device,
          ],
          ['phone'],
        );
      });
    }

    test('keeps what its devices did', () async {
      // [L-5.8-10] [L-5.8-11] [L-5.8-14]
      final s = await Shelf.start();
      s.pair('lea', 'phone');
      const list = '/account/activity';
      final apps = items(await s.call('lea', 'GET', '/apps?platform=switch'));
      final file = apps.first['file']! as String;
      expect((await s.call('lea', 'HEAD', file)).status, 200);
      expect(items(await s.call('lea', 'GET', list)), isEmpty);
      for (final range in ['bytes=0-3', 'bytes=4-7']) {
        final r = await s.call('lea', 'GET', file, null, {'Range': range});
        expect(r.status, 206);
      }
      final asked = await s.call('lea', 'POST', '/requests', {
        'schema': 1,
        'platform': 'switch',
        'title_id': absent,
      });
      expect(asked.status, 201);
      expect(await s.server.revokeDevice(s.ids['phone']!), isTrue);
      expect(await s.server.revokeDevice(s.ids['phone']!), isFalse);
      final page = await s.call('lea', 'GET', list);
      final found = items(page);
      expect(
        [for (final i in found) i['kind']],
        ['signed_out', 'request', 'download'],
      );
      expect(found[2]['title_id'], apps.first['title_id']);
      expect(found[2]['name'], isNotNull);
      expect(found[0]['device'], 'phone');
      // A day later, the same download is one more
      s.now += 86401;
      await s.call('lea', 'GET', file);
      expect(items(await s.call('lea', 'GET', list)).length, 4);
      expect(items(await s.call('noa', 'GET', list)), isEmpty);
      expect((await s.call('lea', 'DELETE', list)).status, 204);
      expect((await s.call('lea', 'GET', list)).json['total'], 0);
    });

    test('notes a homebrew read, and a backup', () async {
      final s = await Shelf.start();
      final entries = items(await s.call('lea', 'GET', '/homebrew'));
      final entry = entries.first;
      final file = map(entry['package'])['file']! as String;
      expect((await s.call('lea', 'GET', file)).status, 200);
      final client = clientOf(s.running)..setToken('tok_lea');
      await client.saveUpload(
        game,
        utf8.encode('PK\u0003\u0004 a fictional archive'),
      );
      final found = await s.server.activityOf('lea');
      expect([for (final i in found) i.kind], ['save', 'download']);
      expect(found[0].titleId, game);
      expect(found[1].homebrew, entry['id']);
      expect(found[1].name, entry['name']);
    });

    test('forgets it in time, and with the account', () async {
      // [L-5.8-12] [L-5.8-13]
      final store = MemoryActivity();
      final s = await Shelf.start(activity: store, activityDays: 2);
      final said = (await s.call('lea', 'GET', '')).json;
      expect(map(said['limits'])['activity_days'], 2);
      void add(int days, String titleId) => store.add(
        StoredActivity(
          id: 'a_$days',
          user: 'lea',
          kind: 'download',
          time: s.now - days * 86400,
          device: 'x',
          deviceId: 'd_x',
          platform: 'switch',
          titleId: titleId,
        ),
        0,
      );
      add(3, game);
      add(1, absent);
      final found = items(await s.call('lea', 'GET', '/account/activity'));
      expect([for (final i in found) i['id']], ['a_1']);
      s.pair('lea', 'child', cap: const RatingCap(age: 3, unrated: 'hide'));
      // What the cap hides stays hidden
      final child = await s.call('child', 'GET', '/account/activity');
      expect(items(child), isEmpty);
      await s.server.deleteAccount('lea');
      expect(store.activity('lea', 0), isEmpty);
    });

    test('is there without a store, and keeps nothing', () async {
      // [L-5.8-12]
      final running = await start(pairs: true);
      addTearDown(running.stop);
      running.tokens.insert(
        tokenHash('tok_a'),
        const TokenRecord(
          id: 'd_a',
          account: 'mila',
          device: 'a',
          scopes: ['library'],
          created: 0,
        ),
      );
      const headers = {'Authorization': 'Bearer tok_a'};
      final said = (await raw(running, 'GET', api, headers: headers)).json;
      expect(map(said['limits'])['activity_days'], 0);
      expect(map(said['limits']).containsKey('message_size'), isFalse);
      expect(map(said['features'])['account'], 1);
      expect(map(said['features'])['messages'], 0);
      final none = await raw(running, 'GET', '$api/messages', headers: headers);
      expect(none.status, 404);
    });

    test('its stores need accounts, and limits of the specification', () async {
      // [L-5.9-18]
      final library = await demoLibrary();
      ServerOptions options({
        ServerAuth? auth,
        MessageStore? messages,
        ActivityStore? activity,
        int days = 30,
        MessageLimits limits = const MessageLimits(),
      }) => ServerOptions(
        uid: demoUid,
        name: 'n',
        auth: auth,
        messages: messages,
        activity: activity,
        activityDays: days,
        messageLimits: limits,
      );
      final auth = ServerAuth(MemoryAccounts(), MemoryTokens());
      for (final bad in [
        options(messages: MemoryMessages()),
        options(activity: MemoryActivity()),
        options(auth: auth, days: 91),
        options(auth: auth, days: -1),
        options(auth: auth, limits: const MessageLimits(size: 500)),
        options(auth: auth, limits: const MessageLimits(size: 5000)),
        options(auth: auth, limits: const MessageLimits(perMinute: 0)),
        options(auth: auth, limits: const MessageLimits(perDay: 0)),
        options(auth: auth, limits: const MessageLimits(kept: 0)),
        options(auth: auth, limits: const MessageLimits(days: 366)),
      ]) {
        expect(
          () => LanternServer(library, bad),
          throwsA(isA<DocumentException>()),
        );
      }
    });
  });

  group('messages (SPEC.md § 5.9)', () {
    test('each side sees of a conversation what is its own', () async {
      // [L-5.9-1] [L-5.9-4] [L-5.9-5] [L-5.9-7] [L-5.9-14]
      final s = await Shelf.start();
      const text = 'Is Frostline Tales coming?\n<b>Thanks</b> \u202e!';
      final sent = await s.write(text, {
        'language': 'en',
        'level': 'important',
        'author': 'Ada',
        'device': 'forged',
        'announcement': true,
      });
      expect(sent.status, 201);
      final mine = sent.json;
      expect(mine['body'], text);
      expect(mine['device'], 'lea');
      expect(mine['from'], 'account');
      for (final no in ['level', 'author', 'announcement', 'read', 'user']) {
        expect(mine.containsKey(no), isFalse, reason: no);
      }
      final back = (await s.answer('Next week.', {
        'user': 'lea',
        'reply_to': mine['id'],
        'author': 'Ada',
      })).json;
      expect(back['user'], 'lea');
      expect(back['level'], 'info');
      expect(back.containsKey('read'), isFalse);
      var page = await s.call('lea', 'GET', '/messages');
      expect([for (final m in items(page)) m['id']], [back['id'], mine['id']]);
      expect(page.json['unread'], 1);
      expect(items(page)[0]['read'], isFalse);
      expect(items(page)[0].containsKey('user'), isFalse);
      for (final id in [back['id'], mine['id']]) {
        // The second goes no way back
        final read = await s.call('lea', 'POST', '/messages/read', {
          'schema': 1,
          'up_to': id,
        });
        expect(read.status, 204);
      }
      page = await s.call('lea', 'GET', '/messages');
      expect(page.json['unread'], 0);
      final admin = items(await s.call('ada', 'GET', '/admin/messages'));
      expect([for (final m in admin) m['user']], ['lea', 'lea']);
      final nobody = await s.call('ada', 'GET', '/admin/messages?user=nobody');
      expect(items(nobody), isEmpty);
      expect(items(await s.call('noa', 'GET', '/messages')), isEmpty);
      final other = await s.call('noa', 'DELETE', '/messages/${mine['id']}');
      expect(other.json['code'], 'not_found');
      for (final (who, path) in [
        ('noa', '/admin/messages'),
        ('ada', '/messages'),
      ]) {
        expect((await s.call(who, 'GET', path)).json['code'], 'forbidden');
      }
    });

    test('refuses what is not a message', () async {
      // [L-5.9-6]
      final s = await Shelf.start();
      for (final (change, status) in <(Map<String, Object?>, int)>[
        ({'client_id': 'short'}, 400),
        ({'client_id': null}, 400),
        ({'body': ' \n '}, 400),
        ({'body': 'a\tb'}, 400),
        ({'body': 'a\u0085b'}, 400),
        ({'body': 3}, 400),
        ({'body': 'é' * 1025}, 413),
        ({'body': 'a' * 5000}, 413),
        ({'language': 'not a tag'}, 400),
        ({'reply_to': 'm_unknown'}, 400),
        (
          {
            'subject': {'kind': 'title', 'platform': 'switch'},
          },
          400,
        ),
        (
          {
            'subject': {'kind': 'title', 'platform': 'switch', 'title_id': 'z'},
          },
          400,
        ),
        ({'subject': 'a game'}, 400),
      ]) {
        final r = await s.write('Hello', change);
        expect(r.status, status, reason: '$change');
        expect(r.json['code'], status == 413 ? 'too_large' : 'bad_request');
      }
      expect((await s.write('é' * 1024)).status, 201);
    });

    test('keeps one of a message sent again', () async {
      // [L-5.9-9] [L-5.9-10] [L-5.9-13]
      final s = await Shelf.start(limits: const MessageLimits(perMinute: 2));
      final again = {'client_id': s.cid()};
      final first = await s.write('Hello', again);
      for (var i = 0; i < 3; i++) {
        final r = await s.write('Hello', again);
        expect(r.status, 200);
        expect(r.json, first.json);
      }
      expect((await s.write('Else', again)).json['code'], 'conflict');
      expect((await s.write('Hello', again, 'noa')).status, 201);
      expect((await s.write()).status, 201);
      final late = await s.write();
      expect(late.status, 429);
      expect(late.json['code'], 'slow_down');
      expect(int.parse(late.headers['retry-after']!), greaterThan(0));
      expect((await s.write('Hello', again)).status, 200);
      s.now += 60;
      expect((await s.write()).status, 201);
    });

    test('two devices that send one at once keep one', () async {
      final s = await Shelf.start();
      final same = {'client_id': s.cid()};
      final sent = await Future.wait([
        for (var i = 0; i < 6; i++) s.write('Hello', same),
      ]);
      expect({for (final r in sent) r.json['id']}, hasLength(1));
      expect(sent.where((r) => r.status == 201), hasLength(1));
    });

    test('announces to those there are', () async {
      // [L-5.9-15] [L-5.9-16] [L-5.9-17]
      final s = await Shelf.start();
      final said = (await s.answer('Maintenance tonight', {
        'everyone': true,
        'level': 'important',
        'expires': '2027-01-15T09:00:00Z',
      })).json;
      expect(said['announcement'], isTrue);
      expect(said.containsKey('user'), isFalse);
      expect(said['expires'], '2027-01-15T09:00:00Z');
      s.running.accounts.insert(const AccountInfo('late', all));
      s.pair('late', 'late');
      expect(items(await s.call('late', 'GET', '/messages')), isEmpty);
      final noa = items(await s.call('noa', 'GET', '/messages'));
      expect([for (final m in noa) m['id']], [said['id']]);
      final path = '/messages/${said['id']}';
      expect((await s.call('lea', 'DELETE', path)).status, 204);
      expect((await s.call('lea', 'DELETE', path)).status, 404);
      expect((await s.call('noa', 'GET', '/messages')).json['total'], 1);
      final alone = await s.call('ada', 'GET', '/admin/messages?user=noa');
      expect(alone.json['total'], 0);
      s.now = parseTime('2027-01-15T09:00:00Z');
      expect(items(await s.call('noa', 'GET', '/messages')), isEmpty);
    });

    test('refuses what an administrator may not write', () async {
      // [L-5.9-11]
      final s = await Shelf.start();
      for (final bad in <Map<String, Object?>>[
        {},
        {'user': 'lea', 'everyone': true},
        {'everyone': false},
        {'user': 'nobody'},
        {'user': 'lea', 'level': 'urgent'},
        {'user': 'lea', 'expires': '2020-01-01T00:00:00Z'},
        {'user': 'lea', 'expires': 'tomorrow'},
        {'user': 'lea', 'author': 'a\nb'},
        {'user': 'lea', 'author': 'é' * 257},
        {'everyone': true, 'reply_to': 'm_x'},
      ]) {
        final r = await s.answer('Hello', bad);
        expect(r.json['code'], 'bad_request', reason: '$bad');
      }
    });

    test('names a subject to who may read it', () async {
      // [L-5.9-12] [L-5.9-20]
      final s = await Shelf.start();
      s.pair('lea', 'child', cap: const RatingCap(age: 3, unrated: 'hide'));
      s.pair('lea', 'mail', scopes: const ['messages']);
      const known = {'kind': 'title', 'platform': 'switch', 'title_id': game};
      const unknown = {
        'kind': 'title',
        'platform': 'switch',
        'title_id': absent,
      };
      final named = map(
        (await s.write('a', {'subject': known})).json['subject'],
      );
      expect(named['name'], 'Lumen Drift');
      expect({...named}..remove('name'), known);
      final other = (await s.write('b', {'subject': unknown})).json;
      expect(other['subject'], unknown);
      final later = await s.write('c', {
        'subject': {'kind': 'album', 'id': 'x'},
      });
      expect(later.status, 201);
      expect(later.json.containsKey('subject'), isFalse);
      final brew = await s.write('d', {
        'subject': {
          'kind': 'homebrew',
          'platform': 'switch',
          'homebrew': 'org.example.lumenpad',
        },
      });
      expect(map(brew.json['subject'])['name'], 'Lumen Pad');
      // Nothing of what the cap hides, in the library or not
      final child = items(await s.call('child', 'GET', '/messages'));
      expect([for (final m in child) m['subject']], everyElement(isNull));
      final mail = items(await s.call('mail', 'GET', '/messages'));
      expect(mail.last['subject'], known);
    });

    test('goes in time and in number, and with its account', () async {
      // [L-5.9-19]
      final store = MemoryMessages();
      final s = await Shelf.start(
        messages: store,
        limits: const MessageLimits(kept: 2, days: 1),
      );
      for (final text in ['one', 'two', 'three']) {
        await s.write(text);
      }
      final page = items(await s.call('lea', 'GET', '/messages'));
      expect([for (final m in page) m['body']], ['three', 'two']);
      s.now += 86401;
      expect(items(await s.call('lea', 'GET', '/messages')), isEmpty);
      await s.write('four');
      expect([for (final m in store.every()) m.body], ['four']);
      await s.server.deleteAccount('lea');
      expect(store.every(), isEmpty);
    });

    test('says its limits to who writes and to administrators', () async {
      // [L-5.9-18]
      final s = await Shelf.start();
      s.pair('lea', 'phone', scopes: const ['library']);
      const names = {
        'message_size',
        'messages_per_minute',
        'messages_per_day',
        'messages_kept',
        'message_days',
      };
      Future<Set<String>> limits(String who) async =>
          map((await s.call(who, 'GET', '')).json['limits']).keys.toSet();
      expect(await limits('lea'), containsAll(names));
      expect(await limits('ada'), containsAll(names));
      expect((await limits('phone')).intersection(names), isEmpty);
      final ada = (await s.call('ada', 'GET', '')).json;
      expect(map(ada['features'])['messages'], 0);
    });

    test('the event tells each only what it may know', () async {
      // § 18.2: never the text
      final s = await Shelf.start(events: const EventOptions());
      final since = <String, String>{};
      Future<List<Map<String, Object?>>> events(String who) async {
        final from = since[who];
        final r = await s.call(
          who,
          'GET',
          from == null
              ? '/changes'
              : '/changes?wait=0&since=${Uri.encodeQueryComponent(from)}',
        );
        since[who] = r.json['since']! as String;
        return [
          for (final e in (r.json['events'] as List<Object?>?) ?? const [])
            map(map(e)['data']),
        ];
      }

      for (final who in ['lea', 'noa', 'ada']) {
        await events(who);
      }
      final wrote = (await s.write()).json['id'];
      expect(await events('lea'), [
        {'schema': 1, 'id': wrote, 'from': 'account', 'unread': 0},
      ]);
      expect(await events('ada'), [
        {'schema': 1, 'id': wrote, 'from': 'account', 'user': 'lea'},
      ]);
      expect(await events('noa'), isEmpty);
      final said = (await s.answer('Hi all', {'everyone': true})).json['id'];
      expect(await events('noa'), [
        {'schema': 1, 'id': said, 'from': 'server', 'unread': 1},
      ]);
      expect(await events('ada'), [
        {'schema': 1, 'id': said, 'from': 'server'},
      ]);
      await events('lea');
      await s.call('lea', 'POST', '/messages/read', {
        'schema': 1,
        'up_to': said,
      });
      expect(await events('lea'), [
        {'schema': 1, 'unread': 0},
      ]);
      expect(await events('ada'), isEmpty);
      expect(await events('noa'), isEmpty);
      // An administrator also reads whose request it is
      await s.call('lea', 'POST', '/requests', {
        'schema': 1,
        'platform': 'switch',
        'title_id': absent,
      });
      expect((await events('ada')).single['user'], 'lea');
      expect((await events('lea')).single.containsKey('user'), isFalse);
    });

    test('a backup of a title above the rating cap gives no event', () async {
      // L-18.2-1
      final s = await Shelf.start(events: const EventOptions());
      s.pair('lea', 'child', cap: const RatingCap(age: 3));
      final since = (await s.call('lea', 'GET', '/changes')).json['since'];
      final client = clientOf(s.running)..setToken('tok_lea');
      for (final title in [game, absent]) {
        await client.saveUpload(
          title,
          utf8.encode('PK\u0003\u0004 a fictional archive'),
        );
      }
      Future<List<Object?>> saved(String who) async {
        final from = Uri.encodeQueryComponent(since! as String);
        final r = await s.call(who, 'GET', '/changes?wait=0&since=$from');
        return [
          for (final e in r.json['events']! as List<Object?>)
            map(map(e)['data'])['title_id'],
        ];
      }

      expect(await saved('lea'), [game, absent]);
      expect(await saved('child'), [absent]);
    });

    test('a request of a title above the rating cap gives no event', () async {
      // L-11-6, L-18.2-1: to an administrator either
      final s = await Shelf.start(events: const EventOptions());
      const cap = RatingCap(age: 3);
      s.pair('lea', 'child', cap: cap);
      s.pair('ada', 'boss', scopes: const ['library', 'admin'], cap: cap);
      final since = (await s.call('lea', 'GET', '/changes')).json['since'];
      for (final title in [game, absent]) {
        final made = await s.call('lea', 'POST', '/requests', {
          'schema': 1,
          'platform': 'switch',
          'title_id': title,
        });
        expect(made.status, 201);
        final gone = await s.call(
          'lea',
          'DELETE',
          '/requests/${made.json['id']}',
        );
        expect(gone.status, 204);
      }
      Future<List<Object?>> asked(String who) async {
        final from = Uri.encodeQueryComponent(since! as String);
        final r = await s.call(who, 'GET', '/changes?wait=0&since=$from');
        return [
          for (final e in r.json['events']! as List<Object?>)
            map(map(e)['data'])['title_id'],
        ];
      }

      for (final who in ['lea', 'ada']) {
        expect(await asked(who), [game, game, absent, absent]);
      }
      for (final who in ['child', 'boss']) {
        expect(await asked(who), [absent, absent]);
      }
    });

    test("a server's own pages write", () async {
      final s = await Shelf.start();
      final made = await s.server.writeMessage(
        'Here it is',
        user: 'lea',
        subject: const Subject.title('switch', game),
        author: 'Ada',
        by: 'ada',
      );
      expect(
        [for (final m in await s.server.everyMessage('lea')) m.id],
        [made.id],
      );
      expect((await s.server.messagesOf('lea')).single.author, 'Ada');
      expect(await s.server.messageCounts('lea'), (seen: 1, unread: 1));
      await expectLater(
        s.server.writeMessage('To whom?'),
        throwsA(isA<ServerProblem>()),
      );
    });
  });

  group('the client', () {
    test('uses the account and the messages', () async {
      // [L-5.8-8] [L-5.9-8]
      final running = await start(pairs: true, backups: true);
      addTearDown(running.stop);
      final key = await SigningKey.fromSeed(List<int>.filled(32, 9));
      final c = clientOf(running);
      const first = ClientApp(name: 'Paper Shelf', version: '1');
      final pairing = await c.pair(
        'Console',
        [...all, 'admin'],
        key: key,
        app: first,
      );
      final waiting = running.server.pairings().single;
      expect(waiting.app?.name, 'Paper Shelf');
      await running.server.approvePairing(waiting.id, 'mila');
      await c.pollPairing(pairing);
      final me = await c.account();
      expect(me.name, 'mila');
      expect(me.device.current, isTrue);
      expect(me.device.app?.version, '1');
      const now = ClientApp(name: 'Paper Shelf', version: '2');
      final changed = await c.updateCurrentDevice(device: 'Den', app: now);
      expect(changed.app?.version, '2');
      expect((await c.accountDevices()).items, isNotEmpty);
      expect(
        [
          for (final d in await c.allAccountDevices(
            const AdminList(pageSize: 1),
          ))
            if (d.current ?? false) d.device,
        ],
        ['Den'],
      );
      expect((await c.adminDevices()).items.single.app?.version, '2');
      await c.requestTitle(absent);
      expect(
        [for (final i in await c.allAccountActivity()) i.kind],
        ['request', 'signed_in'],
      );
      await c.eraseActivity();
      expect((await c.accountActivity()).items, isEmpty);
      final draft = c.newClientId();
      expect(c.newClientId(), isNot(draft));
      const subject = MessageSubject(
        kind: 'title',
        platform: 'switch',
        titleId: game,
      );
      Future<Message> send(String text) => c.sendMessage(
        text,
        clientId: draft,
        language: 'en',
        subject: subject,
      );
      final sent = await send('Hello');
      expect((await send('Hello')).id, sent.id);
      await expectLater(
        send('Else'),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.kind,
            'kind',
            ProblemKind.conflict,
          ),
        ),
      );
      final answer = await c.sendAdminMessage(
        'Hi',
        clientId: c.newClientId(),
        user: 'mila',
        replyTo: sent.id,
        author: 'Ada',
      );
      expect(
        [
          for (final m in await c.allMessages(const AdminList(pageSize: 1)))
            m.id,
        ],
        [answer.id, sent.id],
      );
      expect((await c.messages()).unread, 1);
      await c.markMessagesRead(answer.id);
      expect((await c.messages()).unread, 0);
      await c.removeMessage(sent.id);
      expect([for (final m in (await c.messages()).items) m.id], [answer.id]);
      expect(await c.allAdminMessages(user: 'mila'), hasLength(2));
      expect((await c.adminMessages()).total, 2);
      expect(await c.serverIcon(), demoPng());
      expect(await c.signOut(), isTrue);
      await expectLater(c.account(), throwsA(isA<ProblemException>()));
    });

    test('forgets its token whatever the answer to a sign-out', () async {
      // [L-5.8-8] [L-5.8-9]
      Response empty() => Response.bytes(204, Headers(), const <int>[]);
      for (final (answer, gone) in <(Response? Function(), bool)>[
        (empty, true),
        (() => scripted.problemAnswer(401, 'unauthorized'), true),
        (() => scripted.problemAnswer(401, 'signature_expired'), false),
        (() => scripted.problemAnswer(404, 'not_found'), false),
        (() => null, false),
      ]) {
        final server = Scripted((request, _) {
          if (request.url.endsWith('/.well-known/lantern')) {
            return document(hello());
          }
          if (request.method != 'DELETE') {
            return document({'schema': 1});
          }
          expect(request.url, endsWith('/v1/account/devices/current'));
          expect(request.headers['Authorization'], 'Bearer et_secret');
          return answer() ?? (throw const TransportException('cut'));
        });
        final c = Client(shelf, server, scripted.options())
          ..setToken('et_secret');
        expect(await c.signOut(), gone);
        try {
          await c.account();
        } on LanternException {
          // the answer does not matter: the request does
        }
        expect(server.sent.last.headers.contains('Authorization'), isFalse);
      }
    });

    test('refuses before it sends what a server would', () async {
      final server = Scripted((request, _) {
        expect(request.url, endsWith('/.well-known/lantern'));
        return document(
          hello({
            'limits': {'message_size': 512},
          }),
        );
      });
      final c = Client(shelf, server, scripted.options());
      final fine = c.newClientId();
      for (final one in <Future<Object?> Function()>[
        () => c.sendMessage(' ', clientId: fine),
        () => c.sendMessage('a\tb', clientId: fine),
        () => c.sendMessage('é' * 257, clientId: fine),
        () => c.sendMessage('a', clientId: 'short'),
        () => c.sendAdminMessage('a', clientId: fine),
        () => c.sendAdminMessage(
          'a',
          clientId: fine,
          user: 'lea',
          everyone: true,
        ),
        () => c.sendAdminMessage(
          'a',
          clientId: fine,
          everyone: true,
          replyTo: 'm_1',
        ),
        c.updateCurrentDevice,
        () => c.updateCurrentDevice(device: 'a\nb'),
        () => c.pair('Console', const [
          'library',
        ], app: const ClientApp(name: ' ', version: '1')),
      ]) {
        await expectLater(one(), throwsA(isA<DocumentException>()));
      }
    });

    test('skips an activity of a later version', () async {
      // [L-5.8-10]
      final server = Scripted(
        (request, _) => request.url.endsWith('/.well-known/lantern')
            ? document(hello())
            : document({
                'schema': 1,
                'items': [
                  for (final kind in ['played', 'save'])
                    {
                      'id': 'a_$kind',
                      'kind': kind,
                      'time': '2026-12-22T09:00:00Z',
                      'device': 'Den',
                    },
                ],
                'next': null,
              }),
      );
      final c = Client(shelf, server, scripted.options());
      expect([for (final i in await c.allAccountActivity()) i.kind], ['save']);
    });
  });
}

int parseTime(String text) =>
    DateTime.parse(text).millisecondsSinceEpoch ~/ 1000;
