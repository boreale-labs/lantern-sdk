// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Why an access is suspended and the messages it keeps (SPEC.md § 5.11), on
// the server toolkit, and what a client reads of it.

import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'support/served.dart';
import 'support/shelf.dart';

const String past = '2000-01-01T00:00:00Z';
const String future = '2999-01-01T00:00:00Z';
final int pastUnix = DateTime.utc(2000).millisecondsSinceEpoch ~/ 1000;
final int futureUnix = DateTime.utc(2999).millisecondsSinceEpoch ~/ 1000;

Future<Raw> freeze(Shelf s, [Map<String, Object?> suspension = const {}]) =>
    s.call('ada', 'PATCH', '/admin/users/lea', {
      'schema': 1,
      'state': 'frozen',
      'suspension': suspension,
    });

Future<Map<String, Object?>> hello(Shelf s, [String who = 'lea']) async =>
    (await s.call(who, 'GET', '')).json;

Set<String> offered(Map<String, Object?> hello) => {
  for (final e in map(hello['features']).entries)
    if (e.value != 0) e.key,
};

/// A store of an application's own, which keeps no reason.
final class OwnAccounts implements Accounts, AccountAdmin {
  final MemoryAccounts _kept;
  OwnAccounts(this._kept);

  @override
  AccountInfo? account(String name) => _kept.account(name);
  @override
  List<AccountInfo> users() => _kept.users();
  @override
  void createUser(AccountInfo account) => _kept.createUser(account);
  @override
  AccountInfo? updateUser(String name, {bool? frozen, List<String>? scopes}) =>
      _kept.updateUser(name, frozen: frozen, scopes: scopes);
  @override
  bool deleteUser(String name) => _kept.deleteUser(name);
  @override
  List<AccountInvitation> invitations() => _kept.invitations();
  @override
  void createInvitation(AccountInvitation invitation) =>
      _kept.createInvitation(invitation);
  @override
  bool revokeInvitation(String id) => _kept.revokeInvitation(id);
  @override
  AccountInvitation? redeem(String code, int now) => _kept.redeem(code, now);
}

void main() {
  test('the handshake says why and the messages stay open', () async {
    // [L-5.11-1] [L-5.11-7] [L-5.11-8] [L-5.11-9]
    final s = await Shelf.start();
    final r = await freeze(s, {
      'reason': 'Back on Monday.',
      'language': 'en',
      'until': future,
    });
    expect(r.status, 200, reason: r.text);
    expect(r.json['suspension'], {
      'of': 'account',
      'reason': 'Back on Monday.',
      'language': 'en',
      'until': future,
      'messages': true,
    });
    final said = await hello(s);
    expect(map(said['account'])['state'], 'frozen');
    expect(map(said['account'])['suspension'], {
      'of': 'account',
      'reason': 'Back on Monday.',
      'language': 'en',
      'until': future,
    });
    expect(offered(said), {'pairing', 'signatures', 'messages'});
    expect(map(said['limits']), contains('message_size'));
    expect((await s.call('lea', 'GET', '/messages')).status, 200);
    expect((await s.write('Why?')).status, 201);
    final refused = await s.call('lea', 'GET', '/apps');
    expect(refused.status, 403);
    expect(refused.json['code'], 'account_frozen');
    expect(refused.json['detail'], 'Back on Monday.');
    expect(refused.json['language'], 'en');
    expect((await s.call('lea', 'GET', '/account')).status, 403);
    expect((await s.call('lea', 'GET', '/requests')).status, 403);
    final out = await s.call('lea', 'DELETE', '/account/devices/current');
    expect(out.status, 204);
  });

  test('a reason without a language names none', () async {
    final s = await Shelf.start();
    await freeze(s, {'reason': 'Back on Monday.'});
    final refused = await s.call('lea', 'GET', '/apps');
    expect(refused.json['detail'], 'Back on Monday.');
    expect(refused.json, isNot(contains('language')));
    expect(refused.headers, isNot(contains('content-language')));
  });

  test('no reason keeps the server\'s own words', () async {
    final s = await Shelf.start();
    expect((await freeze(s)).status, 200);
    expect(map((await hello(s))['account'])['suspension'], {'of': 'account'});
    final refused = await s.call('lea', 'GET', '/apps');
    expect(refused.json['detail'], 'This account may do nothing for now.');
    expect(refused.json['language'], 'en');
  });

  test('the operator may close the messages', () async {
    // [L-5.11-8]
    final s = await Shelf.start();
    final r = await freeze(s, {'messages': false});
    expect(r.status, 200, reason: r.text);
    expect(map(r.json['suspension'])['messages'], false);
    final said = await hello(s);
    expect(map(said['features'])['messages'], 0);
    expect(map(said['limits']), isNot(contains('message_size')));
    final refused = await s.call('lea', 'GET', '/messages');
    expect(refused.json['code'], 'account_frozen');
  });

  test('a token without the scope messages keeps none', () async {
    // [L-5.11-8]
    final s = await Shelf.start();
    s.pair('lea', 'phone', scopes: const ['library']);
    await freeze(s);
    expect(map((await hello(s, 'phone'))['features'])['messages'], 0);
    expect((await s.call('phone', 'GET', '/messages')).status, 403);
  });

  test('a frozen administrator reads their own messages alone', () async {
    // [L-5.11-9]
    final s = await Shelf.start();
    const scopes = ['library', 'admin', 'messages'];
    s.running.accounts.updateUser('ada', scopes: scopes);
    s.pair('ada', 'ada-phone', scopes: scopes);
    s.running.accounts.updateUser('ada', frozen: true);
    expect(map((await hello(s, 'ada-phone'))['features'])['admin'], 0);
    final admin = await s.call('ada-phone', 'GET', '/admin/messages');
    expect(admin.status, 403);
    expect((await s.call('ada-phone', 'GET', '/messages')).status, 200);
  });

  test('the buttons left to a suspended account', () async {
    // [L-5.11-10]
    final s = await Shelf.start();
    const title = {'platform': 'switch', 'title_id': game};
    final made = await s.answer('Look', {
      'user': 'lea',
      'subject': {'kind': 'title', ...title},
      'actions': [
        {
          'kind': 'answer',
          'choices': [
            {'id': 'yes', 'label': 'Yes'},
            {'id': 'no', 'label': 'No'},
          ],
        },
        {'kind': 'get_title', ...title},
      ],
    });
    expect(made.status, 201, reason: made.text);
    Future<Map<String, Object?>> first() async =>
        items(await s.call('lea', 'GET', '/messages')).first;
    List<Object?> kinds(Map<String, Object?> m) => [
      for (final a in m['actions']! as List<Object?>) map(a)['kind'],
    ];
    final before = await first();
    expect(kinds(before), ['answer', 'get_title']);
    expect(map(before['subject']), contains('name'));
    await freeze(s, {'reason': 'Later.'});
    final after = await first();
    expect(kinds(after), ['answer']);
    expect(map(after['subject']), isNot(contains('name')));
  });

  test('lifting erases the reason', () async {
    // [L-5.11-13]
    final s = await Shelf.start();
    await freeze(s, {'reason': 'Back on Monday.'});
    final lifted = await s.call('ada', 'PATCH', '/admin/users/lea', {
      'schema': 1,
      'state': 'active',
    });
    expect(lifted.json, isNot(contains('suspension')));
    expect(map((await hello(s))['account']), isNot(contains('suspension')));
    expect(s.running.accounts.account('lea')?.suspension, isNull);
  });

  test('a change without state leaves the suspension', () async {
    final s = await Shelf.start();
    await freeze(s, {'reason': 'Back on Monday.'});
    final changed = await s.call('ada', 'PATCH', '/admin/users/lea', {
      'schema': 1,
      'scopes': all,
    });
    expect(map(changed.json['suspension'])['reason'], 'Back on Monday.');
    // Frozen again, without saying why
    final again = await s.call('ada', 'PATCH', '/admin/users/lea', {
      'schema': 1,
      'state': 'frozen',
    });
    expect(again.json['suspension'], {'of': 'account', 'messages': true});
  });

  test('a suspension ends at its until', () async {
    // [L-5.11-4]
    final s = await Shelf.start();
    s.running.accounts.suspendUser(
      'lea',
      AccessSuspension(reason: 'Done.', until: pastUnix),
    );
    expect(map((await hello(s))['account'])['state'], 'active');
    expect((await s.call('lea', 'GET', '/apps')).status, 200);
    final users = items(await s.call('ada', 'GET', '/admin/users'));
    final lea = users.singleWhere((u) => u['name'] == 'lea');
    expect(lea['state'], 'active');
    expect(lea, isNot(contains('suspension')));
  });

  test('a suspension ends by the server\'s clock', () async {
    // [L-5.11-4]
    final s = await Shelf.start();
    final r = await freeze(s, {'until': '2027-02-01T00:00:00Z'});
    expect(r.status, 200, reason: r.text);
    expect((await s.call('lea', 'GET', '/apps')).status, 403);
    s.now = DateTime.utc(2027, 2).millisecondsSinceEpoch ~/ 1000;
    expect((await s.call('lea', 'GET', '/apps')).status, 200);
  });

  test('a suspended device says it is the device', () async {
    // [L-5.11-1] [L-5.11-4]
    final s = await Shelf.start();
    final tokens = s.running.tokens;
    final id = s.ids['lea']!;
    tokens.setSuspended(
      id,
      suspended: true,
      suspension: const AccessSuspension(reason: 'This console only.'),
    );
    expect(map((await hello(s))['account'])['suspension'], {
      'of': 'device',
      'reason': 'This console only.',
    });
    expect((await s.call('lea', 'GET', '/messages')).status, 200);
    // The account's wins
    await freeze(s);
    expect(map((await hello(s))['account'])['suspension'], {'of': 'account'});
    await s.call('ada', 'PATCH', '/admin/users/lea', {
      'schema': 1,
      'state': 'active',
    });
    tokens.setSuspended(id, suspended: false);
    expect(map((await hello(s))['account']), isNot(contains('suspension')));
    tokens.setSuspended(
      id,
      suspended: true,
      suspension: AccessSuspension(until: pastUnix),
    );
    expect(map((await hello(s))['account'])['state'], 'active');
    expect((await s.call('lea', 'GET', '/apps')).status, 200);
  });

  test('a held key is released at the suspension\'s end', () {
    // [L-5.11-11]
    for (final (until, held) in [(futureUnix, true), (pastUnix, false)]) {
      final key = Uint8List(32)..fillRange(0, 32, held ? 1 : 2);
      final device = TokenRecord(
        id: 'd_1',
        account: 'noa',
        device: 'console',
        scopes: const ['library'],
        created: 0,
        key: key,
        suspended: true,
        suspension: AccessSuspension(until: until),
      );
      final tokens = MemoryTokens()..hold(device);
      expect(tokens.holds().single.until, until);
      expect(tokens.keySuspended(key), held);
    }
  });

  test('what an administrator may not write', () async {
    // [L-5.11-3]
    final s = await Shelf.start();
    for (final suspension in <Object?>[
      {'reason': 'x' * 513},
      {'reason': 'é' * 257},
      {'reason': 'a\tb'},
      {'reason': 'a\u0085b'},
      {'reason': ' '},
      {'reason': 3},
      {'until': past},
      {'until': '2999-02-30T00:00:00Z'},
      {'until': '2999-01-01T00:00:00+01:00'},
      {'language': 'not a tag!'},
      {'language': 'en\n'},
      {'language': 'abcdefgh-abcdefgh-abcdefgh-abcdefgh-a'},
      {'messages': 'no'},
      'text',
      null,
    ]) {
      final r = await s.call('ada', 'PATCH', '/admin/users/lea', {
        'schema': 1,
        'state': 'frozen',
        'suspension': suspension,
      });
      expect(r.status, 400, reason: '$suspension');
    }
    expect(s.running.accounts.account('lea')?.frozen, isFalse);
    final most = await freeze(s, {'reason': '${'é' * 255}\nx'});
    expect(most.status, 200, reason: most.text);
  });

  test('a suspension comes with frozen alone', () async {
    final s = await Shelf.start();
    for (final state in ['active', null]) {
      final r = await s.call('ada', 'PATCH', '/admin/users/lea', {
        'schema': 1,
        'state': ?state,
        'scopes': all,
        'suspension': <String, Object?>{},
      });
      expect(r.status, 400, reason: '$state');
    }
  });

  test('a store that keeps no reason still freezes', () async {
    final kept = MemoryAccounts();
    final accounts = OwnAccounts(kept);
    final tokens = MemoryTokens();
    final running = await start(
      pairs: true,
      backups: true,
      auth: ServerAuth(accounts, tokens)..admin = accounts,
    );
    addTearDown(running.stop);
    for (final (name, scopes) in [
      ('lea', ['library']),
      ('ada', ['library', 'admin']),
    ]) {
      kept.insert(AccountInfo(name, scopes));
      tokens.insert(
        tokenHash('tok_$name'),
        TokenRecord(
          id: 'd_$name',
          account: name,
          device: name,
          scopes: scopes,
          created: 0,
        ),
      );
    }
    Future<Raw> patch(Map<String, Object?> more) => raw(
      running,
      'PATCH',
      '$api/admin/users/lea',
      headers: {'Authorization': 'Bearer tok_ada'},
      json: {'schema': 1, 'state': 'frozen', ...more},
    );
    final refused = await patch({
      'suspension': {'reason': 'Back soon.'},
    });
    expect(refused.status, 400, reason: refused.text);
    expect(kept.account('lea')?.frozen, isFalse);
    expect((await patch({'suspension': <String, Object?>{}})).status, 200);
    expect(kept.account('lea')?.frozen, isTrue);
  });

  test('a client reads the suspension, and its messages', () async {
    // [L-5.11-1] [L-5.11-8]
    final s = await Shelf.start();
    await freeze(s, {'reason': 'Back on Monday.', 'language': 'en'});
    final client = Client(s.running.url, IoTransport())..setToken('tok_lea');
    final said = await client.handshake();
    expect(said.account.state, 'frozen');
    final why = said.account.suspension!;
    expect(
      [why.of, why.reason, why.language, why.until],
      ['account', 'Back on Monday.', 'en', null],
    );
    expect((await client.messages()).items, isEmpty);
    // A later server's `of` does not fail
    final later = Account.fromJson({
      'state': 'frozen',
      'scopes': <Object?>[],
      'suspension': {'of': 'household'},
    });
    expect(later.suspension?.of, 'household');
  });
}
