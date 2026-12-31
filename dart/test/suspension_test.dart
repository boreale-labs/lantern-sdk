// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A suspended console is recognised when it pairs again (SPEC.md § 5.4, § 5.8,
// § 5.11): the key a client keeps, and what a server refuses it.

import 'dart:async';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'server_families_test.dart' show tokenOf;
import 'support/served.dart';

/// A store of an application's own, without [Holds].
final class OwnTokens implements Tokens {
  final MemoryTokens _kept = MemoryTokens();

  @override
  void insert(String hash, TokenRecord record) => _kept.insert(hash, record);
  @override
  TokenRecord? find(String hash) => _kept.find(hash);
  @override
  List<(String, TokenRecord)> list() => _kept.list();
  @override
  bool revoke(String hash) => _kept.revoke(hash);
  @override
  TokenRecord? update(
    String hash, {
    String? device,
    ClientApp? app,
    int? lastUsed,
  }) => _kept.update(hash, device: device, app: app, lastUsed: lastUsed);
}

/// Suspends the device of the key [key], as a server's owner does.
Future<String> suspend(Tokens tokens, SigningKey key) async {
  for (final (hash, r) in await tokens.list()) {
    if (r.key != null && '${r.key}' == '${key.publicKey}') {
      await tokens.insert(
        hash,
        TokenRecord(
          id: r.id,
          account: r.account,
          device: r.device,
          scopes: r.scopes,
          created: r.created,
          expires: r.expires,
          key: r.key,
          suspended: true,
        ),
      );
      return r.id;
    }
  }
  throw StateError('no device of this key');
}

Future<SigningKey> newKey(int fill) =>
    SigningKey.fromSeed(Uint8List(32)..fillRange(0, 32, fill));

Matcher refused(int status, String code) => throwsA(
  isA<ProblemException>()
      .having((e) => e.status, 'status', status)
      .having((e) => e.problem?.code, 'code', code),
);

void main() {
  group('the key a client keeps (L-5.4-17, L-5.4-18)', () {
    final seed = SigningKey.fromSeed(Uint8List(32)).then((k) => k.seedBase64);
    Future<KeptKey> kept({String? spki}) async => KeptKey(
      uid: 'shelf',
      url: 'https://shelf.example.org/',
      seed: await seed,
      spki: spki,
    );

    test('serves the same uid at the same origin', () async {
      final key = await kept();
      expect(key.serves('shelf', 'https://SHELF.example.org:443/x'), isTrue);
      expect(key.serves('other', 'https://shelf.example.org/'), isFalse);
      expect(key.serves('shelf', 'https://other.example.org/'), isFalse);
      expect(key.serves('shelf', 'http://shelf.example.org/'), isFalse);
    });

    test('serves the same uid over the pinned key, elsewhere', () async {
      final key = await kept(spki: 'AB' * 32);
      const moved = 'https://192.0.2.7/';
      expect(key.serves('shelf', moved, 'ab' * 32), isTrue);
      expect(key.serves('shelf', moved, 'cd' * 32), isFalse);
      expect(key.serves('shelf', moved), isFalse);
      expect(key.serves('other', moved, 'ab' * 32), isFalse);
    });
  });

  group('pairing again (L-5.4-17, L-5.11-11)', () {
    late Running running;

    Future<void> run({Tokens? tokens}) async {
      final accounts = MemoryAccounts()
        ..insert(const AccountInfo('mila', ['library']));
      running = await start(
        pairs: true,
        auth: tokens == null
            ? null
            : (ServerAuth(accounts, tokens, pairInterval: 1)..admin = accounts),
        backups: true,
      );
      addTearDown(running.stop);
    }

    Client newClient() => Client(running.url, IoTransport());

    Tokens tokens() => running.auth!.tokens;
    AccountAdmin admin() => running.auth!.admin!;

    Future<String> invite() async {
      final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      await admin().createInvitation(
        AccountInvitation(
          id: 'i_1',
          code: 'ABCD-EFGH-JKMN-PQRS',
          user: 'mila',
          scopes: const ['library'],
          expires: now + 3600,
          devices: 10,
          created: now,
        ),
      );
      return 'ABCD-EFGH-JKMN-PQRS';
    }

    Future<int> used() async => (await admin().invitations()).single.used;

    /// A console that paired with [key], was suspended and signed out; its
    /// former id.
    Future<String> gone(SigningKey key) async {
      final device = newClient();
      final asked = await device.pair('console', ['library'], key: key);
      await running.server.approvePairing(
        running.server.pairings().single.id,
        'mila',
      );
      expect(await device.pollPairing(asked), isNotNull);
      final id = await suspend(tokens(), key);
      expect(await device.signOut(), isTrue);
      return id;
    }

    /// Asks with [key], and gives the pairing that waits.
    Future<String> ask(SigningKey key) async {
      await newClient().pair('console', ['library'], key: key);
      return running.server.pairings().single.id;
    }

    test('the kept key is for this server alone (L-5.4-17)', () async {
      await run();
      final client = newClient();
      final key = await newKey(1);
      KeptKey kept({String uid = demoUid, String? url}) =>
          KeptKey(uid: uid, url: url ?? running.url, seed: key.seedBase64);
      expect((await client.reusableKey(kept()))?.keyid, key.keyid);
      expect(await client.reusableKey(kept(uid: 'other')), isNull);
      expect(
        await client.reusableKey(kept(url: 'https://other.example.org/')),
        isNull,
      );
      expect(await client.reusableKey(null), isNull);
    });

    test('is held after sign-out, until released (L-5.11-11)', () async {
      await run();
      final key = await newKey(2);
      final id = await gone(key);
      final held = tokens() as Holds;
      final hold = (await held.holds()).single;
      expect([hold.id, hold.account, hold.device], [id, 'mila', 'console']);
      expect(hold.key, key.publicKey);

      // By an invitation, refused before it is spent
      final code = await invite();
      await expectLater(
        newClient().pair('console', ['library'], key: key, invitation: code),
        refused(403, 'account_frozen'),
      );
      expect(await used(), 0);

      // By an approval, of the application's pages or of the admin API
      final waiting = await ask(key);
      await expectLater(
        running.server.approvePairing(waiting, 'mila'),
        throwsA(
          isA<ServerProblem>()
              .having((e) => e.status, 'status', 409)
              .having((e) => e.code, 'code', 'conflict'),
        ),
      );
      final phone = tokenOf(running, 'phone', ['library', 'admin']);
      final answer = await raw(
        running,
        'POST',
        '$demoBase/v1/admin/pairings/$waiting',
        headers: {'Authorization': 'Bearer $phone'},
        json: {'schema': 1, 'decision': 'approve', 'user': 'mila'},
      );
      expect(answer.status, 409, reason: answer.text);
      expect(answer.json['code'], 'conflict');
      expect(running.server.pairings(), hasLength(1), reason: 'still waits');

      expect(await held.releaseHold(id), isTrue);
      expect(await held.releaseHold(id), isFalse);
      await running.server.approvePairing(waiting, 'mila');
    });

    test('an administrator who revokes holds nothing (L-5.11-11)', () async {
      await run();
      final key = await newKey(3);
      final asked = await ask(key);
      await running.server.approvePairing(asked, 'mila');
      final id = await suspend(tokens(), key);
      // Suspended and still paired
      final again = await ask(key);
      await expectLater(
        running.server.approvePairing(again, 'mila'),
        throwsA(isA<ServerProblem>().having((e) => e.status, 'status', 409)),
      );
      expect(await running.server.revokeDevice(id), isTrue);
      await running.server.approvePairing(again, 'mila');
    });

    test('deleting the account ends its holds (L-5.11-11)', () async {
      await run();
      await gone(await newKey(4));
      await running.server.deleteAccount('mila');
      expect(await (tokens() as Holds).holds(), isEmpty);
    });

    test('a store without holds answers from its devices', () async {
      await run(tokens: OwnTokens());
      final key = await newKey(5);
      final asked = await ask(key);
      await running.server.approvePairing(asked, 'mila');
      await suspend(tokens(), key);
      final code = await invite();
      await expectLater(
        newClient().pair('console', ['library'], key: key, invitation: code),
        refused(403, 'account_frozen'),
      );
      expect(await used(), 0);
      // Signed out, it is forgotten
      final (_, record) = (await tokens().list()).single;
      await running.server.revokeDevice(record.id);
      await newClient().pair(
        'console',
        ['library'],
        key: key,
        invitation: code,
      );
      expect(await used(), 1);
    });
  });

  test('a suspended key counts after its token expired (L-5.11-11)', () {
    final tokens = MemoryTokens()
      ..insert(
        'h',
        TokenRecord(
          id: 'd_1',
          account: 'mila',
          device: 'console',
          scopes: const ['library'],
          created: 0,
          expires: 1,
          key: Uint8List(32),
          suspended: true,
        ),
      );
    expect(tokens.keySuspended(Uint8List(32)), isTrue);
    tokens.hold(
      const TokenRecord(
        id: 'd_2',
        account: 'mila',
        device: 'no key',
        scopes: ['library'],
        created: 0,
        suspended: true,
      ),
    );
    expect(tokens.holds(), isEmpty);
  });
}
