// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// One account's devices together (SPEC.md § 28): the group key and what a
// reader concludes (vectors/groups.json), the server's letterbox, and two
// consoles through it.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'support/served.dart';

final Map<String, Object?> _vectors =
    jsonDecode(File('../spec/vectors/groups.json').readAsStringSync())
        as Map<String, Object?>;

List<Map<String, Object?>> _section(String name) =>
    (_vectors[name]! as List<Object?>).cast<Map<String, Object?>>();

const String _homebrew = 'org.example.frostline';
const List<String> _scopes = ['library', 'saves', 'groups'];

Uint8List _hex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

Future<SaveKey> _saveKey([String? hex]) => SaveKey.fromBytes(
  hex == null ? List<int>.generate(32, (i) => i) : _hex(hex),
);

Future<GroupKey> _keyOf(Map<String, Object?> c) async => GroupKey.fromSaveKey(
  await _saveKey(c['save_key']! as String),
  c['homebrew']! as String,
);

Future<SealedDocument> _sealed(
  GroupKey key,
  String device,
  int seq, [
  String name = 'presence',
]) => key.seal(
  device,
  name,
  seq,
  name == 'presence'
      ? groupPresence('a1', 60)
      : groupDocument('a1', {'schema': 1, 'used_min': 42}),
);

Matcher _problem(int status, String code) => throwsA(
  isA<ProblemException>()
      .having((e) => e.status, 'status', status)
      .having((e) => e.code, 'code', code),
);

/// A device of [user] bound to a key, and its client.
Future<Client> _console(Running running, String user, int seed) async {
  final key = await SigningKey.fromSeed(List<int>.filled(32, seed));
  final client = clientOf(running);
  final pairing = await client.pair('Test console', _scopes, key: key);
  await running.server.approvePairing(
    running.server.pairings().single.id,
    user,
  );
  await Future<void>.delayed(const Duration(milliseconds: 1100));
  await client.pollPairing(pairing);
  await client.handshake();
  return client;
}

Future<Running> _start({GroupStore? groups, bool encrypted = true}) async {
  final running = await start(
    pairs: true,
    backups: true,
    groups: groups,
    encrypted: encrypted,
  );
  addTearDown(running.stop);
  for (final user in ['lea', 'noa']) {
    running.accounts.insert(AccountInfo(user, _scopes));
  }
  return running;
}

Future<String> _deviceId(Client client) async =>
    (await client.groupExchange(_homebrew)).devices.first.deviceId;

void main() {
  test('the group key', () async {
    for (final c in _section('keys')) {
      final key = await _keyOf(c);
      expect(key.key, _hex(c['group_key']! as String));
      expect(key.keyId, c['key_id']);
      expect('$key', isNot(contains(c['group_key']! as String)));
      final alone = GroupKey(key.homebrew, key.key, key.keyId); // L-28-15
      expect(alone.key, key.key);
    }
  });

  test('sealed documents, and their plaintext (L-28-18, L-28-20)', () async {
    for (final c in _section('sealed')) {
      final key = await _keyOf(c);
      final device = c['device_id']! as String;
      final name = c['document']! as String;
      final seq = c['seq']! as int;
      final plain = utf8.encode(c['plaintext']! as String);
      final sent = await key.seal(
        device,
        name,
        seq,
        plain,
        nonce: _hex(c['nonce']! as String),
      );
      expect(base64.encode(sent.sealed), c['sealed']);
      expect(
        await key.openText(device, name, seq, c['sealed']! as String),
        plain,
      );
      expect(groupKeyIdOf(sent.sealed), key.keyId);
      final said = jsonDecode(c['plaintext']! as String) as Map;
      final member = said['member'] as String;
      final every = said['every'] as int?;
      final doc = (said['doc'] as Map?)?.cast<String, Object?>();
      expect(
        every != null
            ? groupPresence(member, every)
            : groupDocument(member, doc),
        plain,
      );
      final read = readGroupPlaintext(name, Uint8List.fromList(plain))!;
      expect((read.member, read.every), (member, every));
      expect(read.doc, doc);
    }
  });

  test('what does not open (L-28-18)', () async {
    for (final c in _section('refused')) {
      final key = await _keyOf(c);
      await expectLater(
        key.openText(
          c['device_id']! as String,
          c['document']! as String,
          c['seq']! as int,
          c['sealed']! as String,
        ),
        throwsA(isA<RefusedBackupException>()),
        reason: c['name']! as String,
      );
    }
  });

  test('a new nonce each time (L-28-16)', () async {
    final key = await GroupKey.fromSaveKey(await _saveKey(), _homebrew);
    final one = await key.seal('d_1', 'state', 1, [1]);
    final two = await key.seal('d_1', 'state', 1, [1]);
    expect(one.sealed.sublist(16, 40), isNot(two.sealed.sublist(16, 40)));
  });

  test('a document read as absent (L-28-20)', () {
    for (final plain in [
      'not json',
      '{"schema":2,"member":"a1","doc":null}',
      '{"schema":1,"member":"A B","doc":null}',
      '{"schema":1,"member":"a1"}',
      '{"schema":1,"member":"a1","doc":3}',
    ]) {
      expect(readGroupPlaintext('state', utf8.encode(plain)), isNull);
    }
    expect(
      readGroupPlaintext(
        'presence',
        utf8.encode('{"schema":1,"member":"a1","every":29}'),
      ),
      isNull,
    );
  });

  test('what a reader concludes (L-28-21, L-28-22, L-28-24, L-28-26, '
      'L-28-27, L-28-28, L-28-31, L-28-33, L-28-34, L-28-40)', () {
    for (final c in _section('takes')) {
      expect(takesSeq(c['highest'] as int?, c['seq']! as int), c['takes']);
    }
    for (final c in _section('seqs')) {
      expect(nextSeq(c['last'] as int?, c['now']! as int), c['seq']);
    }
    for (final c in _section('aways')) {
      expect(isAway(c['every']! as int, c['quiet'] as num?), c['away']);
    }
    for (final c in _section('resends')) {
      expect(
        toResend(
          (c['sent']! as Map).cast<String, int>(),
          (c['listed']! as Map).cast<String, int>(),
        ),
        c['again'],
      );
    }
    for (final c in _section('answers')) {
      expect(
        readGroupAnswer(
          c['status'] as int?,
          c['code'] as String?,
          tookPart: c['took_part']! as bool,
          offered: c['offered'] as int?,
        ),
        c['is'],
        reason: c['name']! as String,
      );
    }
    for (final c in _section('members')) {
      expect(
        judgeMember(
          (c['confirmed']! as List).cast<String>(),
          (c['devices']! as Map).cast<String, String>(),
          c['own']! as String,
          c['member']! as String,
          c['device_id']! as String,
        ),
        c['does'],
        reason: c['name']! as String,
      );
    }
    for (final c in _section('minutes')) {
      expect(
        dayCount(c['taken'] as int?, (c['told']! as List).cast<int?>()),
        c['keeps'],
        reason: c['name']! as String,
      );
    }
  });

  test('two consoles (L-28-6, L-28-7, L-28-8)', () async {
    final running = await _start();
    final key = await GroupKey.fromSaveKey(await _saveKey(), _homebrew);
    final salon = await _console(running, 'lea', 1);
    final kid = await _console(running, 'lea', 2);
    final other = await _console(running, 'noa', 3);
    expect(await salon.groupsOpen(), isTrue);
    final first = await salon.groupExchange(_homebrew);
    expect(first.devices.single.current, isTrue);
    expect(first.devices.single.documents, isEmpty);
    final salonId = first.devices.single.deviceId;
    final answer = await salon.groupExchange(
      _homebrew,
      documents: [
        await _sealed(key, salonId, 100),
        await _sealed(key, salonId, 101, 'day'),
      ],
      since: first.since,
    );
    expect(
      {
        for (final d in answer.devices.first.documents)
          d.name: (d.seq, d.sealed),
      },
      {'presence': (100, null), 'day': (101, null)},
    );
    final taken = await kid.groupExchange(_homebrew);
    final theirs = taken.devices[1];
    expect((theirs.deviceId, theirs.current), (salonId, false));
    expect(theirs.seen, endsWith(':00Z'));
    final opened = {
      for (final d in theirs.documents)
        d.name: readGroupPlaintext(
          d.name,
          await key.openText(salonId, d.name, d.seq, d.sealed!),
        )!,
    };
    expect(opened['presence']!.every, 60);
    expect(opened['day']!.doc, {'schema': 1, 'used_min': 42});

    Future<List<int>> since(String token) async => [
      for (final d in (await kid.groupExchange(
        _homebrew,
        since: token,
      )).devices[1].documents)
        d.seq,
    ];

    // Nothing new: listed, without documents. An older turn is ignored.
    await salon.groupExchange(
      _homebrew,
      documents: [await _sealed(key, salonId, 99)],
    );
    expect(await since(taken.since), isEmpty);
    await salon.groupExchange(
      _homebrew,
      documents: [await _sealed(key, salonId, 102)],
    );
    expect(await since(taken.since), [102]);
    expect(await since('g_9999999999999999'), hasLength(2)); // unknown: all
    expect(await since('nonsense'), hasLength(2));
    // Another account's
    expect((await other.groupExchange(_homebrew)).devices, hasLength(1));
    await salon.groupLeave(_homebrew);
    expect((await kid.groupExchange(_homebrew)).devices, hasLength(1));
    await salon.groupExchange(
      _homebrew,
      documents: [await _sealed(key, salonId, 103)],
    );
    await kid.groupErase(_homebrew);
    final left = await salon.groupExchange(_homebrew);
    expect(left.devices.single.documents, isEmpty);
  });

  test('who is offered it (L-28-1, L-28-2)', () async {
    final running = await _start();
    running.accounts.insert(const AccountInfo('mira', _scopes));
    running.tokens.insert(
      tokenHash('fictional-token-without-a-key-0123456789'),
      TokenRecord(
        id: 'd_bearer',
        account: 'mira',
        device: 'console',
        scopes: _scopes,
        created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
      ),
    );
    const headers = {
      'Authorization': 'Bearer fictional-token-without-a-key-0123456789',
    };
    final hello = await raw(
      running,
      'GET',
      '/.well-known/lantern',
      headers: headers,
    );
    expect((hello.json['features']! as Map)['groups'], 0);
    final refused = await raw(
      running,
      'POST',
      '/api/lantern/v1/groups/$_homebrew',
      headers: headers,
      json: {'schema': 1, 'documents': <Object>[]},
    );
    expect(refused.status, 403);

    // Without the save key's family
    final plain = await _start(encrypted: false);
    final console = await _console(plain, 'lea', 1);
    expect(await console.offers('groups'), isFalse);
    await expectLater(
      console.groupExchange(_homebrew),
      throwsA(isA<DocumentException>()),
    );
    await expectLater(
      console.groupLeave(_homebrew),
      throwsA(isA<DocumentException>()),
    );
  });

  test('the owner and the accesses (L-28-5, L-28-12)', () async {
    final store = MemoryGroups();
    final running = await _start(groups: store);
    final server = running.server;
    final key = await GroupKey.fromSaveKey(await _saveKey(), _homebrew);
    final salon = await _console(running, 'lea', 1);
    final kid = await _console(running, 'lea', 2);
    final other = await _console(running, 'noa', 3);
    final salonId = await _deviceId(salon);
    final kidId = await _deviceId(kid);
    for (final (client, id) in [(salon, salonId), (kid, kidId)]) {
      await client.groupExchange(
        _homebrew,
        documents: [await _sealed(key, id, 1)],
      );
    }
    server.groupsNew = false;
    await other.handshake();
    expect(await other.groupsOpen(), isFalse);
    expect(other.hello!.limits!.groupsNew, isFalse);
    final otherId = await _deviceId(other); // it still reads
    await expectLater(
      other.groupExchange(
        _homebrew,
        documents: [await _sealed(key, otherId, 1)],
      ),
      _problem(403, 'forbidden'),
    );
    // One that takes part goes on
    await salon.groupExchange(
      _homebrew,
      documents: [await _sealed(key, salonId, 2)],
    );
    expect(await server.revokeDevice(salonId), isTrue);
    expect([for (final d in store.documents('lea')) d.device], [kidId]);
    // Revoked past the server: swept at the account's next exchange
    server.groupsNew = true;
    final third = await _console(running, 'lea', 4);
    final thirdId = await _deviceId(third);
    await third.groupExchange(
      _homebrew,
      documents: [await _sealed(key, thirdId, 1)],
    );
    for (final (hash, record) in running.tokens.list()) {
      if (record.id == thirdId) {
        running.tokens.revoke(hash);
      }
    }
    await kid.groupExchange(_homebrew);
    expect([for (final d in store.documents('lea')) d.device], [kidId]);
    await kid.signOut();
    expect(store.users(), isEmpty);
    final again = await _console(running, 'lea', 5);
    final againId = await _deviceId(again);
    Future<void> send() async => again.groupExchange(
      _homebrew,
      documents: [await _sealed(key, againId, 1)],
    );
    await send();
    await server.setGroupsOn(false);
    expect(store.users(), isEmpty);
    await again.handshake();
    expect(await again.offers('groups'), isFalse);
    await server.setGroupsOn(true);
    await again.handshake();
    await send();
    final admin = await _console(running, 'mila', 6);
    expect((await admin.groupExchange(_homebrew)).devices, hasLength(1));
    await server.deleteAccount('lea');
    expect(store.users(), isEmpty);
  });

  test('the limits (L-28-9, L-28-10)', () async {
    final running = await _start();
    final saveKey = await _saveKey();
    final key = await GroupKey.fromSaveKey(saveKey, _homebrew);
    final salon = await _console(running, 'lea', 1);
    final device = await _deviceId(salon);
    await salon.groupExchange(
      _homebrew,
      documents: [
        for (var i = 0; i < 16; i++) await _sealed(key, device, 1, 'n$i'),
      ],
    );
    await expectLater(
      salon.groupExchange(
        _homebrew,
        documents: [await _sealed(key, device, 1, 'one_more')],
      ),
      _problem(413, 'too_large'),
    );
    for (var i = 0; i < 7; i++) {
      final other = await GroupKey.fromSaveKey(saveKey, '$_homebrew-$i');
      await salon.groupExchange(
        other.homebrew,
        documents: [await _sealed(other, device, 1)],
      );
    }
    final ninth = await GroupKey.fromSaveKey(saveKey, 'org.example.ninth');
    await expectLater(
      salon.groupExchange(
        ninth.homebrew,
        documents: [await _sealed(ninth, device, 1)],
      ),
      _problem(413, 'too_large'),
    );
    await expectLater(
      salon.groupExchange(
        _homebrew,
        documents: [SealedDocument('state', 1, Uint8List(60))],
      ),
      throwsA(isA<DocumentException>()),
    );
    await expectLater(
      key.seal(device, 'state', 1, Uint8List(16384)),
      throwsA(isA<DocumentException>()),
    );
    await expectLater(
      salon.groupExchange('../x'),
      throwsA(isA<DocumentException>()),
    );
  });

  test('a service off until proposed, never required (L-5.12-1)', () async {
    final running = await _start();
    final server = running.server;
    Future<Object?> asks() async =>
        (await raw(running, 'GET', '/.well-known/lantern')).json['asks'];
    expect((await asks() as Map?)?['services'], isNull);
    server.services = {'groups': ServiceLevel.proposed};
    final said = await asks() as Map;
    expect(said['services'], {
      'required': <Object>[],
      'proposed': ['groups'],
    });
    expect(servicesPlan(said, ['groups']).pair, isTrue);
    expect(
      () => server.services = {'groups': ServiceLevel.required},
      throwsA(isA<DocumentException>()),
    );
  });
}
