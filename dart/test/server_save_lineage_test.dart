// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What the server keeps of a backup's line (SPEC.md § 9.6): parents and sealed,
// the heads and each device's newest, the account's bound, and a store that
// cannot keep any of it.

import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'server_families_test.dart' show list, map, tokenOf;
import 'server_saves_test.dart' show api, auth, post, sealed, title, zip;
import 'support/served.dart';

/// A store that knows nothing of lineage.
final class Plain implements SaveStore {
  final MemorySaves _inner = MemorySaves();

  @override
  List<Save> saves(String user) => _inner.saves(user);
  @override
  LibraryFile? archive(String user, String saveId) =>
      _inner.archive(user, saveId);
  @override
  void keep(String user, Save save, Uint8List data) =>
      _inner.keep(user, save, data);
  @override
  bool dropSave(String user, String saveId) => _inner.dropSave(user, saveId);
  @override
  void openUpload(UploadSession session) => _inner.openUpload(session);
  @override
  UploadSession? upload(String id) => _inner.upload(id);
  @override
  List<UploadSession> uploads() => _inner.uploads();
  @override
  int append(String id, Uint8List data) => _inner.append(id, data);
  @override
  (String, Uint8List) uploadDigest(String id) => _inner.uploadDigest(id);
  @override
  void keepUpload(String id, Save save) => _inner.keepUpload(id, save);
  @override
  void abandon(String id) => _inner.abandon(id);
  @override
  void forget(String user) => _inner.forget(user);
}

const String keyId = '0123456789abcdef';

String block(String id, {int size = 88, String magic = 'LTNSEAL1'}) =>
    toBase64([...utf8.encode(magic), ...fromHex(id)!, ...Uint8List(size)]);

void main() {
  late Running running;
  late String token;

  Future<void> run({
    SaveStore? store,
    int kept = 2,
    int size = 4096,
    int total = 1 << 20,
  }) async {
    running = await start(
      pairs: true,
      backups: true,
      saveStore: store,
      saveLimits: SaveLimits(
        body: size < 1024 ? size : 1024,
        size: size,
        kept: kept,
        chunk: size,
        total: total,
      ),
    );
    addTearDown(running.stop);
    token = tokenOf(running, 'console', ['library', 'saves']);
  }

  Future<Map<String, Object?>> send(String? parents, {String? as}) async {
    final made = await post(
      running,
      as ?? token,
      zip(1),
      extra: {'Lantern-Save-Parents': ?parents},
    );
    expect(made.status, 201, reason: made.text);
    return made.json;
  }

  Future<List<Map<String, Object?>>> listed() async {
    final got = await raw(running, 'GET', '$api/saves', headers: auth(token));
    return [for (final s in list(got.json['saves'])) map(s)];
  }

  Future<Set<Object?>> ids() async => {
    for (final s in await listed()) s['save_id'],
  };

  Future<Map<String, Object?>> limits() async => map(
    (await raw(running, 'GET', '$api/', headers: auth(token))).json['limits'],
  );

  Future<Raw> open(Uint8List data, [Map<String, Object?> more = const {}]) =>
      raw(
        running,
        'POST',
        '$api/saves/$title/uploads',
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
        json: {
          'schema': 1,
          'size': data.length,
          'sha256': sha256Hex(data),
          ...more,
        },
      );

  Future<Raw> patch(Object? url, Uint8List data) => raw(
    running,
    'PATCH',
    url! as String,
    headers: {
      ...auth(token),
      'Content-Type': 'application/offset+octet-stream',
      'Upload-Offset': '0',
      'Content-Digest': contentDigest(data),
    },
    body: data,
  );

  test('the handshake says so, the total never below save_size', () async {
    await run(total: 100);
    final seen = await limits();
    expect(seen['save_lineage'], true);
    expect(seen['saves_total_size'], 4096);
    expect(const SaveLimits().total, 2 << 30);
  });

  test('parents and sealed are kept and given back as sent', () async {
    await run(kept: 10);
    expect(await send(null), isNot(contains('parents')));
    expect((await send('none'))['parents'], isEmpty);
    expect((await send('s_gone, s_2'))['parents'], ['s_gone', 's_2']);
    final made = await post(
      running,
      token,
      sealed(keyId),
      extra: {
        'Lantern-Save-Encryption': 'lantern-save-e2e-1; key_id=$keyId',
        'Lantern-Save-Sealed': block(keyId),
      },
    );
    expect(made.status, 201, reason: made.text);
    expect(made.json['sealed'], block(keyId));
    final all = await listed();
    expect(all.map((s) => s['parents']), contains(equals(<String>[])));
    expect(all.map((s) => s['sealed']), contains(block(keyId)));
    expect(all.toString(), isNot(contains('device_id')));

    final data = zip(2);
    final opened = await open(data, {
      'parents': ['s_1'],
    });
    expect(opened.status, 201, reason: opened.text);
    final done = await patch(opened.json['upload'], data);
    expect(done.status, 201, reason: done.text);
    expect(done.json['parents'], ['s_1']);
  });

  test('every encrypted send seals its block itself', () async {
    await run(kept: 10, size: 4096);
    final client = clientOf(running)
      ..setToken(tokenOf(running, 'phone', ['library', 'saves']));
    final key = await SaveKey.fromBytes(List<int>.filled(32, 5));
    final data = Uint8List.fromList(List<int>.generate(100, (i) => i));
    const meta = SaveMeta(
      parents: ['s_1'],
      block: SaveBlock(name: 'Lea'),
    );
    for (final send in [
      () => client.saveUploadEncrypted(title, data, key, meta: meta),
      () => client.saveUploadEncryptedResumable(title, data, key, meta: meta),
      () => client.saveUploadEncryptedResumableFrom(
        title,
        data.length,
        (start, end) async => Uint8List.sublistView(data, start, end),
        key,
        meta: meta,
      ),
    ]) {
      final save = await send();
      final block = (await readSaveBlock(key, save))!;
      expect((block.name, block.sha256), ('Lea', save.sha256));
      expect(block.parents, ['s_1']);
    }
    for (final refused in [
      () => client.saveUpload(title, data, meta: meta),
      () => client.uploadStart(title, data, meta: meta),
      () => client.saveUploadEncrypted(
        title,
        data,
        key,
        meta: const SaveMeta(sealed: 'TFRO', block: SaveBlock()),
      ),
    ]) {
      await expectLater(refused(), throwsA(isA<DocumentException>()));
    }
  });

  test('another form is a 400 that keeps nothing', () async {
    await run(kept: 10);
    final encrypted = {
      'Lantern-Save-Encryption': 'lantern-save-e2e-1; key_id=$keyId',
    };
    for (final (data, headers) in [
      (
        zip(1),
        {
          'Lantern-Save-Parents': [for (var i = 0; i < 9; i++) 's$i'].join(','),
        },
      ),
      (zip(1), {'Lantern-Save-Parents': 's1,s1'}),
      (zip(1), {'Lantern-Save-Parents': 's 1'}),
      (zip(1), {'Lantern-Save-Parents': ''}),
      (zip(1), {'Lantern-Save-Sealed': block(keyId)}),
      (sealed(keyId), {...encrypted, 'Lantern-Save-Sealed': 'nope!'}),
      (sealed(keyId), {...encrypted, 'Lantern-Save-Sealed': 'A' * 1540}),
      (
        sealed(keyId),
        {...encrypted, 'Lantern-Save-Sealed': block(keyId, size: 87)},
      ),
      (sealed(keyId), {...encrypted, 'Lantern-Save-Sealed': block('1' * 16)}),
      (
        sealed(keyId),
        {...encrypted, 'Lantern-Save-Sealed': block(keyId, magic: 'LTNE2E01')},
      ),
    ]) {
      final got = await post(running, token, data, extra: headers);
      expect(got.status, 400, reason: '$headers ${got.text}');
    }
    expect(
      (await open(zip(1), {
        'parents': ['s1', 's1'],
      })).status,
      400,
    );
    expect(await listed(), isEmpty);
  });

  test('a head and each device newest are never dropped', () async {
    await run();
    final other = tokenOf(running, 'tablet', ['library', 'saves']);
    final theirs = (await send(null, as: other))['save_id']! as String;
    final base = (await send('none'))['save_id']! as String;
    final fork = (await send(base))['save_id']! as String;
    var tip = base;
    for (var i = 0; i < 3; i++) {
      tip = (await send(tip))['save_id']! as String;
    }
    expect(await ids(), {theirs, fork, tip});
  });

  test('an account full is a 413 that keeps and drops nothing', () async {
    await run(kept: 10, size: 1024, total: 1024);
    final size = zip(1).length;
    for (var i = 0; i < 1024 ~/ size; i++) {
      await send('none');
    }
    final before = await ids();
    final refused = await post(running, token, zip(1));
    expect(refused.status, 413, reason: refused.text);
    expect(refused.json['code'], 'too_large');
    expect((await open(zip(1))).status, 413);
    expect(await ids(), before);
  });

  test('an account filled during an upload: 413 at its last chunk', () async {
    await run(kept: 10, size: 1024, total: 1024);
    final data = zip(2, size: 600);
    final opened = await open(data);
    expect(opened.status, 201, reason: opened.text);
    await send(null);
    await send(null);
    await send(null);
    final before = await ids();
    final last = await patch(opened.json['upload'], data);
    expect(last.status, 413, reason: last.text);
    expect(await ids(), before);
    expect((await patch(opened.json['upload'], data)).status, 404);
  });

  test('what the limit per title drops makes room', () async {
    await run(kept: 2, size: 420, total: 420);
    for (var i = 0; i < 5; i++) {
      await send(null, as: token);
    }
    expect(await ids(), hasLength(2));
  });

  test('a store that cannot keep lineage works as before', () async {
    await run(store: Plain());
    final seen = await limits();
    expect(seen, isNot(contains('save_lineage')));
    expect(seen['saves_total_size'], 1 << 20);
    final first = await send('none');
    expect(first, isNot(contains('parents')));
    await send('s1,s1'); // neither read nor kept
    await send(null);
    expect(await ids(), hasLength(2));
    expect(await ids(), isNot(contains(first['save_id'])));
    final data = zip(3);
    final opened = await open(data, {'parents': <String>[]});
    final done = await patch(opened.json['upload'], data);
    expect(done.status, 201, reason: done.text);
    expect(done.json, isNot(contains('parents')));
  });
}
