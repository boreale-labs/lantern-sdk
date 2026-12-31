// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Saves between consoles (SPEC.md § 9.6): the specification's vectors, and what
// the client sends and reads back.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';
import 'vectors_test.dart' show list, map;

const String title = '0100ABCD00010000';

Uint8List hex(Object? text) => fromHex(text! as String)!;

Save entry(Map<String, Object?> from, {String? sealed, String id = 's_1'}) =>
    Save(
      platform: from['platform'] as String? ?? 'switch',
      titleId: from['title_id'] as String? ?? title,
      saveId: id,
      created: '2026-12-31T12:00:00Z',
      size: 1,
      sha256: from['sha256'] as String? ?? '0' * 64,
      parents: from['parents'] == null
          ? null
          : list(from['parents']).cast<String>(),
      sealed: sealed,
    );

void main() {
  final file = map(
    jsonDecode(File('../spec/vectors/save-lineage.json').readAsStringSync()),
  );

  test('the digests of what a save holds', () {
    for (final c in list(file['contents']).map(map)) {
      final files = [
        for (final MapEntry(:key, :value) in map(c['files']).entries)
          SaveFile.fromBytes(key, hex(value)),
      ];
      expect(
        saveContentSha256(files.reversed),
        c['content_sha256'],
        reason: '${c['name']}',
      );
    }
    final one = SaveFile.fromBytes('a', const [1]);
    for (final bad in [
      [one, one],
      [SaveFile('a', -1, one.sha256)],
      [const SaveFile('a', 1, 'ab')],
    ]) {
      expect(() => saveContentSha256(bad), throwsA(isA<DocumentException>()));
    }
  });

  test('the sealed block, made and read', () async {
    final key = await SaveKey.fromBytes(hex(file['save_key']));
    final v = map(file['sealed']);
    final from = map(v['entry']);
    final made = await sealSaveBytes(
      key,
      from['platform']! as String,
      from['title_id']! as String,
      utf8.encode(v['block']! as String),
      hex(v['file_key']),
      hex(v['wrap_nonce']),
    );
    expect(toBase64(made), v['sealed']);
    final block = (await readSaveBlock(
      key,
      entry(from, sealed: v['sealed']! as String),
    ))!;
    expect(jsonEncode(block.toJson()), v['block']);
    expect(block.name, 'Lea');

    final again = await sealSaveBlock(key, 'switch', title, block);
    expect(again, isNot(v['sealed']), reason: 'a new file key and nonce');
    final read = await readSaveBlock(key, entry(from, sealed: again));
    expect(read!.toJson(), block.toJson());

    final other = await SaveKey.fromBytes(List<int>.filled(32, 1));
    expect(await readSaveBlock(other, entry(from, sealed: again)), isNull);
    for (final bad in [null, 'not base64!', 'AAAA', 'A' * 4000]) {
      expect(await readSaveBlock(key, entry(from, sealed: bad)), isNull);
    }
    await expectLater(
      sealSaveBlock(
        key,
        'switch',
        title,
        SaveBlock(sha256: '0' * 64, name: 'é' * 600),
      ),
      throwsA(isA<DocumentException>()),
    );
  });

  test('the blocks a reader ignores', () async {
    final key = await SaveKey.fromBytes(hex(file['save_key']));
    for (final c in list(file['refused']).map(map)) {
      final from = {...map(c['entry'])};
      if (c['name'] == 'Of another title') {
        // The entry is this title's; the block was sealed for another
        expect(from['title_id'], title);
      }
      expect(
        await readSaveBlock(key, entry(from, sealed: c['sealed']! as String)),
        isNull,
        reason: '${c['name']}',
      );
    }
  });

  test('absent parents and an empty list are told apart', () async {
    final key = await SaveKey.fromBytes(hex(file['save_key']));
    for (final parents in <List<String>?>[null, const []]) {
      final sealed = await sealSaveBlock(
        key,
        'switch',
        title,
        SaveBlock(sha256: '0' * 64, parents: parents),
      );
      for (final listed in <List<String>?>[null, const []]) {
        final read = await readSaveBlock(
          key,
          entry({'parents': listed}, sealed: sealed),
        );
        expect(read != null, (parents == null) == (listed == null));
      }
    }
  });

  test('what a client concludes', () {
    for (final c in list(file['cases']).map(map)) {
      final entries = [
        for (final b in list(c['backups']).map(map))
          entry(b, id: b['save_id']! as String),
      ];
      final got = concludeSaves(entries, c['base'] as String?);
      final (word, of) = switch (got) {
        SaveSame(:final saveId) => ('same', saveId as Object),
        SaveNewer(:final saveId) => ('newer', saveId),
        SaveAsk(:final heads) => ('ask', heads),
      };
      expect(word, c['concludes'], reason: '${c['name']}');
      expect(of, c['of'], reason: '${c['name']}');
    }
    final many = SaveAsk([for (var i = 0; i < 10; i++) 's$i']);
    expect(many.parents, [for (var i = 0; i < 8; i++) 's$i']);
  });

  test('a person id is 32 hex digits, new each time', () {
    final one = newPersonId();
    expect(one, matches(RegExp(r'^[0-9a-f]{32}$')));
    expect(newPersonId(), isNot(one));
  });

  test('parents and sealed go with every way of sending a save', () async {
    final sealed = 'TFRO' * 40;
    final kept = {
      'schema': 1,
      ...map(list(example('saves')['saves']).first),
      'parents': <String>[],
      'sealed': sealed,
    };
    final transport = Scripted((request, i) {
      if (request.url.endsWith('/.well-known/lantern')) {
        return document(
          hello({
            'limits': {
              ...map(example('handshake')['limits']),
              'save_lineage': true,
              'saves_total_size': 2147483648,
            },
          }),
        );
      }
      if (Uri.parse(request.url).path.endsWith('/uploads')) {
        return document({
          'schema': 1,
          'upload': '$shelf/lantern/v1/uploads/u_1',
          'chunk_size': 1024,
          'offset': 0,
          'expires': '2027-01-01T00:00:00Z',
        }, status: 201);
      }
      if (request.method == 'GET') {
        return document({
          'schema': 1,
          'saves': [kept],
        });
      }
      return document(kept, status: 201);
    });
    final client = Client('$shelf/', transport, options());
    final limits = (await client.handshake()).limits!;
    expect((limits.saveLineage, limits.savesTotalSize), (true, 2147483648));

    final data = Uint8List(8);
    final key = await SaveKey.fromBytes(List<int>.filled(32, 3));
    for (final (parents, header) in <(List<String>?, String?)>[
      (null, null),
      (const [], 'none'),
      (const ['s_1', 's_2'], 's_1,s_2'),
    ]) {
      final meta = SaveMeta(
        parents: parents,
        sealed: parents == null ? null : sealed,
      );
      for (final send in [
        () => client.saveUpload(title, data, meta: meta),
        () => client.saveUploadEncrypted(title, data, key, meta: meta),
      ]) {
        await send();
        final headers = transport.sent.last.headers;
        expect(headers['Lantern-Save-Parents'], header);
        expect(headers['Lantern-Save-Sealed'], meta.sealed);
      }
      await client.uploadStart(title, data, meta: meta);
      final body = map(jsonDecode(utf8.decode(transport.sent.last.body)));
      expect(body.containsKey('parents'), parents != null);
      expect(body['parents'], parents);
      expect(body['sealed'], meta.sealed);
    }

    final listed = (await client.saves()).saves.single;
    expect(listed.parents, isEmpty);
    expect(listed.sealed, sealed);

    for (final bad in [
      SaveMeta(parents: [for (var i = 0; i < 9; i++) 's$i']),
      const SaveMeta(parents: ['s1', 's1']),
      const SaveMeta(parents: ['s 1']),
      const SaveMeta(sealed: 'é'),
    ]) {
      expect(bad.check, throwsA(isA<DocumentException>()));
    }
  });
}
