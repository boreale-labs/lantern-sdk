// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Permits, for when the server is away (SPEC.md § 27): the specification's
// vectors, on the side of the rules and of what a client keeps.

import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/src/offline.dart' show readOfflineMirrors;
import 'package:test/test.dart';

import 'support/offline_vectors.dart';

final String zero = '0' * 64;

void main() {
  final v = offlineVectors();
  final uid = v['uid']! as String;
  final time = v['time']! as int;
  final seeds = (v['key']! as Map<Object?, Object?>).cast<String, String>();
  final key = fromBase64(seeds['public_key']!)!;
  late SigningKey signer;
  setUpAll(() async {
    signer = await SigningKey.fromSeed(fromHex(seeds['seed']!)!);
  });

  // L-27.4-4
  test('a list and its tree', () {
    for (final c in cases(v, 'trees')) {
      final files = strings(c['files']);
      final proofs = strings(c['proofs']);
      final root = c['root']! as String;
      expect(filesRoot(files), root);
      for (final (i, file) in files.indexed) {
        expect(fileProof(files, file), proofs[i]);
        final (:place, :path) = readProof(proofs[i])!;
        expect(place, i);
        expect(proofLeads(file, i, files.length, path, root), isTrue);
        expect(proofLeads(zero, i, files.length, path, root), isFalse);
        expect(proofLeads(file, i, i, path, root), isFalse);
      }
      expect(() => fileProof(files, zero), throwsA(isA<DocumentException>()));
    }
    for (final wrong in [
      null, '', '0', '01;path=::', '0;path=:AA==:', '0;path=:A:', //
      '-1;path=::', '1' * 2000,
    ]) {
      expect(readProof(wrong), isNull, reason: wrong);
    }
  });

  // L-27.2-2 L-27.5-7 L-27.5-8 L-27.6-1 L-27.6-2 L-27.6-5
  test('what a client keeps, sends and does', () async {
    for (final c in cases(v, 'permits')) {
      final terms = PermitTerms(
        uid: uid,
        key: key,
        deviceKey: fromBase64(c['device_key']! as String)!,
        lifetime: v['lifetime']! as int,
        now: time,
      );
      expect(
        await permitProblem(c['permit'] as String?, strings(c['files']), terms),
        c['problem'],
        reason: '${c['name']}',
      );
    }
    for (final c in cases(v, 'cards')) {
      final vouched = await vouchedFor(
        c['card'] as String?,
        uid,
        key,
        peer: c['peer'] as String?,
        presented: c['presented_spki'] as String?,
        now: time,
      );
      expect(vouched, c['vouched_for'], reason: '${c['name']}');
    }
    for (final c in cases(v, 'server')) {
      final status = c['status'] as int?;
      final code = c['code'] as String?;
      expect(withoutServer(status, code).name, c['does'], reason: '$c');
      if (status != null) {
        final error = ProblemException(
          status: status,
          kind: ProblemKind.other,
          code: code,
        );
        expect(erasesPermit(error), c['does'] == 'erase', reason: '$c');
      }
    }
    expect(erasesPermit(const TransportException('no answer')), isFalse);
    for (final c in cases(v, 'holders')) {
      final step = afterHolder(
        c['status'] as int?,
        signedAt: c['signed_at']! as int,
        date: c['date'] as int?,
        again: c['again']! as bool,
      );
      expect(step.name, c['does'], reason: '$c');
    }
  });

  // L-27.1-1 L-27.3-1 L-27.4-6
  test('the statements are made again to the byte', () async {
    final text = v['permit']! as String;
    final permit = (await readPermit(text, uid, key))!;
    expect(await signPermit(signer, permit), text);
    await expectLater(
      signPermit(
        signer,
        PermitPayload(
          account: 'north',
          count: permit.count,
          exp: permit.exp,
          iat: permit.iat,
          key: permit.key,
          root: permit.root,
          uid: uid,
        ),
      ),
      throwsA(isA<DocumentException>()),
    );

    final vouched = cases(v, 'cards').first['card']! as String;
    final card = (await readCard(vouched, uid, key))!;
    expect(await signCard(signer, card), vouched);
    await expectLater(
      signCard(
        signer,
        CardPayload(
          exp: card.exp,
          iat: card.iat,
          peer: card.peer,
          spki: 'nope',
          uid: uid,
        ),
      ),
      throwsA(isA<DocumentException>()),
    );

    final said = object(cases(v, 'requests').first['withdrawn']);
    final withdrawn = (await readWithdrawn(said, uid, key))!;
    expect(await signWithdrawn(signer, uid, withdrawn), said);
    for (final wrong in [
      null, const <Object?>[], const <String, Object?>{}, //
      {...said, 'schema': 2},
    ]) {
      expect(await readWithdrawn(wrong, uid, key), isNull);
    }
  });

  // L-27.6-8
  test('a kept permit is read as it was written, and only whole', () async {
    final kept = (await KeptPermit.of(
      v['permit']! as String,
      uid: uid,
      serverKey: key,
      files: strings(cases(v, 'permits').first['files']),
      mirrors: [
        const OfflineMirror(url: 'https://north.example.org/lantern'),
        OfflineMirror(url: 'https://south.example.org', spki: 'ab' * 32),
      ],
      peers: true,
      asked: time,
    ))!;
    final text = jsonEncode(kept.toJson());
    final back = (await KeptPermit.fromJson(jsonDecode(text)))!;
    expect(jsonEncode(back.toJson()), text);
    expect((back.peers, back.asked, back.mirrors.length), (true, time, 2));
    final first = kept.files.first;
    expect((kept.lists(first), kept.lists(zero)), (true, false));
    final end = kept.says.exp;
    expect((kept.good(end - 1), kept.good(end)), (true, false));

    final device = await SigningKey.fromSeed(List.filled(32, 9));
    Future<Headers> sign(String sha) => kept.headers(
      device,
      sha256: sha,
      url: 'https://north.example.org/x',
      presented: null,
      created: 1793345400,
      nonce: 'n' * 22,
    );
    final headers = await sign(first);
    expect(headers[holderHeader], noCertificate);
    expect(headers[permitHeader], kept.permit);
    expect(
      headers['Signature-Input'],
      contains(
        '("@method" "@target-uri" "lantern-permit" "lantern-proof" '
        '"lantern-holder")',
      ),
    );
    await expectLater(sign(zero), throwsA(isA<DocumentException>()));

    Future<void> refused(String name, Object? value) async {
      final wrong = {...object(jsonDecode(text)), name: value};
      expect(await KeptPermit.fromJson(wrong), isNull, reason: name);
    }

    await refused('files', kept.files.sublist(1));
    await refused('uid', '0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23');
    await refused('key', toBase64(device.publicKey));
    await refused('schema', 2);
    expect(await KeptPermit.fromJson(null), isNull);
  });

  // L-27.1-5
  test('the mirrors a client may ask', () {
    final good = 'ab' * 32;
    final mirrors = readOfflineMirrors([
      'x',
      {'url': 'http://192.0.2.4/lantern'},
      {'url': 'https://north.example.org/lantern/', 'spki': good},
      {'url': 'https://south.example.org', 'spki': 'nope'},
      {'url': 'https://up.example.org', 'spki': 5},
      {'url': 'https://east.example.org?x=1'},
      {'url': 'https://west.example.org'},
    ]);
    expect(
      [for (final m in mirrors) (m.url, m.spki)],
      [
        ('https://north.example.org/lantern', good),
        ('https://west.example.org', null),
      ],
    );
    expect(readOfflineMirrors(null), isEmpty);
  });
}
