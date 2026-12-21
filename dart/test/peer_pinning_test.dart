// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A peer's connection (SPEC.md § 19.5 and § 19.6): the test vectors of
// `vectors/peer-pinning.json`, the `spki` a peer announces in its reply and in
// its TXT record, and the answers of the peer's side.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

const String keyA =
    '79315e024cf7f6e0f2553884fd098ac59df2e2a72f139d8e03b6ee62a2d13fd0';

Map<String, Object?> vectors() {
  final file = File('../spec/vectors/peer-pinning.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

Uint8List bytes(Object? doc) =>
    Uint8List.fromList(utf8.encode(jsonEncode(doc)));

Map<String, Object?> reply([Map<String, Object?> change = const {}]) => {
  'schema': 1,
  'lantern': 'peer',
  'uid': 'p1',
  'name': 'Den console',
  'base': '/peer',
  'tls': true,
  'port': 47116,
  'slots': 2,
  'servers': ['6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14'],
  'spki': keyA,
  ...change,
};

void main() {
  group('the vectors of § 19.6', () {
    test('each case is in the state the specification says', () {
      for (final c
          in (vectors()['cases']! as List<Object?>)
              .cast<Map<Object?, Object?>>()) {
        final pin = c['pin'] as Map<Object?, Object?>?;
        final found = assessPeer(
          pin: pin == null
              ? null
              : pin['mode'] == 'tls'
              ? PeerPin.tls(pin['spki']! as String)
              : const PeerPin.plain(),
          tls: c['tls']! as bool,
          announced: c['announced_spki'] as String?,
          presented: c['presented_spki'] as String?,
        );
        final reason = '${c['name']}';
        final state = switch (c['state']) {
          'known' => PeerState.known,
          'first sight' => PeerState.firstSight,
          'unpinnable' => PeerState.unpinnable,
          'changed' => PeerState.changed,
          'downgraded' => PeerState.downgraded,
          'unprotected' => PeerState.unprotected,
          final other => fail('a state not known: $other'),
        };
        expect(found.state, state, reason: reason);
        expect(found.asks, c['asks'], reason: reason);
        expect(
          [
            for (final choice in found.choices)
              switch (choice) {
                PeerChoice.trustOnce => 'trust-once',
                PeerChoice.pin => 'pin',
                PeerChoice.refuse => 'refuse',
              },
          ],
          c['choices'],
          reason: reason,
        );
        expect(
          found.defaultChoice == null ? null : 'refuse',
          c['default'],
          reason: reason,
        );
        // what is wrong is said in words, whenever the user is asked
        expect(found.reason.isNotEmpty, found.asks, reason: reason);
      }
    });

    test('the vectors use the fingerprints of spki.json', () {
      expect(vectors()['a'], keyA);
    });
  });

  group('the reply of a peer', () {
    test('reads the fingerprint it announces', () {
      final peer = readPeerReply(bytes(reply()), '192.168.1.30')!;
      expect(peer.spki, keyA);
      expect(peer.tls, isTrue);
    });

    test('an older peer announces none', () {
      final doc = reply()..remove('spki');
      expect(readPeerReply(bytes(doc), '192.168.1.30')!.spki, isNull);
    });

    test('a peer on plain HTTP gives none, whatever it says', () {
      final peer = readPeerReply(bytes(reply({'tls': false})), '192.168.1.30')!;
      expect(peer.spki, isNull);
    });

    test('a fingerprint that is not 64 lower-case hex digits is no reply', () {
      for (final bad in <Object?>[
        keyA.toUpperCase(),
        keyA.substring(1),
        '',
        7,
        keyA.replaceFirst('7', 'g'),
      ]) {
        final doc = reply({'spki': bad});
        expect(
          readPeerReply(bytes(doc), '192.168.1.30'),
          isNull,
          reason: '$bad',
        );
      }
    });

    test('a peer\'s DNS-SD advertisement carries it in `spki=`', () {
      final txt = <String, String>{
        'path': '/peer',
        'v': '1',
        'tls': '1',
        'servers': 'a,b',
        'spki': keyA,
      };
      expect(peerFromTxt('192.168.1.30', 47116, txt, 'Den')!.spki, keyA);
      expect(
        peerFromTxt(
          '192.168.1.30',
          47116,
          {...txt}..remove('spki'),
          'Den',
        )!.spki,
        isNull,
      );
      expect(
        peerFromTxt('192.168.1.30', 47116, {...txt, 'spki': 'zz'}, 'Den'),
        isNull,
      );
      expect(
        peerFromTxt('192.168.1.30', 47116, {...txt, 'tls': '0'}, 'Den')!.spki,
        isNull,
      );
    });
  });

  group('the peer\'s side', () {
    final request = bytes({'schema': 1, 'lantern': 'discover', 'peers': true});

    Uint8List? answer({
      bool tls = true,
      String? spki = keyA,
      List<int>? data,
      bool on = true,
      String address = '192.168.1.30',
    }) => peerReply(
      uid: 'p1',
      name: 'Den console',
      base: '/peer',
      port: 47116,
      tls: tls,
      spki: tls ? spki : null,
      slots: 2,
      servers: const ['6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14'],
      data: data ?? request,
      address: address,
      limiter: DiscoveryLimiter(),
      now: 0,
      on: on,
    );

    test('announces the fingerprint of its certificate in its reply', () {
      final raw = answer()!;
      final doc = jsonDecode(utf8.decode(raw)) as Map<String, Object?>;
      expect(doc['lantern'], 'peer');
      expect(doc['tls'], true);
      expect(doc['spki'], keyA);
      expect(readPeerReply(raw, '192.168.1.30')!.spki, keyA);
    });

    test('a peer on plain HTTP gives none', () {
      final doc =
          jsonDecode(utf8.decode(answer(tls: false)!)) as Map<String, Object?>;
      expect(doc.containsKey('spki'), isFalse);
      expect(doc['tls'], false);
    });

    test('answers only a datagram that asks for peers, and only when on', () {
      expect(answer(data: bytes({'schema': 1, 'lantern': 'discover'})), isNull);
      expect(answer(on: false), isNull);
      expect(answer(address: '8.8.8.8'), isNull);
    });

    test('a peer that speaks HTTPS must give its fingerprint', () {
      expect(() => answer(spki: null), throwsArgumentError);
      expect(() => answer(spki: keyA.toUpperCase()), throwsArgumentError);
      expect(
        () => peerTxt(base: '/peer', tls: false, servers: [], spki: keyA),
        throwsArgumentError,
      );
    });

    test('its TXT record has spki= when it speaks HTTPS', () {
      expect(
        peerTxt(base: '/peer', tls: true, servers: ['a', 'b'], spki: keyA),
        {'servers': 'a,b', 'path': '/peer', 'v': '1', 'tls': '1', 'spki': keyA},
      );
      expect(
        peerTxt(base: '/peer', tls: false, servers: ['a']).containsKey('spki'),
        isFalse,
      );
    });
  });
}
