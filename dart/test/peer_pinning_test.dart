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

const String peerUid = '0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3';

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
  'uid': peerUid,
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

  group('a peer with no uid (vectors no_uid, L-19.6-10)', () {
    test('has no pin, and is offered two choices', () {
      for (final c
          in (vectors()['no_uid']! as List<Object?>)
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
          identified: false,
        );
        final reason = '${c['name']}';
        expect(found.state.name, switch (c['state']) {
          'unpinnable' => 'unpinnable',
          'unprotected' => 'unprotected',
          final other => fail('a state not known: $other'),
        }, reason: reason);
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
        expect(found.defaultChoice, PeerChoice.refuse, reason: reason);
      }
    });
  });

  group('who a peer is: its uid (vectors identity, L-19.5-4 to 6)', () {
    test('comes from the record or a reply, never the instance name', () {
      for (final c
          in (vectors()['identity']! as List<Object?>)
              .cast<Map<Object?, Object?>>()) {
        final reason = '${c['name']}';
        final txtUid = c['txt_uid'] as String?;
        final replyUid = c['reply_uid'] as String?;
        expect(peerIdentity(txtUid, replyUid), c['uid'], reason: reason);
        final peer = peerFromTxt(
          '192.168.1.5',
          47116,
          {
            'servers': 'a',
            'path': '/lantern',
            'v': '1',
            'tls': '0',
            'uid': ?txtUid,
          },
          c['instance']! as String,
          replyUid,
        );
        expect(peer, isNotNull, reason: reason);
        expect(peer!.uid, c['uid'], reason: reason);
        expect(peer.name, c['instance'], reason: reason);
      }
    });

    test(
      'a peer advertises its own uid, and a reply with no UUID has no uid',
      () {
        expect(
          peerTxt(uid: peerUid, base: '/peer', tls: false, servers: [])['uid'],
          peerUid,
        );
        expect(
          () => peerTxt(uid: 'p1', base: '/peer', tls: false, servers: []),
          throwsArgumentError,
        );
        // A reply whose uid is not a UUID in lower case is a peer that cannot be
        // identified: read, with no uid and so no pin (L-19.5-5)
        for (final bad in ['p1', peerUid.toUpperCase()]) {
          final peer = readPeerReply(
            bytes(reply({'uid': bad})),
            '192.168.1.30',
          );
          expect(peer, isNotNull, reason: bad);
          expect(peer!.uid, isNull, reason: bad);
        }
        expect(readPeerReply(bytes(reply()), '192.168.1.30')!.uid, peerUid);
      },
    );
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
      uid: peerUid,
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
        () => peerTxt(
          uid: peerUid,
          base: '/peer',
          tls: false,
          servers: [],
          spki: keyA,
        ),
        throwsArgumentError,
      );
    });

    test('its TXT record has spki= when it speaks HTTPS', () {
      expect(
        peerTxt(
          uid: peerUid,
          base: '/peer',
          tls: true,
          servers: ['a', 'b'],
          spki: keyA,
        ),
        {
          'uid': peerUid,
          'servers': 'a,b',
          'path': '/peer',
          'v': '1',
          'tls': '1',
          'spki': keyA,
        },
      );
      expect(
        peerTxt(
          uid: peerUid,
          base: '/peer',
          tls: false,
          servers: ['a'],
        ).containsKey('spki'),
        isFalse,
      );
    });
  });
}
