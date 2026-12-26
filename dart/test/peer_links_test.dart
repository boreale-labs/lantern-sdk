// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A link between two devices (SPEC.md § 19.8): its addresses, 169.254.0.0/16,
// are among a device's networks over HTTPS alone, and only while the app says
// that its user opened one. The specification's vectors
// (`vectors/peer-links.json`), then as many refusals as acceptances, on the
// client and on the peer's side.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/src/nearby.dart' show Nearby;
import 'package:test/test.dart';

import 'support/offline_vectors.dart';
import 'support/scripted.dart';

Map<String, Object?> vectors(String name) {
  final file = File('../spec/vectors/$name.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

const String link = '169.254.12.34';
const String home = '192.168.1.20';
const String far = '192.0.2.10';

final String keyA = 'ab' * 32;
final String keyB = 'cd' * 32;

List<int> hex(String text) => [
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
];

/// A peer at [address], made by hand as an app could: what discovery would
/// not give (plain HTTP on a link) is refused all the same.
Peer peerAt(
  String address, {
  bool tls = true,
  String? uid = 'p1',
  String? spki,
  List<String>? servers,
}) => Peer(
  address: address,
  port: 47116,
  base: '/l',
  tls: tls,
  uid: uid,
  name: 'Noor\'s console',
  slots: 1,
  servers: servers ?? [hello()['uid']! as String],
  url: '${tls ? 'https' : 'http'}://$address:47116/l',
  spki: tls ? spki ?? keyA : null,
);

/// The way to the peers: what it was asked to read and to send is kept.
final class _Peers implements PeerTransport {
  /// The key each peer shows.
  final String presented;
  final Response Function(Request) answer;
  final List<String> read = <String>[];
  final List<Request> sent = <Request>[];

  _Peers(this.answer, {String? presented}) : presented = presented ?? keyA;

  /// The `host:port` of each request, in order.
  List<String> get asked => [for (final r in sent) Uri.parse(r.url).authority];

  @override
  Future<String> presentedKey(String url) async {
    read.add(Uri.parse(url).authority);
    return presented;
  }

  @override
  void allowKey(String url, String spki) {}

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    sent.add(request);
    return answer(request);
  }

  @override
  void pinSeen(String spki) {}
}

Future<PeerChoice> _never(PeerQuestion question) =>
    fail('nobody is asked about ${question.peer.address}');

/// A user who refuses, and whose questions are kept in [asked].
Future<PeerChoice> Function(PeerQuestion) _refusing(List<PeerState> asked) =>
    (question) async {
      asked.add(question.assessment.state);
      return PeerChoice.refuse;
    };

void main() {
  List<Map<Object?, Object?>> addresses() =>
      (vectors('peer-links')['cases']! as List<Object?>)
          .cast<Map<Object?, Object?>>();

  group('the addresses (vectors/peer-links.json)', () {
    test('L-19.8-1 L-19.8-2 L-19.4-6 the address of every vector', () {
      for (final c in addresses()) {
        final address = c['address']! as String;
        final plain = c['plain_http']! as bool;
        final reason = '${c['name']}';
        final kind = switch (c['kind']) {
          'loopback' => PeerAddress.loopback,
          'private' => PeerAddress.private,
          'link' => PeerAddress.link,
          'elsewhere' => PeerAddress.elsewhere,
          null => null,
          final other => fail('a kind not known: $other'),
        };
        PeerOverLink over(Object? text) => switch (text) {
          'refuse' => PeerOverLink.refuse,
          'states' => PeerOverLink.states,
          final other => fail('not known: $other'),
        };
        expect(peerAddress(address), kind, reason: reason);
        expect(plainHttpToPeer(address), plain, reason: reason);
        expect(
          isPrivateAddress(address),
          kind == PeerAddress.private,
          reason: reason,
        );
        expect(
          isLinkAddress(address),
          kind == PeerAddress.link,
          reason: reason,
        );
        expect(
          peerOverLink(address, tls: false),
          over(c['over_plain_http']),
          reason: reason,
        );
        expect(
          peerOverLink(address, tls: true),
          over(c['over_https']),
          reason: reason,
        );
        final host = address.contains(':')
            ? '[${address.split('%').first}]'
            : address;
        expect(
          mirrorAllowed('http://$host:47116/l/v1/blobs/sha256/$keyA'),
          plain,
          reason: reason,
        );
        // one of a device's networks to a client: a private one, or the link
        // over HTTPS once its user opened it
        expect(nearPeer(address, tls: true), plain, reason: reason);
        expect(
          nearPeer(address, tls: true, link: true),
          plain || kind == PeerAddress.link,
          reason: reason,
        );
        expect(
          nearPeer(address, tls: false, link: true),
          plain,
          reason: reason,
        );
      }
    });

    test('the vectors name every kind', () {
      expect(
        {for (final c in addresses()) c['kind']},
        {'loopback', 'private', 'link', 'elsewhere', null},
      );
    });

    test(
      'L-19.8-2 an IPv4 client shown as ::ffff:169.254.x.x is on a link',
      () {
        expect(peerAddress('::ffff:169.254.12.34'), PeerAddress.link);
        expect(isPrivateAddress('::ffff:169.254.12.34'), isFalse);
        expect(peerAddress('::ffff:192.168.1.20'), PeerAddress.private);
      },
    );

    test(
      'L-19.8-2 L-19.8-3 a grant\'s address on a link: HTTPS, once open',
      () {
        const at = '$link:47116/l';
        expect(
          blobUrl('https://$at', keyA, link: true),
          'https://$at/v1/blobs/sha256/$keyA',
        );
        for (final refused in <String Function()>[
          () => blobUrl('https://$at', keyA),
          () => blobUrl('http://$at', keyA),
          () => blobUrl('http://$at', keyA, link: true),
          () => blobUrl('https://$far:47116/l', keyA, link: true),
          () => blobUrl('https://169.255.0.1:47116/l', keyA, link: true),
        ]) {
          expect(refused, throwsA(isA<InsecureTransportException>()));
        }
        // a home's network is what it was
        expect(blobUrl('http://$home:47116/l', keyA), isNotEmpty);
        expect(blobUrl('http://$home:47116/l', keyA, link: true), isNotEmpty);
      },
    );
  });

  group('the client', () {
    late SigningKey grantKey;
    final file = Uint8List.fromList(
      List<int>.generate(5000, (i) => (i * 31) % 251),
    );
    final fileSha = sha256Hex(file);
    const now = 1793345400;

    setUpAll(() async {
      final key =
          (vectors('grants')['key']! as Map<Object?, Object?>)['seed']!
              as String;
      grantKey = await SigningKey.fromSeed(hex(key));
    });

    Response bytesAnswer(Request request) => Response.bytes(
      200,
      Headers.of({'Content-Type': 'application/octet-stream'}),
      file,
    );

    Response gone(Request request) => problemAnswer(404, 'not_found');

    /// A client of a server that gives grants, and the file itself.
    Future<Client> newClient() async {
      final handshake = {
        ...hello(),
        'peers': {'key': grantKey.publicKeyBase64, 'grant_lifetime': 600},
      };
      final grant = {
        'schema': 1,
        'sha256': fileSha,
        'size': file.length,
        'grant': await signGrant(
          grantKey,
          hello()['uid']! as String,
          fileSha,
          file.length,
          now + 600,
        ),
        'expires': '2026-10-30T09:40:00Z',
      };
      final script = Scripted((request, index) {
        final path = Uri.parse(request.url).path;
        if (path == '/.well-known/lantern') {
          return document(handshake);
        }
        if (path.startsWith('/api/lantern/v1/grants/sha256/')) {
          return document(grant);
        }
        if (path.startsWith('/api/lantern/v1/files/')) {
          return Response.bytes(
            200,
            Headers.of({
              'Content-Type': 'application/octet-stream',
              'Repr-Digest': 'sha-256=:${base64.encode(sha256(file))}:',
            }),
            file,
          );
        }
        return problemAnswer(404, 'not_found');
      });
      return Client(shelf, script, options(clock: now.toDouble()));
    }

    /// Reads the file: where it came from.
    Future<Source> download(
      List<Peer> peers,
      _Peers way, {
      bool peerLinks = false,
      PeerTrust trust = const PeerTrust(),
    }) async {
      final sink = MemorySink();
      final from = await (await newClient()).downloadVia(
        '/api/lantern/v1/files/f_1',
        const [],
        Expected(sha256: fileSha, size: file.length),
        sink,
        Sources(
          peers: peers,
          peerTransport: way,
          trust: trust,
          peerLinks: peerLinks,
        ),
      );
      expect(sink.bytes, file);
      return from;
    }

    // The client: closed unless the app says that its user opened a link.

    test('L-19.8-3 no client asks a link\'s peer by itself', () async {
      expect(const Sources().peerLinks, isFalse);
      final found = [peerAt(link), peerAt(home, uid: 'p2')];
      // closed by default: an HTTPS peer of a link is not asked, nor even
      // connected to
      final closed = _Peers(gone);
      expect(await download(found, closed), Source.server);
      expect(closed.read, ['$home:47116']);
      expect(closed.asked, ['$home:47116']);
      // open: the link's peer is asked, then the home's
      final open = _Peers(gone);
      expect(await download(found, open, peerLinks: true), Source.server);
      expect(open.read, ['$link:47116', '$home:47116']);
      expect(open.asked, ['$link:47116', '$home:47116']);
      // and it gives the file
      final gives = _Peers(bytesAnswer);
      expect(await download(found, gives, peerLinks: true), Source.peer);
      expect(gives.asked, ['$link:47116']);
      expect(gives.sent.single.url, startsWith('https://'));
    });

    test(
      'L-19.8-2 a plain peer of a link is never asked, even once open',
      () async {
        // open or not, plain HTTP is not spoken there; elsewhere stays out too
        final found = [
          peerAt(link, tls: false),
          peerAt(far, uid: 'p3'),
          peerAt('169.255.0.1', uid: 'p4'),
        ];
        for (final peerLinks in [false, true]) {
          final way = _Peers(bytesAnswer);
          expect(
            await download(
              found,
              way,
              peerLinks: peerLinks,
              trust: const PeerTrust(ask: _never),
            ),
            Source.server,
          );
          expect([...way.read, ...way.sent], isEmpty);
        }
      },
    );

    test('L-19.8-2 a plain reply from a link is no peer', () {
      Uint8List reply(bool tls) => Uint8List.fromList(
        utf8.encode(
          jsonEncode({
            'schema': 1,
            'lantern': 'peer',
            'uid': '0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3',
            'name': 'Noor\'s console',
            'base': '/l',
            'tls': tls,
            'port': 47116,
            'slots': 1,
            'servers': [hello()['uid']],
            if (tls) 'spki': keyA,
          }),
        ),
      );
      expect(readPeerReply(reply(false), link), isNull);
      expect(readPeerReply(reply(false), home), isNotNull);
      final found = readPeerReply(reply(true), link)!;
      expect((found.tls, found.url), (true, 'https://$link:47116/l'));
    });

    test(
      'L-19.8-2 plain HTTP on a link is refused without a question',
      () async {
        // refused whatever its user would answer, and nothing is kept
        final pins = MemoryPeerPins();
        final plain = [peerAt(link, tls: false)];
        for (final trust in [
          PeerTrust(pins: pins, ask: _never),
          PeerTrust(pins: pins),
          PeerTrust(pins: pins, ask: (_) async => PeerChoice.pin),
        ]) {
          final way = _Peers(bytesAnswer);
          expect(
            await download(plain, way, peerLinks: true, trust: trust),
            Source.server,
          );
          expect([...way.read, ...way.sent], isEmpty);
        }
        expect(pins.all, isEmpty);
        // the same peer on a home's network still asks, as § 19.6 says
        final asked = <PeerState>[];
        final way = _Peers(bytesAnswer);
        expect(
          await download(
            [peerAt(home, tls: false)],
            way,
            trust: PeerTrust(pins: pins, ask: _refusing(asked)),
          ),
          Source.server,
        );
        expect(asked, [PeerState.unprotected]);
        expect(way.sent, isEmpty);
      },
    );

    test('L-19.8-2 a plain pin is not used on a link', () async {
      // a `plain` pin made on a home's network lets nothing through on a
      // link, and stays what it was
      final pins = MemoryPeerPins()..write('p1', const PeerPin.plain());
      final trust = PeerTrust(pins: pins, ask: _never);
      final atHome = _Peers(bytesAnswer);
      expect(
        await download([peerAt(home, tls: false)], atHome, trust: trust),
        Source.peer, // known, at home
      );
      final onLink = _Peers(bytesAnswer);
      expect(
        await download(
          [peerAt(link, tls: false)],
          onLink,
          peerLinks: true,
          trust: trust,
        ),
        Source.server,
      );
      expect(onLink.sent, isEmpty);
      expect(pins.all, {'p1': const PeerPin.plain()});
    });

    test(
      'L-19.8-2 over HTTPS the states of § 19.6 apply as they are',
      () async {
        // first sight pins, a known peer goes on, a changed one asks and is
        // refused by default
        final pins = MemoryPeerPins();
        final trust = PeerTrust(pins: pins, ask: _never);
        final first = _Peers(bytesAnswer);
        expect(
          await download([peerAt(link)], first, peerLinks: true, trust: trust),
          Source.peer,
        );
        expect(pins.all, {'p1': PeerPin.tls(keyA)});
        final again = _Peers(bytesAnswer);
        expect(
          await download([peerAt(link)], again, peerLinks: true, trust: trust),
          Source.peer,
        );
        final asked = <PeerState>[];
        final other = _Peers(bytesAnswer, presented: keyB);
        expect(
          await download(
            [peerAt(link, spki: keyB)],
            other,
            peerLinks: true,
            trust: PeerTrust(pins: pins, ask: _refusing(asked)),
          ),
          Source.server,
        );
        expect(asked, [PeerState.changed]);
        // nobody to ask
        final alone = _Peers(bytesAnswer, presented: keyB);
        expect(
          await download(
            [peerAt(link, spki: keyB)],
            alone,
            peerLinks: true,
            trust: PeerTrust(pins: pins),
          ),
          Source.server,
        );
        expect([...other.sent, ...alone.sent], isEmpty);
        expect(pins.all, {'p1': PeerPin.tls(keyA)});
      },
    );

    test('L-19.8-2 no grant goes in the clear over a link', () async {
      // the grant goes to a link's peer over HTTPS, never over plain HTTP,
      // never elsewhere
      final chosen = [
        peerAt(link),
        peerAt(link, tls: false, uid: 'p2'),
        peerAt(far, uid: 'p3'),
        peerAt(home, tls: false, uid: 'p4'),
      ];
      final way = _Peers(gone);
      expect(
        await download(
          chosen,
          way,
          peerLinks: true,
          trust: PeerTrust(ask: (_) async => PeerChoice.trustOnce),
        ),
        Source.server,
      );
      expect(way.asked, ['$link:47116', '$home:47116']);
      expect(way.sent.first.url, startsWith('https://'));
      for (final request in way.sent) {
        expect(request.headers[grantHeader], isNotNull);
        expect(request.headers['Authorization'], isNull);
      }
    });

    test(
      'L-19.8-3 L-27.5-7 a permit goes to a link\'s console only once open',
      () async {
        // without its server too: closed by default, HTTPS alone
        final v = offlineVectors();
        final permits = cases(v, 'permits');
        final uid = v['uid']! as String;
        final seeds = (v['key']! as Map<Object?, Object?>)
            .cast<String, String>();
        final kept = (await KeptPermit.of(
          v['permit']! as String,
          uid: uid,
          serverKey: fromBase64(seeds['public_key']!)!,
          files: strings(permits.first['files']),
          peers: true,
        ))!;
        final found = [
          peerAt(link, servers: [uid]),
          peerAt(link, tls: false, uid: 'p2', servers: [uid]),
          peerAt(home, uid: 'p3', servers: [uid]),
        ];
        List<String?> holders({bool link = false}) => [
          for (final h in Nearby(
            kept,
            found,
            keyA,
            () => 0,
            link: link,
          ).holders((_) => false))
            h.peer?.address,
        ];
        expect(holders(), [home]);
        expect(holders(link: true), [link, home]);
      },
    );
  });

  group('the peer\'s side', () {
    final ask = Uint8List.fromList(
      utf8.encode(
        jsonEncode({'schema': 1, 'lantern': 'discover', 'peers': true}),
      ),
    );

    /// What a peer replies to a device at [address]; `null`: it stays silent.
    Uint8List? reply(String address, {bool tls = true, bool links = false}) =>
        peerReply(
          uid: '0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3',
          name: 'Noor\'s console',
          base: '/l',
          port: 47116,
          tls: tls,
          spki: tls ? keyA : null,
          slots: 1,
          servers: const ['6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14'],
          data: ask,
          address: address,
          limiter: DiscoveryLimiter(),
          now: 0,
          links: links,
        );

    test('L-19.8-1 a peer without a certificate does not answer on a link', () {
      // plain HTTP: no `links`, and no reply to a link's devices
      expect(() => reply(link, tls: false, links: true), throwsArgumentError);
      expect(() => reply(home, tls: false, links: true), throwsArgumentError);
      expect(reply(link, tls: false), isNull);
      expect(reply('::ffff:$link', tls: false), isNull);
      expect(reply(home, tls: false), isNotNull);
    });

    test(
      'L-19.8-1 L-19.8-3 a peer answers a link only once its user opened one',
      () {
        // HTTPS: closed by default, open with `links`; elsewhere stays out
        // either way
        expect(reply(link), isNull);
        expect(reply('169.254.0.1'), isNull);
        expect(reply(home), isNotNull);
        expect(reply(link, links: true), isNotNull);
        expect(reply('169.254.255.254', links: true), isNotNull);
        expect(reply(home, links: true), isNotNull);
        for (final out in ['169.253.255.255', '169.255.0.1', far]) {
          expect(reply(out, links: true), isNull, reason: out);
          expect(reply(out), isNull, reason: out);
        }
      },
    );
  });
}
