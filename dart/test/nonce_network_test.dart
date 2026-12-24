// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What one network holds of the signatures a server remembers: a fleet behind
// a proxy is not held to one network's share, and no client chooses its own
// address.

@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';
import 'package:lantern_protocol/shelf.dart';
import 'package:shelf/shelf.dart' as shelf;
import 'package:test/test.dart';

import '../example/_demo_library.dart';

var _drawn = 0;
const _devices = 12;
const _host = 'shelf.example.org';
const _path = '$demoBase/v1/apps';

String _token(int i) => 'et_${'$i'.padLeft(40, '0')}';

/// A server that knows a key for each device and remembers 40 signatures: 10
/// for a network, 4 for a device.
Future<LanternServer> _fleet(
  List<SigningKey> keys, {
  int? share,
  int limit = 40,
  PeersOptions? peers,
}) async {
  final accounts = MemoryAccounts()..insert(AccountInfo('lea', ['library']));
  final tokens = MemoryTokens();
  for (final (i, key) in keys.indexed) {
    tokens.insert(
      sha256Hex(utf8.encode(_token(i))),
      TokenRecord(
        id: 't$i',
        created: 0,
        account: 'lea',
        scopes: ['library'],
        key: key.publicKey,
        device: 'Console $i',
      ),
    );
  }
  return LanternServer(
    await demoLibrary(),
    ServerOptions(
      uid: demoUid,
      name: 'Fleet',
      base: demoBase,
      auth: ServerAuth(
        accounts,
        tokens,
        nonceLimit: limit,
        nonceNetworkLimit: share,
      ),
      peers: peers,
    ),
  );
}

Future<Map<String, String>> _signed(SigningKey key, int i, String url) async {
  final signed = await key.signRequest(
    method: 'GET',
    url: url,
    authorization: 'Bearer ${_token(i)}',
    nonce: newNonce(List.filled(16, _drawn++)),
    created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
  );
  return {'Authorization': 'Bearer ${_token(i)}', ...signed.toMap()};
}

final class _From implements HttpConnectionInfo {
  @override
  final InternetAddress remoteAddress;

  @override
  int get remotePort => 5000;

  @override
  int get localPort => 443;

  _From(String address) : remoteAddress = InternetAddress(address);
}

Headers _via(List<String> values) {
  final headers = Headers();
  for (final value in values) {
    headers.add('X-Forwarded-For', value);
  }
  return headers;
}

void main() {
  late List<SigningKey> keys;

  setUpAll(() async {
    keys = [
      for (var i = 0; i < _devices; i++)
        await SigningKey.fromSeed(List.filled(32, i + 1)),
    ];
  });

  test('a key and a network hold a share of the nonces, and give it back', () {
    final cache = NonceCache(keep: 10, limit: 6, perKey: 2, perNetwork: 3);
    expect(cache.take('k', 'a', 0, network: 'n'), isTrue);
    expect(cache.take('k', 'b', 1, network: 'n'), isTrue);
    final full = throwsA(isA<NonceCacheFull>());
    expect(() => cache.take('k', 'c', 2, network: 'm'), full);
    expect(cache.take('l', 'a', 2, network: 'n'), isTrue);
    expect(() => cache.take('m', 'a', 3, network: 'n'), full);
    // a replay is one, full or not, and another network has its own share
    expect(cache.take('k', 'a', 3, network: 'n'), isFalse);
    expect(cache.take('m', 'a', 3, network: 'm'), isTrue);
    // one that is not known has no share, but the cache is still bounded
    expect(cache.take('m', 'b', 4), isTrue);
    expect(cache.take('o', 'a', 4), isTrue);
    expect(() => cache.take('p', 'a', 4), full);
    // k's first went at 10: one more for it, and for its network
    expect(cache.take('k', 'c', 10, network: 'n'), isTrue);
    expect(() => cache.take('k', 'd', 10, network: 'm'), full);
    expect(cache.length, 6);
  });

  String proxy(int _) => '172.17.0.1';
  String one(int _) => '198.51.100.1';
  String forwarded(int i) => '198.51.100.${i + 1}';
  for (final (name, share, named, remote, via, wanted) in [
    ('one address', null, <String>[], one, null, 2),
    (
      'one IPv6 /64',
      null,
      <String>[],
      (int i) => '2001:db8:0:1::${i + 1}',
      null,
      2,
    ),
    (
      'as many /64',
      null,
      <String>[],
      (int i) => '2001:db8:0:${i + 1}::1',
      null,
      0,
    ),
    ('a larger share', 40, <String>[], one, null, 0),
    ('a named proxy', null, ['172.17.0.0/16'], proxy, forwarded, 0),
    (
      'a named proxy that does not say',
      null,
      ['172.17.0.0/16'],
      proxy,
      null,
      0,
    ),
    ('a proxy that is not named', null, <String>[], proxy, forwarded, 0),
    (
      'one client of a named proxy, which writes the header too',
      null,
      ['172.17.0.1'],
      proxy,
      (int i) => '203.0.113.${i + 1}, 198.51.100.1',
      2,
    ),
    (
      'a client from outside that writes the header',
      null,
      <String>[],
      one,
      forwarded,
      2,
    ),
  ]) {
    test('signatures of a fleet: $name', () async {
      final handler = lanternHandler(
        await _fleet(keys, share: share),
        trustedProxies: named,
      );
      var refused = 0;
      for (final (i, key) in keys.indexed) {
        final url = 'https://$_host$_path';
        final reply = await handler(
          shelf.Request(
            'GET',
            Uri.parse(url),
            headers: {
              'Host': _host,
              ...await _signed(key, i, url),
              'X-Forwarded-For': ?via?.call(i),
            },
            context: {'shelf.io.connection_info': _From(remote(i))},
          ),
        );
        if (reply.statusCode == 429) {
          refused++;
        } else {
          expect(reply.statusCode, 200, reason: await reply.readAsString());
        }
      }
      expect(refused, wanted);
    });
  }

  test('serve counts the clients of a proxy it is told of', () async {
    Future<int> refused(List<String> named, String Function(int) via) async {
      final http = await serve(
        await _fleet(keys),
        trustedProxies: named,
        secure: true,
      );
      final client = HttpClient();
      try {
        var count = 0;
        for (final (i, key) in keys.indexed) {
          final request = await client.getUrl(
            Uri.parse('http://127.0.0.1:${http.port}$_path'),
          );
          final signed = await _signed(key, i, 'https://$_host$_path');
          request.headers.set('Host', _host);
          signed.forEach(request.headers.set);
          request.headers.set('X-Forwarded-For', via(i));
          final reply = await request.close();
          await reply.drain<void>();
          if (reply.statusCode == 429) {
            count++;
          } else {
            expect(reply.statusCode, 200);
          }
        }
        return count;
      } finally {
        client.close(force: true);
        await http.close(force: true);
      }
    }

    expect(await refused(['127.0.0.0/8'], one), 2);
    expect(await refused(['127.0.0.0/8'], forwarded), 0);
    expect(await refused([], one), 0);
  });

  test('a device holds a tenth, whatever its addresses', () async {
    final server = await _fleet(keys);
    final codes = <int>[];
    for (var i = 0; i < 5; i++) {
      final signed = await _signed(keys[0], 0, 'https://$_host$_path');
      final reply = await server.handle(
        ServerRequest(
          method: 'GET',
          path: _path,
          headers: Headers.of({'Host': _host, ...signed}),
          secure: true,
          remote: forwarded(i),
        ),
      );
      codes.add(reply.status);
    }
    expect(codes, [200, 200, 200, 200, 429]);
  });

  test('a share is one nonce at least', () async {
    await expectLater(
      _fleet(keys, share: 0),
      throwsA(isA<DocumentException>()),
    );
  });

  test('no private mirror is named to whoever a proxy hides', () async {
    final library = await demoLibrary();
    final server = LanternServer(
      library,
      ServerOptions(
        uid: demoUid,
        name: 'Fleet',
        base: demoBase,
        peers: PeersOptions(
          sources: (_) => [
            const GrantSource(url: 'http://192.168.1.9:8091/f'),
            const GrantSource(url: 'https://m.example.org/f'),
          ],
        ),
      ),
    );
    final app = (await library.apps()).first;
    Future<List<String>> named({required bool shared}) async {
      final reply = await server.handle(
        ServerRequest(
          method: 'GET',
          path: '$demoBase/v1/grants/sha256/${app.sha256}',
          remote: '192.168.1.2',
          remoteShared: shared,
        ),
      );
      final text = utf8.decode((reply.body as BytesBody).bytes);
      return [for (final s in Grant.fromJson(jsonDecode(text)).sources!) s.url];
    }

    expect(await named(shared: false), hasLength(2));
    expect(await named(shared: true), ['https://m.example.org/f']);
  });

  group('the caller behind proxies', () {
    const named = ['10.0.0.0/8', '2001:db8:ff::/48', '192.0.2.7'];
    for (final (name, networks, remote, headers, address, shared) in [
      (
        'named',
        named,
        '10.1.2.3',
        _via(['198.51.100.4']),
        '198.51.100.4',
        false,
      ),
      (
        'named, IPv4-mapped',
        named,
        '::ffff:10.1.2.3',
        _via(['198.51.100.4']),
        '198.51.100.4',
        false,
      ),
      (
        'named, IPv6',
        named,
        '2001:db8:ff::1',
        _via(['2001:db8:0:1::5']),
        '2001:db8:0:1::5',
        false,
      ),
      (
        'what the client wrote itself is on the left',
        named,
        '10.1.2.3',
        _via(['203.0.113.9, 198.51.100.4, 192.0.2.7']),
        '198.51.100.4',
        false,
      ),
      (
        'several headers',
        named,
        '10.1.2.3',
        _via(['203.0.113.9', '198.51.100.4']),
        '198.51.100.4',
        false,
      ),
      (
        'a port',
        named,
        '10.1.2.3',
        _via(['198.51.100.4:4431']),
        '198.51.100.4',
        false,
      ),
      (
        'a port, IPv6',
        named,
        '10.1.2.3',
        _via(['[2001:db8:0:1::5]:443']),
        '2001:db8:0:1::5',
        false,
      ),
      (
        'a client at home is one client',
        named,
        '10.1.2.3',
        _via(['192.168.1.20']),
        '192.168.1.20',
        false,
      ),
      (
        'not from a named proxy',
        named,
        '198.51.100.9',
        _via(['203.0.113.1']),
        '198.51.100.9',
        false,
      ),
      (
        'nor a local one',
        named,
        '192.168.1.5',
        _via(['203.0.113.1']),
        '192.168.1.5',
        false,
      ),
      ('no header', named, '10.1.2.3', Headers(), '10.1.2.3', true),
      ('an empty one', named, '10.1.2.3', _via(['']), '10.1.2.3', true),
      ('no address', named, '10.1.2.3', _via(['unknown']), '10.1.2.3', true),
      (
        'nothing past one',
        named,
        '10.1.2.3',
        _via(['198.51.100.4, unknown']),
        '10.1.2.3',
        true,
      ),
      (
        'proxies alone',
        named,
        '10.1.2.3',
        _via(['10.0.0.9']),
        '10.1.2.3',
        true,
      ),
      (
        'host bits',
        ['10.9.9.9/8'],
        '10.1.2.3',
        _via(['198.51.100.4']),
        '198.51.100.4',
        false,
      ),
      (
        'bits within a byte',
        ['172.16.0.0/12'],
        '172.31.0.1',
        _via(['172.32.0.1']),
        '172.32.0.1',
        false,
      ),
      (
        'a mapped network',
        ['::ffff:10.0.0.0/104'],
        '10.1.2.3',
        _via(['198.51.100.4']),
        '198.51.100.4',
        false,
      ),
      (
        'none named, a local proxy',
        <String>[],
        '172.17.0.1',
        _via(['198.51.100.4']),
        '172.17.0.1',
        true,
      ),
      (
        'none named, Forwarded',
        <String>[],
        '::1',
        Headers.of({'Forwarded': 'for=198.51.100.4'}),
        '::1',
        true,
      ),
      (
        'none named, a local client',
        <String>[],
        '192.168.1.5',
        Headers(),
        '192.168.1.5',
        false,
      ),
      (
        'none named, from outside',
        <String>[],
        '198.51.100.9',
        _via(['203.0.113.1']),
        '198.51.100.9',
        false,
      ),
      ('a zone', <String>[], 'fe80::1%eth0', Headers(), 'fe80::1', false),
      (
        'a Unix socket',
        <String>[],
        '/run/lantern.sock',
        Headers(),
        '/run/lantern.sock',
        true,
      ),
      ('no address at all', named, null, Headers(), null, true),
    ]) {
      test(name, () {
        expect(TrustedProxies(networks).caller(remote, headers), (
          address,
          shared: shared,
        ));
      });
    }

    test('what is no network is refused', () {
      for (final bad in [
        '',
        'proxy',
        '10.0.0.0/33',
        '10.0.0.0/',
        '10.0.0.0/8/8',
        '10.0.0/8',
        '::/129',
        '::1/x',
        'fe80::1%eth0',
      ]) {
        expect(
          () => TrustedProxies([bad]),
          throwsA(isA<DocumentException>()),
          reason: bad,
        );
      }
    });
  });
}
