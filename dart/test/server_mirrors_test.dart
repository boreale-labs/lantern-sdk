// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The mirrors a server names in a grant's answer (SPEC.md § 19.7), and the
// fixed chunks of its files (§ 22.4).

import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';

GrantSource at(String url) => GrantSource(url: url);

/// The grant's answer to a caller at [address], and what `onError` was told.
Future<(Grant, List<Object>)> granted(
  String? address,
  SourceNamer namer,
) async {
  final errors = <Object>[];
  final library = await demoLibrary();
  final server = LanternServer(
    library,
    ServerOptions(
      uid: demoUid,
      name: 'Demo shelf',
      base: demoBase,
      peers: PeersOptions(sources: namer),
      onError: (_, error) => errors.add(error),
    ),
  );
  final app = (await library.apps()).first;
  final reply = await server.handle(
    ServerRequest(
      method: 'GET',
      path: '$demoBase/v1/grants/sha256/${app.sha256}',
      query: 'platform=switch',
      remote: address,
    ),
  );
  expect(reply.status, 200);
  final text = utf8.decode((reply.body as BytesBody).bytes);
  final grant = Grant.fromJson(jsonDecode(text));
  expect(text.contains('"sources"'), grant.sources?.isNotEmpty ?? false);
  return (grant, errors);
}

void main() {
  // L-19.7-1
  test('only usable sources are named, 8 at most', () async {
    late SourceQuery asked;
    final (grant, errors) = await granted('203.0.113.7', (q) {
      asked = q;
      return [
        at('http://mirror.example.org/f'),
        GrantSource(url: 'https://a.example.org/f', spki: '4A' * 32),
        at('ftp://b.example.org/f'),
        GrantSource(url: 'https://c.example.org/f', spki: '4a' * 32),
        at('https://user:secret@d.example.org/f'),
        for (var i = 0; i < 9; i++) at('https://m$i.example.org/f'),
      ];
    });
    expect(
      [for (final s in grant.sources!) s.url],
      [
        'https://c.example.org/f',
        for (var i = 0; i < 7; i++) 'https://m$i.example.org/f',
      ],
    );
    expect(errors, hasLength(4));
    expect(
      (asked.address, asked.sha256, asked.size, asked.platform, asked.account),
      ('203.0.113.7', grant.sha256, grant.size, 'switch', null),
    );
  });

  // L-19.7-4
  test('a private mirror is named to a private caller alone', () async {
    for (final (address, count) in [
      ('203.0.113.7', 1),
      ('2001:db8::7', 1),
      ('::ffff:203.0.113.7', 1),
      ('not an address', 1),
      (null, 1),
      ('192.168.1.9', 3),
      ('::ffff:192.168.1.9', 3),
      ('fd00::9', 3),
      ('127.0.0.1', 3),
    ]) {
      final (grant, _) = await granted(
        address,
        (_) => [
          at('http://192.168.1.4:8080/f'),
          at('https://[fd00::4]/f'),
          at('https://m.example.org/f'),
        ],
      );
      expect(grant.sources, hasLength(count), reason: '$address');
    }
  });

  test('a namer that fails costs no grant', () async {
    final (failed, errors) = await granted(
      '203.0.113.7',
      (_) => throw StateError('the list of mirrors'),
    );
    expect(failed.sources, isNull);
    expect(errors, [isA<StateError>()]);
    final (none, _) = await granted('203.0.113.7', (_) async => []);
    expect(none.sources, isNull);
  });

  // L-19.7-19
  test('callers are spread over the mirrors', () {
    final mirrors = [
      const GrantSource(url: 'https://busy.example.org/f', load: 'high'),
      at('https://a.example.org/f'),
      const GrantSource(url: 'https://b.example.org/f', load: 'someday'),
      at('https://c.example.org/f'),
      const GrantSource(url: 'https://free.example.org/f', load: 'low'),
    ];
    final second = <String, int>{};
    for (var i = 0; i < 300; i++) {
      final query = SourceQuery(
        sha256: '0' * 64,
        size: 1,
        address: '192.0.2.${i % 256}',
      );
      List<String> urls() => [for (final s in spread(mirrors, query)) s.url];
      final got = urls();
      expect(got.first, 'https://free.example.org/f');
      expect(got.last, 'https://busy.example.org/f');
      expect(urls(), got, reason: 'a caller goes back to its own');
      second[got[1]] = (second[got[1]] ?? 0) + 1;
    }
    expect(second, hasLength(3));
    expect(second.values.every((n) => n >= 50), isTrue, reason: '$second');
  });

  // L-22.4-1
  test('a library cuts a file by the fixed chunker', () async {
    final library = MemoryLibrary(demoBase);
    final data = blob('fixed', 200000);
    App app(String sha256) => App(
      id: '',
      platform: 'switch',
      titleId: '0100AB1200010000',
      appId: '0100AB1200010000',
      type: 'base',
      versionCode: 0,
      name: 'Lumen Drift',
      size: 0,
      format: 'nsp',
      sha256: sha256,
      added: '2026-10-10T12:00:00Z',
      file: '',
    );
    final added = library.addAppBytes(app(''), data);
    final listed = await library.addChunkIndex(
      added.id,
      chunkerSize: 65536,
      fixed: true,
    );
    final index = readChunkIndex(
      (await library.chunks(listed.sha256))!,
      listed.chunks!,
      listed.sha256,
      listed.size,
    );
    expect(index.alg, fixedChunkerAlgorithm);
    expect(index.chunks, hasLength(4));
    final other = library.addApp(
      app(''),
      LibraryFile(
        size: data.length,
        sha256: '0' * 64,
        open: (start, end) => Stream.value(data.sublist(start, end)),
      ),
    );
    await expectLater(
      library.addChunkIndex(other.id, fixed: true),
      throwsArgumentError,
    );
  });
}
