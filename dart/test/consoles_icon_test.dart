// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The console a package is made for (SPEC.md § 6.1, § 8.2) and what a server
// says of itself (§ 4.2), against the specification's vectors and the demo
// server.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/scripted.dart' as scripted;
import 'support/scripted.dart' show Scripted, document, hello, shelf;
import 'support/served.dart';
import 'vectors_test.dart' show list, map, vectors;

Package package(Object? more) => Package.fromJson({
  'file': '/f',
  'format': 'zip',
  'sha256': '0' * 64,
  'size': 1,
  'manifest_sha256': '0' * 64,
  ...map(more),
});

void main() {
  test('what a program states of its console', () {
    // [L-6.1-10]
    for (final c in list(vectors('consoles')['programs']).map(map)) {
      final head = base64.decode(c['head']! as String);
      expect(programConsole(head), c['console'], reason: '${c['name']}');
    }
  });

  test('what a client says before and after the download', () {
    // [L-6.1-12] [L-6.1-15]
    for (final c in list(vectors('consoles')['cases']).map(map)) {
      final given = package(c['package']).consoles;
      final mine = c['device'] as String?;
      expect(consoleCheck(given, mine).name, c['before'], reason: '$c');
      final after = consoleCheck(given, mine, stated: c['file'] as String?);
      expect(after.name, c['after'], reason: '$c');
    }
    expect(consolesOf(const ['Switch 2!']), isNull);
    expect(consolesOf(null), isNull);
    expect(consoleCheck(const ['steam-box'], 'switch1'), ConsoleCheck.other);
  });

  test('the package a console takes', () {
    // [L-8.2-13]
    for (final c in list(vectors('consoles')['picks']).map(map)) {
      final given = map(c['entry']);
      final entry = Homebrew.fromJson({
        'platform': 'switch',
        'id': 'org.example.a',
        'name': 'A',
        'version': '1',
        'build': 1,
        ...given,
        'package': package(given['package']).toJson(),
        if (given['console_packages'] case final List<Object?> more)
          'console_packages': [for (final p in more) package(p).toJson()],
      });
      final mine = c['device'] as String?;
      final picked = pickForConsole(entry, mine);
      expect(picked.sha256, c['takes'], reason: '${c['name']}');
      expect(consoleCheck(picked.consoles, mine).name, c['says']);
    }
  });

  test('an icon is checked before it is decoded', () {
    // [L-4.2-13] [L-4.2-15]
    for (final c in list(vectors('server-icon')['cases']).map(map)) {
      final icon = ServerIcon.fromJson({'url': '/i', ...map(c['icon'])});
      final data = base64.decode(c['data']! as String);
      expect(iconProblem(icon, data)?.name, c['problem'], reason: '$c');
    }
  });

  test('a library refuses a console its platform has not', () {
    // [L-6.1-11]
    final library = MemoryLibrary(demoBase);
    App app(List<String> consoles) => App(
      id: '',
      platform: 'switch',
      titleId: '0500ABCDEF120000',
      appId: '0500ABCDEF120000',
      type: 'base',
      versionCode: 0,
      name: 'Frostline Tales',
      size: 0,
      format: 'nsp',
      sha256: '',
      file: '',
      minSystem: MinSystem(version: '20.0.0', exact: false),
      consoles: consoles,
    );
    expect(
      () => library.addAppBytes(app(const ['switch3']), const [1]),
      throwsA(isA<ArgumentError>()),
    );
    library.addAppBytes(app(const ['switch2']), const [1]);
  });

  test('a library serves the consoles and the packages of each', () async {
    // [L-8.2-13] Without their manifests in a listing, as any package
    final library = MemoryLibrary(demoBase);
    library.addAppBytes(
      const App(
        id: '',
        platform: 'switch',
        titleId: '0500ABCDEF120000',
        appId: '0500ABCDEF120000',
        type: 'base',
        versionCode: 0,
        name: 'Frostline Tales',
        size: 0,
        format: 'nsp',
        sha256: '',
        file: '',
        minSystem: MinSystem(version: '20.0.0', exact: false),
        consoles: ['switch2'],
      ),
      const [1, 2, 3],
    );
    Package made(String file, List<int> data, String console) {
      final ref = LibraryFile.fromBytes(data);
      const path = '/switch/org.example.lumen/org.example.lumen.nro';
      final manifest = [
        ManifestEntry(path: path, size: ref.size, sha256: ref.sha256),
      ];
      return Package(
        format: 'nro',
        file: file,
        size: ref.size,
        sha256: ref.sha256,
        manifestSha256: manifestDigest(manifest),
        manifest: manifest,
        path: path,
        consoles: [console],
      );
    }

    final one = blob('one', 64);
    final two = blob('two', 80);
    await library.addHomebrew(
      Homebrew(
        id: 'org.example.lumen',
        platform: 'switch',
        name: 'Lumen',
        version: '1',
        build: 1,
        package: made('one', one, 'switch1'),
        consolePackages: [made('two', two, 'switch2')],
      ),
      {'one': LibraryFile.fromBytes(one), 'two': LibraryFile.fromBytes(two)},
    );
    final running = await start(library: library);
    addTearDown(running.stop);
    final client = clientOf(running);
    final app = (await client.apps()).items.single;
    expect(app.consoles, ['switch2']);
    expect(app.minSystem?.version, '20.0.0'); // what a rebuilt app used to lose
    final listed = (await client.homebrewList()).items.single;
    expect(listed.package.manifest, isNull);
    expect(listed.consolePackages!.single.manifest, isNull);
    final entry = await client.homebrewEntry('org.example.lumen');
    expect(entry.consolePackages!.single.manifest, isNotNull);
    final sink = MemorySink();
    await client.downloadPackage(entry, pickForConsole(entry, 'switch2'), sink);
    expect(sink.bytes, two);
  });

  group('what a server says of itself (SPEC.md § 4.2)', () {
    test('is the same for all, in the language asked for', () async {
      // [L-4.2-11]
      final running = await start(pairs: true);
      addTearDown(running.stop);
      const path = '$demoBase/v1';
      final plain = await raw(running, 'GET', path);
      final about = map(plain.json['about']);
      expect(about['provider'], 'Mira');
      expect(map(about['website'])['external'], isTrue);
      expect(plain.json['language'], 'en');
      expect(about['text'], startsWith('A small shelf'));
      final french = await raw(
        running,
        'GET',
        path,
        headers: {'Accept-Language': 'fr-CA, en;q=0.5'},
      );
      expect(french.json['language'], 'fr');
      expect(french.headers['content-language'], 'fr');
      expect(map(french.json['about'])['text'], startsWith('Une petite'));
    });

    test('the message of the day too has its languages', () async {
      final server = LanternServer(
        await demoLibrary(),
        ServerOptions(
          uid: demoUid,
          name: 'n',
          motds: const {'en': 'Welcome', 'fr': 'Bienvenue'},
          about: demoAbout(),
        ),
      );
      final reply = await server.handle(
        ServerRequest(
          method: 'GET',
          path: wellKnown,
          headers: Headers.of({'Accept-Language': 'fr'}),
        ),
      );
      expect(reply.headers['Content-Language'], 'fr');
      expect(
        () => LanternServer(
          MemoryLibrary(demoBase),
          ServerOptions(uid: demoUid, name: 'n', motd: 'a', motds: const {}),
        ),
        throwsA(isA<DocumentException>()),
      );
    });

    test('its icon is served to whoever asks', () async {
      // [L-4.2-14]
      final running = await start(pairs: true);
      addTearDown(running.stop);
      final hello = (await raw(running, 'GET', '$demoBase/v1')).json;
      final url = map(map(hello['about'])['icon'])['url']! as String;
      for (final headers in [
        <String, String>{},
        {'Authorization': 'Bearer et_unknown'},
      ]) {
        final r = await raw(running, 'GET', url, headers: headers);
        expect(r.status, 200);
        expect(r.body, demoPng());
        expect(r.headers['content-type'], 'image/png');
        expect(
          r.headers['cache-control'],
          'public, max-age=31536000, immutable',
        );
        expect(r.headers['vary'] ?? '', isNot(contains('Authorization')));
        final again = await raw(
          running,
          'GET',
          url,
          headers: {...headers, 'If-None-Match': r.headers['etag']!},
        );
        expect(again.status, 304);
        expect(again.headers['cache-control'], startsWith('public'));
      }
      final other = url.replaceFirst('.png', '.jpg');
      expect((await raw(running, 'GET', other)).status, 404);
      expect((await raw(running, 'POST', url)).status, 405);
    });

    test('is refused when no client would read it', () {
      // [L-4.2-13]
      for (final bad in <ServerAbout Function()>[
        () => ServerAbout(provider: 'a\nb'),
        () => ServerAbout(provider: ' '),
        () => ServerAbout(texts: const {}),
        () => ServerAbout(text: 'x' * 5000),
        () => ServerAbout(text: 'a', texts: const {'en': 'a'}),
        () => ServerAbout(website: 'http://shelf.example.org/'),
        () => ServerAbout(accountUrl: 'javascript:alert(1)'),
        () => ServerAbout(icon: utf8.encode('<svg/>')),
        () => ServerAbout(icon: demoPng(32)),
      ]) {
        expect(bad, throwsA(isA<DocumentException>()));
      }
    });

    test('a client reads the icon, checked and without its token', () async {
      // [L-4.2-13] [L-4.2-15]
      final data = demoPng();
      final icon = <String, Object?>{
        'url': '/i.png',
        'sha256': sha256Hex(data),
        'type': 'image/png',
        'width': 96,
        'size': data.length,
      };
      (Client, Scripted) of(Map<String, Object?>? icon, Uint8List data) {
        final server = Scripted(
          (request, _) => request.url.endsWith('/.well-known/lantern')
              ? document(
                  hello({
                    'about': icon == null ? null : {'icon': icon},
                  }),
                )
              : Response.bytes(
                  200,
                  Headers.of({'Content-Type': 'image/png'}),
                  data,
                ),
        );
        final client = Client(shelf, server, scripted.options())
          ..setToken('et_secret');
        return (client, server);
      }

      final (client, server) = of(icon, data);
      expect(await client.serverIcon(), data);
      expect(server.sent.last.headers.contains('Authorization'), isFalse);
      final longer = Uint8List.fromList([...data, 1]);
      expect(await of(icon, longer).$1.serverIcon(), isNull);
      expect(await of(null, data).$1.serverIcon(), isNull);
      for (final refused in [
        {...icon, 'url': 'https://elsewhere.example.org/i.png'},
        {...icon, 'size': iconLimit + 1},
      ]) {
        final (client, server) = of(refused, data);
        expect(await client.serverIcon(), isNull);
        expect(server.sent, hasLength(1)); // not even asked for
      }
    });

    test('a static library has its icon, and no account', () async {
      final folder = await Directory.systemTemp.createTemp('lantern-about');
      addTearDown(() => folder.delete(recursive: true));
      await exportStatic(
        await demoLibrary(),
        folder.path,
        uid: demoUid,
        name: 'Shelf',
        about: demoAbout(),
      );
      final library = await StaticLibrary.open(FolderSource(folder.path));
      final about = library.handshake.about!;
      expect(about.provider, 'Mira');
      expect(about.accountUrl, isNull);
      expect(library.handshake.features['account'], 0);
      expect(library.handshake.features['messages'], 0);
      expect(await library.serverIcon(), demoPng());
      File('${folder.path}/${about.icon!.url}').writeAsBytesSync([0x89, 0x50]);
      expect(await library.serverIcon(), isNull);
    });
  });
}
