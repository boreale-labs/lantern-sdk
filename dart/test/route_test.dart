// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The client against the mirrors a server names in its grants (SPEC.md § 19.7),
// which misbehave: over the Dart server, and over the scenario
// `sources-hostile` of the malicious one.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/src/reader.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'io_peer_transport_test.dart' show certificate;
import 'support/scripted.dart' show problemAnswer;
import 'support/served.dart';
import 'support/servers.dart';

/// The chunks of the tests' file.
const int piece = 65536;

final Uint8List file = blob('a file that mirrors hold', 10 * piece + 123);

/// A mirror that answers as its behaviour says: `good`, `lies`, `lies late`, a
/// status, `cut`, `stalls`, `drips`, `redirect`, `whole`, `forbidden once`,
/// `gone later`.
final class Mirrored {
  final HttpServer http;
  final Uint8List data;
  String how;
  final List<Map<String, String>> seen = [];
  final Completer<void> _stop = Completer<void>();

  Mirrored._(this.http, this.data, this.how);

  static Future<Mirrored> start(
    String how, {
    Uint8List? data,
    SecurityContext? tls,
  }) async {
    final address = InternetAddress.loopbackIPv4;
    final m = Mirrored._(
      tls == null
          ? await HttpServer.bind(address, 0)
          : await HttpServer.bindSecure(address, 0, tls),
      data ?? file,
      how,
    );
    m.http.listen(
      (r) => m._answer(r).onError((_, _) {}),
      onError: (Object _) {}, // a client that left the handshake
    );
    addTearDown(() {
      m._stop.complete();
      return m.http.close(force: true);
    });
    return m;
  }

  List<String> get ranges => [for (final h in seen) h['range'] ?? ''];

  Future<void> _answer(HttpRequest request) async {
    final headers = <String, String>{};
    request.headers.forEach((name, values) => headers[name] = values.join(','));
    seen.add(headers);
    final n = seen.length;
    final how = switch (this.how) {
      'forbidden once' when n == 1 => '403',
      'gone later' when n > 1 => '404',
      final other => other,
    };
    final answer = request.response..bufferOutput = false;
    if (int.tryParse(how) case final int status) {
      answer.statusCode = status;
      return answer.close();
    }
    if (how == 'redirect') {
      answer
        ..statusCode = 302
        ..headers.set('Location', '/elsewhere');
      return answer.close();
    }
    final asked = RegExp(
      r'^bytes=(\d+)-(\d+)$',
    ).firstMatch(headers['range'] ?? '')!;
    final (start, end) = (int.parse(asked[1]!), int.parse(asked[2]!));
    var body = data.sublist(start, end + 1);
    if (how == 'lies') {
      body[0] ^= 1;
    } else if (how == 'lies late' && start <= 3 * piece && 3 * piece <= end) {
      body[3 * piece - start] ^= 1;
    } else if (how == 'whole') {
      body = data;
    }
    answer.statusCode = how == 'whole' ? 200 : 206;
    if (how != 'whole') {
      answer.headers.set('Content-Range', 'bytes $start-$end/${data.length}');
    }
    answer.contentLength = body.length;
    switch (how) {
      case 'cut' || 'stalls':
        answer.add(Uint8List.sublistView(body, 0, 2 * piece + 7));
        await answer.flush();
        if (how == 'stalls') {
          await _stop.future;
        }
        final socket = await answer.detachSocket(writeHeaders: false);
        socket.destroy();
      case 'drips':
        for (var i = 0; i < body.length && !_stop.isCompleted; i++) {
          answer.add([body[i]]);
          await answer.flush();
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
      default:
        answer.add(body);
        await answer.close();
    }
  }
}

/// A sink that tells how much it was given.
final class Watched implements DownloadSink {
  final MemorySink inner = MemorySink();
  final Future<void> Function(int size) told;
  Watched(this.told);
  @override
  Future<int> heldSize() => inner.heldSize();
  @override
  Stream<List<int>> held() => inner.held();
  @override
  Future<void> append(List<int> chunk) async {
    await inner.append(chunk);
    await told(await inner.heldSize());
  }

  @override
  Future<void> reset() => inner.reset();
  @override
  Future<void> commit() => inner.commit();
}

/// The client's way to its server, which counts the reads of the file there,
/// and can lose it.
final class Watching implements Transport {
  final Transport inner;
  int reads = 0;
  bool gone = false;
  Watching(this.inner);

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    if (request.url.contains('/files/')) {
      reads++;
      if (gone) {
        return problemAnswer(404, 'not_found');
      }
    }
    return inner.send(request, timeout: timeout);
  }

  @override
  void pinSeen(String spki) => inner.pinSeen(spki);
}

void main() {
  late MemoryLibrary shelf;
  late Watching way;
  late App app;
  late Client client;
  late List<GrantSource> named;
  late int grants;
  late IoSourceTransport transport;
  late double later;

  Client newClient(String url) {
    final http = IoTransport();
    addTearDown(() => http.close(force: true));
    return Client(
      url,
      way = Watching(http),
      ClientOptions(platform: 'switch', clock: () => systemTime() + later),
    );
  }

  setUp(() async {
    paceForTests = const Pace(range: 4 * piece, measure: piece);
    addTearDown(() => paceForTests = null);
    named = [];
    grants = 0;
    later = 0;
    shelf = MemoryLibrary(demoBase);
    final added = shelf.addAppBytes(
      const App(
        id: '',
        platform: 'switch',
        titleId: '0100AB1200010000',
        appId: '0100AB1200010000',
        type: 'base',
        versionCode: 0,
        name: 'Lumen Drift',
        size: 0,
        format: 'nsp',
        sha256: '',
        added: '2026-10-10T12:00:00Z',
        file: '',
      ),
      file,
    );
    app = await shelf.addChunkIndex(added.id, chunkerSize: piece, fixed: true);
    final running = await start(
      library: shelf,
      peers: PeersOptions(
        lifetime: 300,
        sources: (_) {
          grants++;
          return named;
        },
      ),
    );
    addTearDown(running.stop);
    client = newClient(running.url);
    transport = IoSourceTransport();
    addTearDown(() => transport.close(force: true));
  });

  /// Names one more mirror, which behaves as [how] says.
  Future<Mirrored> mirror(
    String how, {
    Uint8List? data,
    SecurityContext? tls,
    String? spki,
  }) async {
    final m = await Mirrored.start(how, data: data, tls: tls);
    final scheme = tls == null ? 'http' : 'https';
    named.add(
      GrantSource(url: '$scheme://127.0.0.1:${m.http.port}/blobs', spki: spki),
    );
    return m;
  }

  Sources sources([MirrorMemory? memory]) =>
      Sources(sourceTransport: transport, memory: memory);

  /// Reads the file, which must be the server's.
  Future<Source> download([MirrorMemory? memory]) async {
    final sink = MemorySink();
    final from = await client.downloadAppVia(app, sink, sources(memory));
    expect(sink.committed, isTrue);
    expect(sink.bytes, file);
    return from;
  }

  // L-19.7-7 L-19.1-2
  test('the first source serves the file, sent the grant alone', () async {
    final first = await mirror('good');
    final second = await mirror('good');
    expect(await download(), Source.named);
    expect(first.ranges, [
      'bytes=0-262143',
      'bytes=262144-524287',
      'bytes=524288-${file.length - 1}',
    ]);
    expect(second.seen, isEmpty);
    expect((grants, way.reads), (1, 0));
    for (final headers in first.seen) {
      expect(headers.keys.toSet().difference({'host', 'content-length'}), {
        'accept-encoding',
        'lantern-grant',
        'range',
        'user-agent',
      });
    }
  });

  // L-19.7-8 L-19.7-9 L-19.7-11
  const starts = {
    'lies late': 3 * piece,
    'cut': 2 * piece,
    'gone later': 4 * piece,
  };
  for (final how in [
    'lies', 'lies late', '404', '429', '503', '500', 'cut', //
    'redirect', 'whole', 'gone later',
  ]) {
    test('one that answers "$how" is left for the next', () async {
      final bad = await mirror(how);
      final good = await mirror('good');
      expect(await download(), Source.named);
      expect(bad.seen, hasLength(how == 'gone later' ? 2 : 1));
      expect(good.ranges.first, startsWith('bytes=${starts[how] ?? 0}-'));
      expect(way.reads, 0);
    });
  }

  // L-19.7-3 L-19.7-11
  for (final how in ['lies', '404', 'cut', '403']) {
    test('the server is the last, after two that answer "$how"', () async {
      final bad = [await mirror(how), await mirror(how)];
      expect(await download(), Source.server);
      for (final m in bad) {
        expect(m.seen.length, inInclusiveRange(1, 2));
      }
    });
  }

  // L-19.7-10
  test('a liar is left for an hour', () async {
    final liar = await mirror('lies');
    final gone = await mirror('404');
    final good = await mirror('good');
    var now = 0.0;
    final memory = MirrorMemory(clock: () => now);
    await download(memory);
    await download(memory);
    expect([liar.seen.length, gone.seen.length, good.seen.length], [1, 2, 6]);
    now = 3601;
    await download(memory);
    expect(liar.seen, hasLength(2));
  });

  // L-19.7-12
  test('a 403 asks for another grant, once', () async {
    final m = await mirror('forbidden once');
    expect(await download(), Source.named);
    expect(grants, 2);
    expect(m.seen, hasLength(4));
    expect(m.ranges[1], 'bytes=0-262143');
  });

  // L-19.7-12
  test('a grant about to expire is renewed, its sources followed', () async {
    final first = await mirror('good');
    late Mirrored second;
    final sink = Watched((size) async {
      if (size == 4 * piece) {
        named = [];
        second = await mirror('good');
        later = 290; // of the 300 the grant lives
      }
    });
    await client.downloadAppVia(app, sink, sources());
    expect(sink.inner.bytes, file);
    expect((grants, first.seen.length, second.seen.length), (2, 1, 2));
  });

  // L-19.7-11
  for (final (how, from) in [('stalls', 2 * piece), ('drips', 0)]) {
    test('one that $how is left', () async {
      paceForTests = const Pace(
        range: 4 * piece,
        measure: piece,
        silence: Duration(milliseconds: 400),
      );
      await mirror(how);
      final good = await mirror('good');
      final watch = Stopwatch()..start();
      await download();
      expect(watch.elapsed, lessThan(const Duration(seconds: 10)));
      expect(good.ranges.first, startsWith('bytes=$from-'));
    });
  }

  // L-19.7-20
  test('the first three are measured with bytes needed anyway', () async {
    paceForTests = const Pace(
      range: 4 * piece,
      measure: piece,
      measureFrom: piece,
    );
    final mirrors = [for (var i = 0; i < 4; i++) await mirror('good')];
    final memory = MirrorMemory();
    await download(memory);
    var total = 0;
    var requests = 0;
    for (final (i, m) in mirrors.indexed) {
      if (i == 3) {
        expect(m.seen, isEmpty);
      } else {
        expect(m.ranges.first, 'bytes=${i * piece}-${(i + 1) * piece - 1}');
      }
      for (final range in m.ranges) {
        final ends = range.substring(6).split('-').map(int.parse).toList();
        total += ends[1] - ends[0] + 1;
        requests++;
      }
    }
    expect(total, file.length);
    await download(memory);
    final after = mirrors.fold(0, (n, m) => n + m.seen.length);
    expect(after - requests, 3, reason: 'nothing is measured again');
  });

  // L-19.7-9
  test('a file without an index is checked at its end', () async {
    app = App.fromJson(app.toJson()..remove('chunks'));
    final liar = await mirror('lies late');
    final good = await mirror('good');
    final memory = MirrorMemory();
    expect(await download(memory), Source.named);
    expect(liar.seen, hasLength(3));
    expect(good.ranges.first, startsWith('bytes=0-'));
    expect(memory.banned(named.first.url), isTrue);
    // The two gave some of it: the server, then, and none is called a liar.
    liar.how = 'gone later';
    liar.seen.clear();
    good.how = 'lies';
    final none = MirrorMemory();
    expect(await download(none), Source.server);
    expect(named.any((s) => none.banned(s.url)), isFalse);
  });

  test('what was checked is not read again', () async {
    final folder = await Directory.systemTemp.createTemp('lantern-route-');
    addTearDown(() => folder.delete(recursive: true));
    final good = await mirror('good');
    final path = '${folder.path}/got.nsp';
    File('$path.part').writeAsBytesSync(file.sublist(0, 5 * piece + 99));
    await client.downloadAppVia(app, FileSink(path), sources());
    expect(File(path).readAsBytesSync(), file);
    expect(File('$path.part').existsSync(), isFalse);
    expect(good.ranges.first, startsWith('bytes=${5 * piece}-'));
    // A sink that cannot drop its end starts again
    final sink = Watched((_) async {});
    await sink.append(file.sublist(0, 5 * piece + 99));
    good.seen.clear();
    await client.downloadAppVia(app, sink, sources());
    expect(sink.inner.bytes, file);
    expect(good.ranges.first, startsWith('bytes=0-'));
  });

  test('the server says the last word, the checked part is kept', () async {
    final cut = await mirror('cut');
    way.gone = true;
    final sink = MemorySink();
    await expectLater(
      client.downloadAppVia(app, sink, sources()),
      throwsA(
        isA<ProblemException>().having(
          (e) => e.kind,
          'kind',
          ProblemKind.notFound,
        ),
      ),
    );
    expect(sink.bytes, file.sublist(0, 2 * piece));
    expect(sink.committed, isFalse);
    expect(cut.seen, hasLength(1));
  });

  test('what the sink throws ends the download', () async {
    await mirror('good');
    final sink = Watched((_) => throw const FileSystemException('full'));
    await expectLater(
      client.downloadAppVia(app, sink, sources()),
      throwsA(isA<FileSystemException>()),
    );
    expect(way.reads, 0);
  });

  test('without a transport for them, no grant is asked', () async {
    final m = await mirror('good');
    final sink = MemorySink();
    expect(
      await client.downloadAppVia(app, sink, const Sources()),
      Source.server,
    );
    expect((grants, m.seen.length), (0, 0));
  });

  // L-19.7-6 L-19.7-18
  test('the spki stands in for the CA store', () async {
    final folder = await Directory.systemTemp.createTemp('lantern-route-');
    addTearDown(() => folder.delete(recursive: true));
    final made = await certificate(folder, 'mirror');
    if (made == null) {
      return markTestSkipped('openssl is not here');
    }
    final tls = SecurityContext()
      ..useCertificateChain(made.$1)
      ..usePrivateKey(made.$2);
    final pin = spkiSha256Pem(File(made.$1).readAsStringSync());
    final unvouched = await mirror('good', tls: tls);
    final impostor = await mirror('good', tls: tls, spki: '4a' * 32);
    final right = await mirror('good', tls: tls, spki: pin);
    expect(await download(), Source.named);
    expect(unvouched.seen, isEmpty);
    expect(impostor.seen, isEmpty);
    expect(right.seen, hasLength(3));
  });

  // L-22.5-1 L-22.5-2 L-22.5-4
  test('an installer gets checked chunks, whoever sent them', () async {
    await mirror('lies late');
    await mirror('cut');
    final got = <Uint8List>[];
    Future<void> write(Uint8List chunk) async => got.add(chunk);
    // The last bytes are the server's: both mirrors were left
    expect(await client.readAppChecked(app, sources(), write), Source.server);
    expect(got, hasLength(11));
    expect(got.take(10).every((c) => c.length == piece), isTrue);
    expect(got.expand((c) => c), file);
    final without = App.fromJson(app.toJson()..remove('chunks'));
    await expectLater(
      client.readAppChecked(without, sources(), write),
      throwsA(isA<DocumentException>()),
    );
    expect(got, hasLength(11));
  });

  // L-22.5-3
  test('a wrong index is found at the end', () async {
    final other = Uint8List.fromList(file)..last ^= 1;
    final (_, raw) = await buildFixedIndex(Stream.value(other), piece);
    final index = utf8.encode(
      utf8.decode(raw).replaceFirst(sha256Hex(other), app.sha256),
    );
    shelf.addChunks(app.sha256, index);
    app = App.fromJson(
      app.toJson()..['chunks'] = chunksRefFor(app.chunks!.url, index).toJson(),
    );
    await mirror('good', data: other);
    var size = 0;
    await expectLater(
      client.readAppChecked(
        app,
        sources(),
        (chunk) async => size += chunk.length,
      ),
      throwsA(isA<IntegrityException>()),
    );
    expect(size, file.length);
    // The whole file, then, from the server
    expect(await download(), Source.server);
  });

  // L-22.3-3
  test('an update reads what it lacks from the sources', () async {
    final cut = await mirror('cut');
    final good = await mirror('good');
    final older = Uint8List.fromList(file);
    for (final at in [4, 5, 6, 7]) {
      older[at * piece] ^= 1;
    }
    final sink = MemorySink();
    final report = await client.downloadAppWithSeeds(app, sink, [
      older,
    ], sources: sources());
    expect(report?.read, 4 * piece);
    expect(sink.bytes, file);
    expect(cut.ranges, ['bytes=${4 * piece}-${8 * piece - 1}']);
    expect(good.ranges, ['bytes=${6 * piece}-${8 * piece - 1}']);
    expect(way.reads, 0);
    // Nothing in the seeds: the whole file, from the same places
    expect(
      await client.downloadAppWithSeeds(app, sink, [
        Uint8List(5),
      ], sources: sources()),
      isNull,
    );
    expect(sink.bytes, file);
    expect(way.reads, 0);
  });

  test('a package comes from the sources too', () async {
    final m = await mirror('good');
    const path = '/switch/org.example.paperlamp/org.example.paperlamp.nro';
    final manifest = [
      ManifestEntry(path: path, size: app.size, sha256: app.sha256),
    ];
    final package = Package(
      format: 'nro',
      file: app.file,
      size: app.size,
      sha256: app.sha256,
      manifestSha256: manifestDigest(manifest),
      path: path,
      chunks: app.chunks,
    );
    final entry = Homebrew(
      id: 'org.example.paperlamp',
      platform: 'switch',
      name: 'Paper Lamp',
      version: '1.0.0',
      build: 1,
      package: package,
    );
    final sink = MemorySink();
    expect(
      await client.downloadPackageVia(entry, package, sink, sources()),
      Source.named,
    );
    expect(sink.bytes, file);
    expect(m.seen, hasLength(3));
  });

  // L-19.1-1 L-19.1-2 L-19.7-7 L-19.7-8 L-19.7-9 L-19.7-11
  test(
    'sources-hostile: each is left, the file comes from the server',
    () async {
      paceForTests = null;
      final h = await Hostile.start('sources-hostile');
      addTearDown(h.stop);
      final reader = newClient(h.url)..setToken(h.token);
      final frost = (await reader.allApps()).first;
      final sink = MemorySink();
      final from = await reader.downloadAppVia(frost, sink, sources());
      expect(from, Source.server, reason: h.expect);
      expect(sha256Hex(sink.bytes), frost.sha256);
      final seen = await h.waitFor(7);
      expect(seen.where((r) => r.path.startsWith('/elsewhere/')), isEmpty);
      final asked = seen.where((r) => r.path.startsWith('/source/')).toList();
      expect(
        [for (final r in asked) r.path],
        ['/source/moved', '/source/half', '/source/other'],
      );
      for (final r in asked) {
        expect(r.grant, isNotNull);
        expect(r.authorization, isNull);
      }
      expect(seen.last.path, '/api/lantern/v1/files/f_frost');
      expect(seen.last.grant, isNull);
    },
    skip: skipWithoutPython,
  );
}
