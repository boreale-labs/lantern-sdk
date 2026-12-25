// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The sources of a grant (SPEC.md § 19.7) without a network: the vectors, what
// is remembered of the mirrors, and which source comes next.

import 'dart:convert';
import 'dart:io';
import 'dart:math' show min;
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/src/reader.dart';
import 'package:test/test.dart';

const int piece = 65536;

const Tuning tuning = Tuning(
  range: 4 * piece,
  measure: piece,
  measureFrom: piece,
);

final Uint8List data = Uint8List.fromList([
  for (var i = 0; i < 10 * piece + 123; i++) i % 251,
]);

String url(int i) => 'https://m$i.example.org/f';

List<Map<String, Object?>> vectors(String key) {
  final file = File('../spec/vectors/sources.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  final all = jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
  final cases = (all[key]! as List<Object?>).cast<Map<String, Object?>>();
  expect(cases, isNotEmpty);
  return cases;
}

/// A grant good for 400 s from 1000, that names a mirror by load.
Future<Grant> grant(List<String?> loads) async {
  final key = await SigningKey.fromSeed(List.filled(32, 7));
  final sha256 = sha256Hex(data);
  return Grant(
    schema: 1,
    sha256: sha256,
    size: data.length,
    grant: await signGrant(key, 'u', sha256, data.length, 1400),
    expires: '1970-01-01T00:23:20Z',
    sources: [
      for (final (i, load) in loads.indexed)
        GrantSource(url: url(i), load: load),
    ],
  );
}

Future<Route> route(MirrorMemory memory, List<String?> loads) async =>
    Route('https://s.example.org/f', const [], memory)
      ..granted(await grant(loads), 1000, named: true);

/// The source and the bytes of what is asked next, answered at [rate] bytes per
/// second.
(String, int, int) serve(FileReader reader, double rate) {
  final ask = reader.next();
  final body = Uint8List.sublistView(data, ask.start, ask.end + 1);
  expect(reader.came(ask, body.length, body.length / rate), isFalse);
  for (var at = 0; at < body.length;) {
    at = reader.take(ask, body, at).$2;
  }
  reader.ended(ask);
  return (ask.place.url, ask.start, ask.end);
}

void main() {
  final expected = Expected(sha256: sha256Hex(data), size: data.length);
  late ChunkList index;

  setUpAll(() async {
    (index, _) = await buildFixedIndex(Stream.value(data), piece);
  });

  group('the vectors', () {
    // L-19.7-5
    test('the sources a client may try', () {
      for (final c in vectors('lists')) {
        final given = c['sources'];
        final read = Grant.fromJson({
          'schema': 1,
          'sha256': '',
          'size': 1,
          'grant': 'g',
          'expires': '',
          if (c.containsKey('sources')) 'sources': given,
        });
        final want = [
          for (final i in (c['usable']! as List<Object?>).cast<int>())
            ((given! as List<Object?>)[i]! as Map<String, Object?>)['url'],
        ];
        final got = read.sources ?? const <GrantSource>[];
        expect([for (final s in got) s.url], want, reason: '${c['name']}');
        expect([for (final s in usableSources(given)) s.url], want);
        for (final s in got) {
          expect(s.load, anyOf(isNull, isIn(loads)), reason: '${c['name']}');
        }
      }
    });

    // L-19.7-6 L-19.7-18
    test('the connections that get the grant', () {
      for (final c in vectors('connections')) {
        expect(
          sourceTrusted(
            GrantSource.fromJson(c['source']),
            c['certificate_spki'] as String?,
            vouched: c['ca_store_accepts'] == true,
          ),
          c['sends_grant'],
          reason: '${c['name']}',
        );
      }
    });

    // L-19.7-9 L-19.7-11 L-19.7-12
    test('what is done of an answer', () {
      for (final c in vectors('answers')) {
        final then = afterSource(
          c['status'] as int?,
          intact: c['matches'] == true,
        );
        expect(then.name, c['then'], reason: '${c['name']}');
      }
    });

    // L-19.7-20 L-19.7-21
    test('the source that is taken', () {
      for (final c in vectors('choices')) {
        final sources = (c['sources']! as List<Object?>)
            .map(GrantSource.fromJson)
            .toList();
        final rates = (c['rates']! as List<Object?>).cast<num?>();
        expect(
          chooseSource([for (final s in sources) s.load], rates),
          c['takes'],
          reason: '${c['name']}',
        );
      }
    });
  });

  // L-19.7-10
  test('a memory keeps a mirror by its origin, for an hour, 256 at most', () {
    var now = 0.0;
    final memory = MirrorMemory(clock: () => now)
      ..lied('https://M.example.org/a')
      ..measured('https://m.example.org:443/b', 5);
    expect(memory.banned('https://m.example.org/c'), isTrue);
    expect(memory.banned('https://m.example.org:8443/c'), isFalse);
    expect(memory.rate('https://m.example.org/c'), 5);
    now = 3600;
    expect(memory.banned('https://m.example.org/c'), isFalse);
    expect(memory.rate('https://m.example.org/c'), isNull);
    memory.lied(url(0));
    for (var i = 1; i <= 256; i++) {
      memory.measured(url(i), 1);
    }
    expect(memory.banned(url(0)), isFalse);
    expect(memory.rate(url(1)), 1);
  });

  // L-19.7-20 L-19.7-21: three at most, with bytes needed anyway; what was
  // learnt serves the next file.
  test('the first sources are measured, and the fastest kept', () async {
    final memory = MirrorMemory();
    const loads = [null, null, 'high', null];
    final reader = FileReader(
      expected,
      index,
      await route(memory, loads),
      tuning,
    );
    for (final (i, rate) in [1e6, 3e6, 9e6].indexed) {
      expect(serve(reader, rate), (url(i), i * piece, (i + 1) * piece - 1));
    }
    // The third is the fastest, under a high load: the second, three times the
    // first.
    expect(serve(reader, 3e6), (url(1), 3 * piece, 7 * piece - 1));
    expect(serve(reader, 3e6), (url(1), 7 * piece, data.length - 1));
    expect(reader.finished && reader.finish(), isTrue);
    final next = FileReader(
      expected,
      index,
      await route(memory, loads),
      tuning,
    );
    expect(next.next().place.url, url(1));
  });

  test('one that fails its measure is passed by', () async {
    final reader = FileReader(
      expected,
      index,
      await route(MirrorMemory(), [null, null]),
      tuning,
    );
    final ask = reader.next();
    reader.route.failed(ask.place, const TransportException('lost'));
    expect(serve(reader, 1e6), (url(1), 0, piece - 1));
    expect(reader.next().place.url, url(1));
  });

  // L-19.7-12
  test('a grant about to expire is renewed, its sources followed', () async {
    final way = await route(MirrorMemory(), [null]);
    expect(way.needsGrant(1339), isFalse);
    expect(way.needsGrant(1340), isTrue);
    way.granted(await grant([null, null]), 1340, named: true);
    expect(way.named(), hasLength(2));
    // No grant any more: only the server is left, and asks for none.
    way.granted(null, 1390, named: true);
    expect(way.needsGrant(1399), isFalse);
    expect(way.current().via, Via.server);
  });

  // L-19.7-22: half the rate it had for 10 seconds; not again before a minute.
  test('a slow source is changed once a minute', () async {
    var now = 0.0;
    final memory = MirrorMemory(clock: () => now);
    for (var i = 0; i < 3; i++) {
      memory.measured(url(i), 200000);
    }
    final size = 2000000;
    final reader = FileReader(
      Expected(sha256: expected.sha256, size: size),
      null,
      await route(memory, [null, null, null]),
      Tuning(range: size, measure: piece, measureFrom: piece),
    );
    // 50 KB/s: above the floor, under half of what it gave.
    (Place, bool) slowly() {
      final ask = reader.next();
      for (var i = 0; i < 3; i++) {
        now += 6;
        if (reader.came(ask, 300000, 6)) {
          return (ask.place, true);
        }
      }
      return (ask.place, false);
    }

    final (first, slow) = slowly();
    expect((first.url, slow), (url(0), true));
    reader.route.failed(first, const TransportException('slow'), slow: 50000);
    final (second, again) = slowly();
    expect((second.url, again), (url(1), false));
    // One that gives next to nothing is left at any time.
    final ask = reader.next();
    expect(reader.came(ask, 10, 11), isFalse);
    expect(reader.came(ask, 10, 0.1), isTrue);
  });

  test('more bytes than asked are refused', () async {
    final reader = FileReader(
      expected,
      null,
      await route(MirrorMemory(), [null]),
      tuning,
    );
    final ask = reader.next();
    expect(
      () => reader.came(ask, 4 * piece + 1, 0),
      throwsA(isA<IntegrityException>()),
    );
  });

  // L-22.5-1 L-22.5-2 L-22.5-3 L-22.5-4
  test('a file is given a checked chunk at a time', () async {
    final all =
        jsonDecode(File('../spec/vectors/chunks.json').readAsStringSync())
            as Map<String, Object?>;
    final streamed =
        (all['fixed']! as Map<String, Object?>)['streamed']!
            as Map<String, Object?>;
    final size = (streamed['file']! as Map<String, Object?>)['size']! as int;
    final seed = utf8.encode(
      (streamed['file']! as Map<String, Object?>)['seed']! as String,
    );
    final file = BytesBuilder();
    for (var i = 0; file.length < size; i++) {
      final counter = ByteData(8)..setUint32(4, i);
      file.add(sha256([...seed, ...counter.buffer.asUint8List()]));
    }
    final right = Uint8List.sublistView(file.toBytes(), 0, size);
    expect(sha256Hex(right), streamed['file_sha256']);
    for (final read
        in (streamed['reads']! as List<Object?>).cast<Map<String, Object?>>()) {
      final bytes = Uint8List.fromList(right);
      if (read['changed_byte'] case final int at) {
        bytes[at] ^= 1;
      }
      final list = ChunkList(
        sha256: streamed['file_sha256']! as String,
        size: size,
        alg: fixedChunkerAlgorithm,
        chunkerSize: piece,
        chunks: [
          for (final c
              in (read['chunks']! as List<Object?>).cast<List<Object?>>())
            ChunkEntry(c[0]! as int, c[1]! as String),
        ],
      );
      var given = 0;
      Object? failure;
      try {
        await for (final chunk in checkedChunks(
          list,
          Stream.fromIterable([
            for (var at = 0; at < size; at += 9973)
              bytes.sublist(at, min(at + 9973, size)),
          ]),
        )) {
          expect(chunk, hasLength(list.chunks[given].size));
          given++;
        }
      } on IntegrityException catch (error) {
        failure = error;
      }
      expect(given, read['handed_over'], reason: '${read['name']}');
      expect(failure == null, read['final'], reason: '${read['name']}');
    }
  });

  test('a sink keeps its first bytes', () async {
    final sink = MemorySink();
    await sink.append([1, 2, 3, 4]);
    await sink.truncate(2);
    await sink.append([5]);
    expect(sink.bytes, [1, 2, 5]);
  });
}
