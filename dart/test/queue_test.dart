// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A client whose file waits for its turn (SPEC.md § 25.5): it waits however
// long, one asks for all, and the file begins by itself.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'support/bench.dart';
import 'support/household.dart';
import 'support/scripted.dart' show document, problemAnswer;

/// A client that waits.
const ClientOptions inLine = ClientOptions(onQueue: _yes);

bool _yes(QueuePlace place) => true;

const Duration turn = Duration(minutes: 20); // the demo line's

Future<Bench> busy([ClientOptions options = inLine, bool chunks = false]) =>
    Bench.open(options: options, chunks: chunks, lined: true);

/// The error of a file that waits, which [call] throws.
Future<ProblemException> queued(Future<Object?> Function() call) async {
  try {
    await call();
  } on ProblemException catch (error) {
    expect(error.kind, ProblemKind.queued);
    expect(error.queue, isNotNull);
    return error;
  }
  fail('no error');
}

void main() {
  // L-25.5-2, L-25.5-5
  test('the vectors are read', () {
    final vectors =
        jsonDecode(File('../spec/vectors/queue.json').readAsStringSync())
            as Map<String, Object?>;
    Map<String, Object?> problem(Object? place) => {
      'schema': 1,
      'type': 'about:blank',
      'title': 'Waiting',
      'status': 503,
      'code': 'queued',
      'queue': ?place,
    };
    QueuePlace? read(Object? place) =>
        readQueuePlace(Problem.fromJson(problem(place)).queue);
    final cases = (vectors['cases']! as List).cast<Map<String, Object?>>();
    expect(cases, isNotEmpty);
    for (final c in cases) {
      final QueuePlace? got;
      if (c.containsKey('retry_after')) {
        final after = c['retry_after'];
        final error = problemError(
          503,
          utf8.encode(jsonEncode(problem(c['queue']))),
          after == null ? null : '$after',
        );
        expect(error.kind, ProblemKind.queued);
        expect(error.retryAfter, error.queue!.retry);
        got = error.queue;
      } else {
        got = read(c['queue']);
      }
      expect(got?.toJson(), c['reads'], reason: '${c['name']}');
    }
    final ask = (vectors['ask']! as List).cast<Map<String, Object?>>();
    expect(ask, isNotEmpty);
    for (final c in ask) {
      expect(
        queueAllows(
          read(c['queue']),
          (c['waited']! as num).toDouble(),
          told: c['told'] == true,
        ),
        c['may'],
        reason: '${c['name']}',
      );
    }
  });

  test('who says that it can wait', () {
    for (final yes in ['?1', ' ?1 ', '?1;late']) {
      expect(canWaitInQueue(yes), isTrue, reason: yes);
    }
    for (final no in ['?0', '1', '?11', '', null]) {
      expect(canWaitInQueue(no), isFalse, reason: no);
    }
  });

  for (final via in [false, true]) {
    final how = via ? 'with the sources of a grant' : 'alone';

    // L-25.5-1, L-25.5-2, L-25.5-4
    test('it waits and goes on by itself, $how', () async {
      final told = <QueuePlace>[];
      final bench = await busy(
        ClientOptions(
          patience: const Duration(seconds: 10),
          onQueue: (place) {
            told.add(place);
            return true;
          },
        ),
      );
      final (app, sink) = (await bench.app(), await stopped());
      final looked = <Duration>[];
      bench.before = (request) {
        if (request.url.endsWith('/queue')) {
          looked.add(bench.slept);
        }
        return null;
      };
      await bench.get(app, sink, via: via);
      got(sink);
      expect(bench.slept, greaterThanOrEqualTo(turn));
      expect(
        bench.heard.where((w) => w > Duration.zero).length,
        greaterThanOrEqualTo(turn.inSeconds),
      );
      expect(told.length, greaterThan(1));
      for (final place in told) {
        expect(
          (place.state, place.position, place.priority),
          (queueWaiting, 1, false),
        );
      }
      expect(bench.ranges, hasLength(2));
      expect(bench.ranges.last, startsWith('bytes=$left-'));
      for (var i = 1; i < looked.length; i++) {
        expect(
          looked[i] - looked[i - 1],
          greaterThanOrEqualTo(const Duration(seconds: 10)),
        );
      }
      expect(bench.client.place, isNull);
    });

    // L-25.5-6
    test('one that is given up gives its place back, $how', () async {
      final bench = await busy(ClientOptions(onQueue: (_) => false));
      final (app, sink) = (await bench.app(), await stopped());
      final error = await queued(() => bench.get(app, sink, via: via));
      expect(error.queue!.position, 1);
      expect(bench.asked.last, '/queue');
      expect(bench.line!.places, 0);
      expect(sink.bytes, hasLength(left));
    });
  }

  test('what the application throws ends the wait', () async {
    final bench = await busy(
      ClientOptions(onQueue: (_) => throw StateError('stop')),
    );
    final sink = await stopped();
    final app = await bench.app();
    await expectLater(
      bench.get(app, sink, via: false),
      throwsA(isA<StateError>()),
    );
    expect(sink.bytes, hasLength(left));
    expect(bench.line!.places, 1); // it may ask again, or give it back
    await bench.client.leaveQueue();
    expect(bench.line!.places, 0);
    expect(bench.client.place, isNull);
  });

  test('without onQueue the server sends the bytes', () async {
    final bench = await busy(const ClientOptions());
    final sink = MemorySink();
    await bench.get(await bench.app(), sink, via: false);
    got(sink);
    expect(bench.slept, Duration.zero);
    expect(bench.canWait, [null]);
    expect(bench.line!.asked.single.$2.canWait, isFalse);
  });

  test('a file read by chunks waits', () async {
    final bench = await busy(inLine, true);
    final app = await bench.app();
    final bytes = BytesBuilder();
    await bench.client.readAppChecked(
      app,
      const Sources(),
      (chunk) async => bytes.add(chunk),
    );
    expect(bytes.takeBytes(), file);
    expect(bench.slept, greaterThanOrEqualTo(turn));
  });

  test('a differential update waits', () async {
    final bench = await busy(inLine, true);
    final (app, sink) = (await bench.app(), MemorySink());
    final report = await bench.client.downloadAppWithSeeds(app, sink, [older]);
    got(sink);
    expect(report!.read, 4 * piece);
    expect(bench.slept, greaterThanOrEqualTo(turn));
  });

  test('one that is given up is kept, and not read whole', () async {
    final bench = await busy(ClientOptions(onQueue: (_) => false), true);
    final (app, sink) = (await bench.app(), MemorySink());
    await queued(() => bench.client.downloadAppWithSeeds(app, sink, [older]));
    expect(bench.count('/files/'), 1);
    expect(sink.bytes, isNotEmpty);
  });

  // The file is asked for at once, and nothing before it. L-25.5-2
  test('the event ends the wait', () async {
    final bench = await busy();
    final (app, sink) = (await bench.app(), MemorySink());
    final since = (await bench.client.changes()).since;
    var sleeps = 0;
    bench.onSleep = () async {
      if (++sleeps == 3) {
        bench.line!.free();
        await bench.client.pollEvents(since, 0);
      }
    };
    await bench.get(app, sink, via: false);
    got(sink);
    expect(sleeps, 3);
    expect((bench.count('/files/'), bench.count('/queue')), (2, 0));
  });

  // L-25.5-3
  test('one asks for all', () async {
    final bench = await busy();
    final app = await bench.app();
    final sinks = [for (var i = 0; i < 6; i++) MemorySink()];
    await Future.wait([
      for (final sink in sinks) bench.get(app, sink, via: false),
    ]);
    sinks.forEach(got);
    expect(
      bench.count('/queue'),
      lessThanOrEqualTo(bench.slept.inSeconds ~/ 10 + 1),
    );
    // Each may have been on its way when the first was told; none twice since
    expect(bench.count('/files/'), lessThanOrEqualTo(12));
  });

  // L-25.5-8
  test('a pass is used when the app asks', () async {
    final bench = await busy();
    final client = bench.client;
    final app = await bench.app();
    Future<void> take(String token) => queued(
      () => bench
          .clientOf(token, ClientOptions(onQueue: (_) => throw _stop))
          .downloadApp(app, MemorySink())
          .onError<_Stop>((_, _) => throw _waits),
    );
    await take(ownerToken);
    await expectLater(
      client.useQueuePass(),
      throwsA(
        isA<ProblemException>().having(
          (e) => e.kind,
          'kind',
          ProblemKind.conflict,
        ),
      ),
    );
    expect((await client.queuePlace())!.state, queueFull);
    await take(readerToken);
    final place = (await client.useQueuePass())!;
    expect((place.priority, place.position, place.passes), (true, 1, 1));
    expect(client.place, same(place));
    await client.leaveQueue();
    expect((await client.queuePlace())!.position, 2);
  });

  test('a server that is off, or in maintenance, meanwhile', () async {
    final bench = await busy(
      ClientOptions(onQueue: (_) => true, onMaintenance: (_) => true),
    );
    final (app, sink) = (await bench.app(), MemorySink());
    var planned = false;
    bench.before = (_) {
      final waited = bench.slept.inSeconds;
      if (waited > 100 && waited < 400) {
        throw const TransportException('nobody answers');
      }
      if (waited > 500 && !planned) {
        planned = true;
        bench.maintenance.plan(
          PlannedMaintenance(end: bench.now.add(const Duration(minutes: 10))),
        );
      }
      return null;
    };
    await bench.get(app, sink, via: false);
    got(sink);
    expect(planned, isTrue);
    expect(bench.slept, greaterThanOrEqualTo(const Duration(seconds: 1100)));
  });

  // A wait of its Retry-After. L-25.5-5
  test('a 503 without a place to read', () async {
    final bench = await busy();
    final (app, sink) = (await bench.app(), MemorySink());
    bench.before = (request) {
      if (request.url.contains('/files/') && bench.slept.inSeconds < 40) {
        return document(
          {
            'schema': 1,
            'type': 'about:blank',
            'title': 'Wait',
            'status': 503,
            'code': 'queued',
            'queue': '4th',
          },
          status: 503,
          headers: Headers.of({
            'Content-Type': 'application/problem+json',
            'Retry-After': '40',
          }),
        );
      }
      if (request.url.endsWith('/queue')) {
        bench.server.queue = null;
      }
      return null;
    };
    await bench.get(app, sink, via: false);
    got(sink);
    expect(bench.slept, const Duration(seconds: 40));
  });

  // L-25.1-7: a mirror has no line
  test("a mirror's 503 is not the server's", () async {
    final bench = await Bench.open(options: inLine);
    final app = await bench.app();
    final sink = MemorySink();
    final mirror = IoTransport();
    addTearDown(() => mirror.close(force: true));
    final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => http.close(force: true));
    http.listen((request) async {
      request.response
        ..statusCode = 503
        ..headers.set('Retry-After', '60')
        ..headers.set('Content-Type', 'application/problem+json');
      await request.response.addStream(problemAnswer(503, 'queued').body);
      await request.response.close();
    });
    await bench.client.downloadVia(
      app.file,
      [Mirror(url: 'http://127.0.0.1:${http.port}/game.nsp')],
      Expected(sha256: app.sha256, size: app.size),
      sink,
      Sources(mirrorTransport: mirror),
    );
    got(sink);
    expect(bench.client.place, isNull);
  });
}

final class _Stop implements Exception {
  const _Stop();
}

const _Stop _stop = _Stop();

/// The device keeps the place it took.
const ProblemException _waits = ProblemException(
  status: 503,
  kind: ProblemKind.queued,
  queue: QueuePlace(state: queueWaiting),
);
