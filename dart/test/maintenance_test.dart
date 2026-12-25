// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A client of a server in maintenance (SPEC.md § 4.4): what it asks nothing of,
// when it looks again, and its files. Nothing sleeps: the server and the client
// read one clock, which their waits move.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/src/later.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/household.dart';
import 'support/scripted.dart' show example, problemAnswer;
import 'support/served.dart';

const int piece = 65536;

/// The bytes an earlier call left of a file.
const int left = 100000;

final Uint8List file = blob(
  'a file of a server in maintenance',
  10 * piece + 123,
);

/// A version of the file that lacks its chunks 4 to 7.
final Uint8List older = () {
  final bytes = Uint8List.fromList(file);
  for (var at = 4; at < 8; at++) {
    bytes[at * piece] ^= 1;
  }
  return bytes;
}();

/// A server, a client of it, what the client asked, and their time.
final class Bench implements Transport {
  final IoTransport _http = IoTransport();
  final DateTime _start = DateTime.now().toUtc();
  Duration _passed = Duration.zero;

  /// How long the client slept.
  Duration slept = Duration.zero;
  late final Running _running;
  late final ServerMaintenance maintenance;
  late final Client client;

  /// The paths asked, below the base.
  final List<String> asked = [];

  /// The ranges asked of the files.
  final List<String> ranges = [];
  final List<Duration> heard = [];

  /// Told of each request before the server, which it may answer.
  Response? Function(Request request)? before;

  static Future<Bench> open({
    ClientOptions options = const ClientOptions(),
    bool chunks = false,
  }) async {
    final bench = Bench();
    final library = MemoryLibrary(demoBase);
    final app = library.addAppBytes(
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
        file: '',
      ),
      file,
    );
    if (chunks) {
      await library.addChunkIndex(app.id, chunkerSize: piece, fixed: true);
    }
    bench.maintenance = ServerMaintenance(clock: () => bench.now);
    bench._running = await start(
      library: library,
      pairs: true,
      backups: true,
      auth: household(),
      events: const EventOptions(),
      peers: const PeersOptions(),
      maintenance: bench.maintenance,
      clock: () => bench.now.millisecondsSinceEpoch ~/ 1000,
    );
    bench.client = bench.clientOf(readerToken, options);
    elapsedForTests = () => bench._passed.inMicroseconds / 1e6;
    sleepForTests = bench.sleep;
    addTearDown(() {
      elapsedForTests = null;
      sleepForTests = null;
      bench.maintenance.stop();
      bench._running.server.shutdown();
      bench._http.close(force: true);
      return bench._running.stop();
    });
    return bench;
  }

  DateTime get now => _start.add(_passed);

  void pass(Duration time) => _passed += time;

  Future<void> sleep(Duration time) async {
    slept += time;
    pass(time);
  }

  Client clientOf(String? token, [ClientOptions? options]) {
    final client = Client(
      _running.url,
      this,
      ClientOptions(
        platform: 'switch',
        clock: () => now.millisecondsSinceEpoch / 1000,
        onPace: (h) => heard.add(h.wait),
        patience: options?.patience ?? const Duration(minutes: 10),
        onMaintenance: options?.onMaintenance,
      ),
    );
    if (token != null) {
      client.setToken(token);
    }
    return client;
  }

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    final path = Uri.parse(request.url).path;
    const v1 = '$demoBase/v1';
    asked.add(path.startsWith(v1) ? path.substring(v1.length) : path);
    if (asked.last.startsWith('/files/')) {
      ranges.add(request.headers['Range'] ?? '');
    }
    return before?.call(request) ?? await _http.send(request, timeout: timeout);
  }

  @override
  void pinSeen(String spki) => _http.pinSeen(spki);

  /// How many requests began with one of these.
  int count(String prefix, [String? or]) => [
    for (final a in asked)
      if (a.startsWith(prefix) || (or != null && a.startsWith(or))) a,
  ].length;

  Future<App> app() async => (await client.apps()).items.first;

  /// Plans a maintenance as the first bytes of a file are asked for.
  void closesAtTheFirstBytes(Duration length) {
    var once = false;
    before = (request) {
      if (request.url.contains('/files/') && !once) {
        once = true;
        maintenance.plan(
          PlannedMaintenance(end: now.add(length), grace: Duration.zero),
        );
      }
      return null;
    };
  }

  /// Reads a file that has no index: alone, or with the sources of a grant.
  Future<void> get(App app, MemorySink sink, {required bool via}) async {
    if (via) {
      final transport = IoSourceTransport();
      try {
        await client.downloadAppVia(
          app,
          sink,
          Sources(sourceTransport: transport),
        );
      } finally {
        transport.close(force: true);
      }
    } else {
      await client.downloadApp(app, sink);
    }
  }
}

/// The refusal of a maintenance, which [call] throws.
Future<ProblemException> refused(Future<Object?> Function() call) async {
  try {
    await call();
  } on ProblemException catch (error) {
    expect(error.kind, ProblemKind.inMaintenance);
    expect(error.maintenance, isNotNull);
    expect(error.retryAfter, isNotNull);
    return error;
  }
  fail('no refusal');
}

/// Where a file goes, of which an earlier call left some.
Future<MemorySink> stopped() async {
  final sink = MemorySink();
  await sink.append(Uint8List.sublistView(file, 0, left));
  return sink;
}

void got(MemorySink sink) {
  expect(sink.committed, isTrue);
  expect(sink.bytes, file);
}

const Duration hour = Duration(hours: 1);

void main() {
  // L-4.4-14, L-4.4-16
  test('the vectors are read', () {
    final vectors =
        jsonDecode(File('../spec/vectors/maintenance.json').readAsStringSync())
            as Map<String, Object?>;
    final now =
        DateTime.parse(vectors['now']! as String).millisecondsSinceEpoch / 1000;
    // As the handshake says it
    Maintenance? read(Object? said) => readMaintenance(
      Handshake.fromJson({
        ...example('handshake'),
        'maintenance': said,
      }).maintenance,
      now,
    );
    final cases = (vectors['cases']! as List).cast<Map<String, Object?>>();
    expect(cases, isNotEmpty);
    for (final c in cases) {
      expect(
        read(c['maintenance'])?.toJson(),
        c['reads'],
        reason: '${c['name']}',
      );
    }
    final ask = (vectors['ask']! as List).cast<Map<String, Object?>>();
    expect(ask, isNotEmpty);
    for (final c in ask) {
      expect(
        maintenanceAllows(
          read(c['maintenance']),
          c['family']! as String,
          (c['waited']! as num).toDouble(),
        ),
        c['may'],
        reason: '${c['name']}',
      );
    }
  });

  test('a route has its family', () {
    const families = {
      'apps': 'library',
      '/apps/missing': 'library',
      'files/f_1': 'library',
      'chunks/sha256/00': 'deltas',
      'grants/sha256/00': 'peers',
      'media/m_1': 'titles',
      'uploads/u_1': 'saves',
      'app-backups/org.example.app': 'app_backups',
      'account/devices/current': 'account',
      'server/icon/a.png': null,
      'holograms': null,
      '': null,
      'changes': 'changes',
    };
    families.forEach(
      (route, family) => expect(familyOfRoute(route), family, reason: route),
    );
    expect(familyOfRoute('changes', waits: true), 'events');
  });

  // L-18.2-4
  test('the wait of an event is drawn', () {
    expect(maintenanceWait(300, 0), Duration.zero);
    expect(maintenanceWait(300, 0.5), const Duration(seconds: 150));
    expect(maintenanceWait(0, 0.9), Duration.zero);
    for (final spread in [-1, 3601, 1.5, '300', null, true]) {
      expect(maintenanceWait(spread, 0.5), const Duration(seconds: 30));
    }
  });

  // L-4.4-15, L-4.4-16, L-4.4-17
  test('it waits, then asks the handshake once', () async {
    final bench = await Bench.open();
    final client = bench.client;
    final first = await bench.app();
    bench.maintenance.plan(const PlannedMaintenance(text: 'A larger disk.'));
    final refusal = await refused(client.apps);
    expect(refusal.detail, 'A larger disk.');
    final after = Duration(seconds: refusal.retryAfter!);
    expect(client.handshakeDue, after);
    final asked = bench.asked.length;
    for (final call in <Future<Object?> Function()>[
      client.apps,
      client.saves,
      client.requests,
      client.changes,
    ]) {
      final again = await refused(call);
      expect(again.maintenance!.text, 'A larger disk.');
      expect(again.retryAfter, lessThanOrEqualTo(refusal.retryAfter!));
    }
    expect(bench.asked, hasLength(asked));
    bench.pass(after);
    await refused(client.apps);
    expect(bench.asked.sublist(asked), [wellKnown]);
    bench.maintenance.stop();
    bench.pass(hour);
    expect((await bench.app()).id, first.id); // its token was not forgotten
    expect(bench.asked.sublist(asked + 1), [wellKnown, '/apps']);
    expect(client.handshakeDue, isNull);
    expect(client.maintenance, isNull);
  });

  test('a user who tries again is not kept waiting', () async {
    final bench = await Bench.open();
    bench.maintenance.plan();
    await bench.client.handshake();
    expect(bench.client.maintenance!.active, isTrue);
    bench.maintenance.stop();
    await bench.client.handshake();
    await bench.app();
  });

  test('what is open goes on', () async {
    final bench = await Bench.open();
    bench.maintenance.plan(const PlannedMaintenance(open: ['requests']));
    await bench.client.handshake();
    await bench.client.requests();
    await refused(bench.client.apps);
  });

  test('a planned one stops nothing', () async {
    final bench = await Bench.open();
    bench.maintenance.plan(
      PlannedMaintenance(
        start: bench.now.add(const Duration(seconds: 100)),
        text: 'Tonight.',
      ),
    );
    await bench.client.handshake();
    final said = bench.client.maintenance!;
    expect((said.active, said.text), (false, 'Tonight.'));
    await bench.app();
    expect(bench.client.handshakeDue, isNull);
  });

  test('another token is told what is its own', () async {
    final bench = await Bench.open();
    bench.maintenance.plan();
    await bench.client.handshake();
    bench.client.setToken(ownerToken);
    await bench.app();
  });

  test('one of the accounts keeps the token', () async {
    final bench = await Bench.open();
    bench.maintenance.plan(const PlannedMaintenance(accounts: false));
    await refused(bench.client.handshake);
    bench.maintenance.stop();
    bench.pass(hour);
    await bench.app();
  });

  test('calls that wait share one handshake', () async {
    final bench = await Bench.open();
    bench.maintenance.plan();
    await bench.client.handshake();
    bench.maintenance.stop();
    bench.pass(hour);
    final asked = bench.count(wellKnown);
    await Future.wait([for (var i = 0; i < 12; i++) bench.app()]);
    expect(bench.count(wellKnown), asked + 1);
  });

  // L-18.2-4
  test('its event has the handshake read again', () async {
    final bench = await Bench.open();
    final client = bench.client;
    final since = (await client.changes()).since;
    const spread = Duration(minutes: 10);
    bench.maintenance.plan(const PlannedMaintenance(spread: spread));
    bench.maintenance.stop();
    await client.handshake();
    final (events, _) = await client.pollEvents(since, 0);
    expect([for (final e in events) e.event], ['maintenance', 'maintenance']);
    final due = client.handshakeDue!;
    expect(due, lessThanOrEqualTo(spread));
    bench.pass(due);
    final asked = bench.count(wellKnown);
    await bench.app();
    await bench.app();
    expect(bench.count(wellKnown), asked + 1);
  });

  test('a stream waits for its end', () async {
    final bench = await Bench.open();
    await bench.client.handshake();
    bench.maintenance.plan(const PlannedMaintenance(open: []));
    final waits = <Duration>[];
    final stream = bench.client.events(
      EventsOptions(
        sleep: (time) async {
          waits.add(time);
          if (waits.length <= 3) {
            expect(
              time.inSeconds,
              greaterThanOrEqualTo(bench.client.maintenance!.retry!),
            );
          }
          await bench.sleep(time);
          if (waits.length == 3) {
            bench.maintenance.stop();
            // It comes back in two times
            bench.before = (_) => problemAnswer(502, 'unavailable');
          } else if (waits.length == 4) {
            bench.before = null;
          }
        },
      ),
    );
    expect((await stream.events.first).event, 'ready');
    // The handshake says it, meanwhile
    expect((waits.length, bench.count('/events')), (4, 2));

    bench.maintenance.plan(const PlannedMaintenance(open: []));
    await bench.client.handshake();
    // An application may wait by itself
    final once = bench.client.events(const EventsOptions(reconnect: false));
    await refused(once.events.toList);
  });

  test('a pairing goes on after it', () async {
    final bench = await Bench.open();
    final client = bench.clientOf(null);
    final pairing = await client.pair("Oren's console", ['library']);
    bench.maintenance.plan(
      PlannedMaintenance(
        open: const [],
        end: bench.now.add(const Duration(seconds: 90)),
      ),
    );
    final refusal = await refused(() => client.pollPairing(pairing));
    expect(refusal.retryAfter, greaterThan(90));
    bench.pass(Duration(seconds: refusal.retryAfter!));
    expect(await client.pollPairing(pairing), isNull); // still to approve
  });

  test('signing out looks again first', () async {
    final bench = await Bench.open();
    bench.maintenance.plan();
    await bench.client.handshake();
    bench.maintenance.stop();
    expect(await bench.client.signOut(), isTrue);
    final other = bench.clientOf(ownerToken);
    bench.maintenance.plan(const PlannedMaintenance(admin: false));
    await other.handshake();
    expect(await other.signOut(), isFalse);
  });

  for (final via in [false, true]) {
    final how = via ? 'with the sources of a grant' : 'alone';

    // L-4.4-18: hours later, whatever the patience says
    test('a file goes on where it stopped, $how', () async {
      final said = <String?>[];
      final bench = await Bench.open(
        options: ClientOptions(
          patience: const Duration(seconds: 10),
          onMaintenance: (maintenance) {
            said.add(maintenance.text);
            return true;
          },
        ),
      );
      final (app, sink) = (await bench.app(), await stopped());
      bench.maintenance.plan(
        PlannedMaintenance(
          end: bench.now.add(hour * 5),
          text: 'A larger disk.',
        ),
      );
      bench.before = (_) => bench.slept > hour && bench.slept < hour * 3
          ? throw const TransportException('nobody answers')
          : null;
      await bench.get(app, sink, via: via);
      got(sink);
      expect(bench.slept, greaterThanOrEqualTo(hour * 5));
      expect(said, isNotEmpty);
      expect(said.toSet(), {'A larger disk.'});
      // It hears the time left
      final waits = bench.heard.where((w) => w > Duration.zero).toList();
      expect(waits.length, greaterThanOrEqualTo(5 * 3600));
      expect(waits.any((w) => w >= const Duration(minutes: 1)), isTrue);
      expect(bench.ranges, isNotEmpty);
      expect(bench.ranges, everyElement(startsWith('bytes=$left-')));
      expect(bench.count('/apps'), 1);
      expect(bench.asked.length, lessThan(80));
    });

    // L-4.4-18
    test('without waiting, what there is is kept, $how', () async {
      final bench = await Bench.open();
      final (app, sink) = (await bench.app(), await stopped());
      bench.maintenance.plan();
      for (var i = 0; i < 3; i++) {
        await refused(() => bench.get(app, sink, via: via));
      }
      expect(sink.bytes, hasLength(left));
      expect(bench.count('/files/', '/grants/'), 1);
      bench.maintenance.stop();
      bench.pass(hour);
      await bench.get(app, sink, via: via);
      got(sink);
      expect(bench.ranges.last, startsWith('bytes=$left-'));
    });
  }

  test('an application that says no is told', () async {
    final bench = await Bench.open(
      options: ClientOptions(onMaintenance: (_) => false),
    );
    final app = await bench.app();
    bench.maintenance.plan();
    await refused(() => bench.get(app, MemorySink(), via: true));
    expect(bench.slept, Duration.zero);
  });

  test('what the application throws ends the wait', () async {
    final bench = await Bench.open(
      options: ClientOptions(onMaintenance: (_) => throw StateError('stop')),
    );
    final app = await bench.app();
    bench.maintenance.plan();
    for (final via in [false, true]) {
      final sink = await stopped();
      await expectLater(
        bench.get(app, sink, via: via),
        throwsA(isA<StateError>()),
      );
      expect(sink.bytes, hasLength(left));
    }
  });

  // § 22.5: no byte is given twice
  test('a file read by chunks waits', () async {
    final bench = await Bench.open(
      options: ClientOptions(onMaintenance: (_) => true),
      chunks: true,
    );
    final app = await bench.app();
    bench.closesAtTheFirstBytes(hour * 2);
    final bytes = BytesBuilder();
    final transport = IoSourceTransport();
    addTearDown(() => transport.close(force: true));
    await bench.client.readChecked(
      app.file,
      const [],
      Expected(sha256: app.sha256, size: app.size),
      app.chunks,
      Sources(sourceTransport: transport),
      (chunk) async => bytes.add(chunk),
    );
    expect(bytes.takeBytes(), file);
    expect(bench.slept, greaterThanOrEqualTo(hour * 2));
  });

  test('a differential update waits', () async {
    final bench = await Bench.open(
      options: ClientOptions(onMaintenance: (_) => true),
      chunks: true,
    );
    final (app, sink) = (await bench.app(), MemorySink());
    bench.closesAtTheFirstBytes(hour * 2);
    final report = await bench.client.downloadAppWithSeeds(app, sink, [older]);
    got(sink);
    expect(report!.read, 4 * piece);
    expect(bench.slept, greaterThanOrEqualTo(hour * 2));
  });

  // It does not read the whole file, and the next call goes on from it
  test('a differential update that does not wait is kept', () async {
    final bench = await Bench.open(chunks: true);
    final (app, sink) = (await bench.app(), MemorySink());
    bench.closesAtTheFirstBytes(hour * 2);
    await refused(() => bench.client.downloadAppWithSeeds(app, sink, [older]));
    final kept = sink.bytes;
    expect(kept, isNotEmpty);
    expect(kept, Uint8List.sublistView(file, 0, kept.length));
    expect(bench.count('/files/'), 1);
    bench.maintenance.stop();
    await bench.client.handshake();
    final report = await bench.client.downloadAppWithSeeds(app, sink, [older]);
    got(sink);
    expect(report!.read, 4 * piece);
  });

  test("a mirror's 503 is not the server's", () async {
    final bench = await Bench.open();
    final app = await bench.app();
    var asked = 0;
    final mirror = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => mirror.close(force: true));
    mirror.listen((request) async {
      asked++;
      final said = problemAnswer(503, 'maintenance');
      request.response
        ..statusCode = 503
        ..headers.set('Retry-After', '600')
        ..headers.set('Content-Type', 'application/problem+json');
      await request.response.addStream(said.body);
      await request.response.close();
    });
    final transport = IoTransport();
    addTearDown(() => transport.close(force: true));
    final sink = MemorySink();
    await bench.client.downloadVia(
      app.file,
      [Mirror(url: 'http://127.0.0.1:${mirror.port}/game.nsp')],
      Expected(sha256: app.sha256, size: app.size),
      sink,
      Sources(mirrorTransport: transport),
    );
    got(sink);
    expect(asked, greaterThan(0));
    expect(bench.client.maintenance, isNull);
  });
}
