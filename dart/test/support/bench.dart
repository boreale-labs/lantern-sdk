// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A server that makes a client wait, for a maintenance (SPEC.md § 4.4) or for
// its turn (§ 25), and that client. Nothing sleeps: both read one clock, which
// their waits move.

import 'dart:async';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/src/later.dart';
import 'package:test/test.dart';

import '../../example/_demo_library.dart';
import '../../example/_demo_line.dart';
import 'household.dart';
import 'served.dart';

/// A chunk of [file], which a server cuts in equal ones.
const int piece = 65536;

/// The bytes an earlier call left of a file.
const int left = 100000;

final Uint8List file = blob('a file that is waited for', 10 * piece + 123);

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

  /// Its line for the files, with one turn and two passes; `null` without.
  late final DemoLine? line;

  /// The paths asked, below the base.
  final List<String> asked = [];

  /// The ranges asked of the files.
  final List<String> ranges = [];
  final List<Duration> heard = [];

  /// What the requests of the files said of waiting.
  final List<String?> canWait = [];

  /// Called once the time of a wait passed.
  FutureOr<void> Function()? onSleep;

  /// Told of each request before the server, which it may answer.
  Response? Function(Request request)? before;

  static Future<Bench> open({
    ClientOptions options = const ClientOptions(),
    bool chunks = false,
    bool lined = false,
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
    bench.line = lined ? DemoLine(1, passes: 2, now: () => bench.now) : null;
    bench._running = await start(
      library: library,
      pairs: true,
      backups: true,
      auth: household(),
      events: const EventOptions(),
      peers: const PeersOptions(),
      maintenance: bench.maintenance,
      queue: bench.line,
      clock: () => bench.now.millisecondsSinceEpoch ~/ 1000,
    );
    bench.line?.take(); // somebody else has the turn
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

  LanternServer get server => _running.server;

  void pass(Duration time) => _passed += time;

  Future<void> sleep(Duration time) async {
    slept += time;
    pass(time);
    await onSleep?.call();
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
        onQueue: options?.onQueue,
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
      canWait.add(request.headers[queueHeader]);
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
