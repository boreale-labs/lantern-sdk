// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A server whose files wait (SPEC.md § 25): what it asks of the application's
// line, and what it says of it.

import 'dart:async';
import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import '../example/_demo_line.dart';
import 'support/household.dart';

const Map<String, String> yes = {queueHeader: queueCanWait};

/// What a server answered.
typedef Answer = ({int status, Headers headers, Map<String, Object?> json});

/// A server whose line has one turn, which somebody else holds, and two passes.
final class Rig {
  final DemoLine line = DemoLine(1, passes: 2);
  final List<Object> failures = [];
  late final LanternServer server;
  late final App app;
  Pace? pace;

  static Future<Rig> start({bool public = false}) async {
    final rig = Rig();
    final library = await demoLibrary();
    rig.app = (await library.apps()).firstWhere((a) => a.size > 1000);
    rig.server = LanternServer(
      library,
      ServerOptions(
        uid: demoUid,
        name: 'Demo shelf',
        base: demoBase,
        auth: household()..public = public,
        events: const EventOptions(),
        queue: rig.line,
        pace: (_) => rig.pace,
        onError: (_, error) => rig.failures.add(error),
      ),
    );
    rig.line
      ..tell = rig.server.turnCame
      ..take();
    addTearDown(() {
      rig.server.maintenance.stop();
      rig.server.shutdown();
    });
    return rig;
  }

  Future<ServerReply> handle(
    String method,
    String path,
    String? token, [
    Map<String, String> headers = const {},
  ]) {
    final cut = path.split('?');
    return server.handle(
      ServerRequest(
        method: method,
        path: path.startsWith('/.') ? path : '$demoBase/v1${cut.first}',
        query: cut.length > 1 ? cut[1] : '',
        remote: '192.0.2.7',
        headers: Headers.of({
          'Host': '127.0.0.1',
          if (token != null) 'Authorization': 'Bearer $token',
          ...headers,
        }),
      ),
    );
  }

  Future<Answer> ask(
    String method,
    String path,
    String? token, [
    Map<String, String> headers = const {},
  ]) async {
    final reply = await handle(method, path, token, headers);
    final body = await reply.bytes();
    final json =
        body.isNotEmpty &&
        (reply.headers['Content-Type'] ?? '').contains('json');
    return (
      status: reply.status,
      headers: reply.headers,
      json: json
          ? (jsonDecode(utf8.decode(body)) as Map).cast<String, Object?>()
          : const <String, Object?>{},
    );
  }

  String get path => '/files/${app.file.split('/').last}';

  Future<Answer> file(
    String? token, [
    Map<String, String> headers = const {},
  ]) => ask('GET', path, token, headers);

  /// The file, asked by a client that can wait.
  Future<Answer> waits(
    String? token, [
    Map<String, String> headers = const {},
  ]) => file(token, {...yes, ...headers});

  Future<Object?> offered() async =>
      ((await ask('GET', wellKnown, readerToken)).json['features']!
          as Map)['queue'];

  Future<String> since(String token) async => Uri.encodeQueryComponent(
    (await ask('GET', '/changes', token)).json['since']! as String,
  );
}

Map<String, Object?> placeIn(Answer said) =>
    (said.json['queue']! as Map).cast<String, Object?>();

/// A line of the tests' own.
final class FakeLine implements FileLine {
  final List<LineCaller> seen = [];
  QueuePlace? Function() says = () => null;

  @override
  QueuePlace? place(LineCaller caller, LineFile file) => says();

  @override
  Future<QueuePlace> look(LineCaller caller) async {
    seen.add(caller);
    return const QueuePlace(state: queueFree);
  }

  @override
  void leave(LineCaller caller) {}

  @override
  QueuePlace? usePass(LineCaller caller) => null;
}

void main() {
  // L-25.1-2, L-25.3-1
  test('who waits is told its place', () async {
    final rig = await Rig.start();
    expect(await rig.offered(), 1);
    final said = await rig.waits(readerToken);
    expect((said.status, said.json['code']), (503, 'queued'));
    expect(placeIn(said), {
      'state': 'waiting',
      'position': 1,
      'retry': 10,
      'keep': 900,
      'passes': 2,
    });
    expect(
      [
        for (final name in ['Retry-After', paceHeader, 'Cache-Control'])
          said.headers[name],
      ],
      ['10', 'busy', 'no-store'],
    );
    expect(placeIn(await rig.waits(ownerToken))['position'], 2);
    expect(placeIn(await rig.waits(readerToken))['position'], 1);
    rig.line.free();
    expect((await rig.waits(readerToken)).status, 200);
    expect((await rig.waits(ownerToken)).status, 503);
  });

  // L-25.1-1, L-25.1-4
  test('only the bytes of a file wait', () async {
    final rig = await Rig.start();
    for (final (method, path, token, status) in [
      ('GET', '/apps', readerToken, 200),
      ('HEAD', rig.path, readerToken, 200),
      ('GET', '/files/f_none', readerToken, 404),
      ('GET', rig.path, null, 401),
    ]) {
      expect(
        (await rig.ask(method, path, token, yes)).status,
        status,
        reason: '$method $path',
      );
    }
    final beyond = {'Range': 'bytes=${rig.app.size}-'};
    expect((await rig.waits(readerToken, beyond)).status, 416);
    rig.server.maintenance.plan();
    expect((await rig.waits(readerToken)).json['code'], 'maintenance');
    expect((rig.line.asked.length, rig.line.places), (0, 0));
  });

  // L-25.1-3, L-25.1-5
  test('a client that cannot wait gets its bytes', () async {
    final rig = await Rig.start();
    for (final headers in [
      const <String, String>{},
      {queueHeader: '?0'},
    ]) {
      final said = await rig.file(readerToken, {
        ...headers,
        'Range': 'bytes=0-99',
      });
      expect((said.status, said.headers[paceHeader]), (206, 'busy'));
    }
    final file = rig.line.asked.last.$2;
    expect(
      (file.sha256, file.size, file.length, file.canWait),
      (rig.app.sha256, rig.app.size, 100, false),
    );
    expect(rig.line.places, 1); // it took its place
    // What the application says goes first
    rig.pace = const Pace.limited(on: PaceOn.account);
    expect(
      (await rig.file(readerToken)).headers[paceHeader],
      startsWith('limited'),
    );
    rig.pace = null;
    rig.line.free();
    expect((await rig.file(readerToken)).headers[paceHeader], isNull);
  });

  test('who the line knows a caller by', () async {
    final rig = await Rig.start(public: true);
    final line = FakeLine();
    rig.server.queue = line;
    for (final token in [readerToken, ownerToken, null, null]) {
      expect((await rig.ask('GET', '/queue', token)).status, 200);
    }
    final [noor, mira, nobody, again] = line.seen;
    expect(
      (noor.account, noor.deviceId, noor.key),
      ('noor', 'd_noor', 'd:d_noor'),
    );
    expect(mira.key, isNot(noor.key));
    expect((nobody.account, nobody.address), (null, '192.0.2.7'));
    expect(nobody.key, again.key);
    expect(nobody.key, isNot(contains('192.0.2')));
  });

  // L-25.2-1, L-25.2-2, L-25.2-3, L-25.2-4
  test('where a device stands', () async {
    final rig = await Rig.start();
    Future<Answer> look([String method = 'GET']) =>
        rig.ask(method, '/queue', readerToken);
    final said = await look();
    expect(said.headers['Cache-Control'], 'no-store');
    expect(said.json, {
      'schema': 1,
      'state': 'full',
      'position': 1,
      'passes': 2,
    });
    expect(rig.line.places, 0); // it takes none
    await rig.waits(readerToken);
    final place = (await look()).json;
    expect(
      (place['state'], place['retry'], place['keep']),
      ('waiting', 10, 900),
    );
    expect((await look('HEAD')).status, 200);
    rig.line.free();
    expect((await look()).json['state'], 'turn');
    for (var i = 0; i < 2; i++) {
      expect((await look('DELETE')).status, 204); // with or without a place
    }
    expect((await look()).json['state'], 'free');
    expect((await look('POST')).status, 405);
  });

  // L-25.4-1, L-25.4-2, L-25.4-5
  test('a pass asked for twice costs one', () async {
    final rig = await Rig.start();
    Future<Answer> pass([String method = 'PUT']) =>
        rig.ask(method, '/queue/pass', readerToken);
    final none = await pass();
    expect((none.status, none.json['code']), (409, 'conflict'));
    await rig.waits(ownerToken);
    await rig.waits(readerToken);
    for (var i = 0; i < 2; i++) {
      final place = (await pass()).json;
      expect(
        (place['position'], place['priority'], place['passes']),
        (1, true, 1),
      );
    }
    final other = (await rig.ask('GET', '/queue', ownerToken)).json;
    expect(other['position'], 2);
    expect(other, isNot(contains('priority'))); // it is not told why
    expect((await pass('GET')).status, 405);
  });

  test('a server without a line', () async {
    final rig = await Rig.start();
    rig.server.queue = null;
    expect(await rig.offered(), 0);
    for (final (method, path) in [
      ('GET', '/queue'),
      ('DELETE', '/queue'),
      ('PUT', '/queue/pass'),
    ]) {
      expect((await rig.ask(method, path, readerToken)).status, 404);
    }
    expect((await rig.waits(readerToken)).status, 200);
  });

  test('a line that fails costs nobody its file', () async {
    final rig = await Rig.start();
    final line = FakeLine();
    rig.server.queue = line..says = () => throw StateError('the line is lost');
    expect((await rig.waits(readerToken)).status, 200);
    expect(rig.failures, hasLength(1));
    line.says = () => throw ServerProblem.slowDown(5, 'Later.');
    expect((await rig.waits(readerToken)).status, 429);
    line.says = () => const QueuePlace(state: queueTurn);
    expect((await rig.waits(readerToken)).status, 200);
  });

  // What a line says wrong is left out, or put within its bounds. L-25.1-2
  test('what is said is within its bounds', () async {
    final rig = await Rig.start();
    final line = FakeLine();
    rig.server.queue = line;
    for (final (place, retry, keep) in const [
      (QueuePlace(state: queueWaiting), 60, 120),
      (
        QueuePlace(
          state: queueWaiting,
          retry: 5,
          keep: 20,
          position: 0,
          wait: -1,
        ),
        5,
        60,
      ),
      (QueuePlace(state: queueWaiting, retry: 300, keep: 100), 300, 600),
    ]) {
      line.says = () => place;
      expect(placeIn(await rig.waits(readerToken)), {
        'state': 'waiting',
        'retry': retry,
        'keep': keep,
      });
    }
  });

  // L-25.2-5
  test('a turn is told to its device alone', () async {
    final rig = await Rig.start();
    await rig.waits(readerToken);
    final since = {
      for (final token in [readerToken, ownerToken])
        token: await rig.since(token),
    };
    rig.line.free();
    Future<List<Object?>> heard(String token) async => [
      for (final e
          in (await rig.ask(
                'GET',
                '/changes?since=${since[token]}&wait=0',
                token,
              )).json['events']!
              as List)
        ((e as Map)['event'], jsonEncode(e['data'])),
    ];
    expect(await heard(readerToken), [('turn', '{"schema":1,"hold":60}')]);
    expect(await heard(ownerToken), isEmpty);
    for (final hold in [9, 601]) {
      expect(() => rig.server.turnCame('d:any', hold), throwsRangeError);
    }
  });

  test('a turn on a stream', () async {
    final rig = await Rig.start();
    await rig.waits(readerToken);
    final reply = await rig.handle(
      'GET',
      '/events?since=${await rig.since(readerToken)}',
      readerToken,
    );
    rig.line.free();
    final lines = (reply.body as LiveBody).stream
        .transform(utf8.decoder)
        .transform(const LineSplitter());
    expect(
      await lines
          .skipWhile((line) => line != 'event: turn')
          .take(2)
          .toList()
          .timeout(const Duration(seconds: 10)),
      ['event: turn', 'data: {"schema":1,"hold":60}'],
    );
  });
}
