// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A server's maintenance (SPEC.md § 4.4): what it says, closes and lets end.

import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/shelf.dart' as mounted;
import 'package:shelf/shelf.dart' as shelf;
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/household.dart';

const String unknownToken = 'et_unknown-0123456789';

/// What a server answered.
final class Answer {
  final int status;
  final Headers headers;
  final Map<String, Object?> json;
  Answer(this.status, this.headers, this.json);

  static Future<Answer> of(ServerReply reply) async {
    final body = await reply.bytes();
    final json = (reply.headers['Content-Type'] ?? '').contains('json');
    return Answer(
      reply.status,
      reply.headers,
      json
          ? (jsonDecode(utf8.decode(body)) as Map).cast<String, Object?>()
          : const {},
    );
  }

  Map<String, Object?>? get maintenance =>
      (json['maintenance'] as Map?)?.cast<String, Object?>();
}

/// A server with files, an owner and a reader, whose maintenance reads a clock
/// the test moves.
final class Rig {
  DateTime now = DateTime.fromMillisecondsSinceEpoch(
    DateTime.now().millisecondsSinceEpoch ~/ 1000 * 1000,
    isUtc: true,
  );
  late final LanternServer server;

  static Future<Rig> start({EventStore? store}) async {
    final rig = Rig();
    rig.server = LanternServer(
      await demoLibrary(),
      ServerOptions(
        uid: demoUid,
        name: 'Demo shelf',
        base: demoBase,
        about: demoAbout(),
        auth: household(),
        saves: SaveOptions(MemorySaves()),
        requests: MemoryRequests(),
        events: EventOptions(store: store),
        peers: const PeersOptions(),
        maintenance: ServerMaintenance(clock: () => rig.now),
      ),
    );
    addTearDown(() {
      rig.maintenance.stop();
      rig.server.shutdown();
    });
    return rig;
  }

  ServerMaintenance get maintenance => server.maintenance;

  void pass(int seconds) => now = now.add(Duration(seconds: seconds));

  DateTime at(int seconds) => now.add(Duration(seconds: seconds));

  static ServerRequest request(
    String method,
    String path,
    String? token, [
    Map<String, String> more = const {},
  ]) {
    final full = path.startsWith('/.') || path.startsWith('/api/')
        ? path
        : '$demoBase/v1$path';
    final cut = full.split('?');
    return ServerRequest(
      method: method,
      path: cut.first,
      query: cut.length > 1 ? cut[1] : '',
      remote: '127.0.0.1',
      headers: Headers.of({
        'Host': '127.0.0.1',
        if (token != null) 'Authorization': 'Bearer $token',
        ...more,
      }),
    );
  }

  Future<ServerReply> handle(
    String method,
    String path,
    String? token, [
    Map<String, String> more = const {},
  ]) => server.handle(request(method, path, token, more));

  Future<Answer> ask(
    String path,
    String? token, [
    Map<String, String> more = const {},
  ]) async => Answer.of(await handle('GET', path, token, more));

  Future<void> expects(
    int status,
    String path,
    String? token, [
    Map<String, String> more = const {},
  ]) async =>
      expect((await ask(path, token, more)).status, status, reason: path);

  Future<String> file() async => [
    for (final app in (await ask('/apps', ownerToken)).json['items']! as List)
      if (((app as Map)['size'] as int) > 1000) app['file'] as String,
  ].first;

  Future<String> since() async => Uri.encodeQueryComponent(
    (await ask('/changes', readerToken)).json['since']! as String,
  );

  /// The lines of a stream that say something, as they come, after `ready`.
  Future<StreamIterator<String>> stream() async {
    final reply = await handle('GET', '/events', readerToken);
    expect(reply.status, 200);
    final lines = StreamIterator(
      (reply.body as LiveBody).stream
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .where((l) => l.startsWith('event:') || l.startsWith('data:')),
    );
    addTearDown(lines.cancel);
    await next(lines, ['event: ready', 'data: {"schema":1}']);
    return lines;
  }
}

Future<void> next(StreamIterator<String> lines, List<String> wanted) async {
  for (final line in wanted) {
    expect(await lines.moveNext().timeout(const Duration(seconds: 10)), isTrue);
    expect(lines.current, line);
  }
}

List<String> told(bool active) => [
  'event: maintenance',
  'data: {"schema":1,"active":$active,"spread":60}',
];

final Matcher refusedPlan = throwsA(isA<DocumentException>());

void main() {
  late Rig rig;
  setUp(() async => rig = await Rig.start());

  // L-4.4-2, L-4.4-11
  test('the handshake says it', () async {
    final before = (await rig.ask(wellKnown, readerToken)).json;
    expect(before, isNot(contains('maintenance')));
    rig.maintenance.plan(
      PlannedMaintenance(
        start: rig.at(3600),
        end: rig.at(7200),
        texts: {'en': 'A larger disk.', 'fr': 'Un disque plus grand.'},
      ),
    );
    final planned = await rig.ask(wellKnown, readerToken, {
      'Accept-Language': 'fr',
    });
    expect(planned.maintenance!.keys.toSet(), {
      'active',
      'end',
      'start',
      'text',
    });
    expect(planned.maintenance!['active'], isFalse);
    expect(planned.maintenance!['text'], 'Un disque plus grand.');
    expect(planned.headers['Content-Language'], 'fr');
    expect(planned.json['language'], 'fr');
    await rig.expects(200, '/apps', readerToken);

    rig.pass(3600);
    final during = (await rig.ask(wellKnown, readerToken)).json;
    final said = during.remove('maintenance')! as Map;
    expect(said['active'], isTrue);
    expect(said['text'], 'A larger disk.');
    expect(said['open'], ['events']);
    expect(during, before);

    rig.pass(3600); // it ends by itself
    expect((await rig.ask(wellKnown, readerToken)).json, before);
    await rig.expects(200, '/apps', readerToken);
    expect(rig.maintenance.planned, isNull);
  });

  // L-4.4-3
  test("what it closes is refused in the caller's language", () async {
    final since = await rig.since();
    rig.maintenance.plan(
      PlannedMaintenance(
        end: rig.at(1200),
        open: const ['requests'],
        texts: {'en': 'A larger disk.', 'fr': 'Un disque.'},
      ),
    );
    final refused = await rig.ask('/apps', readerToken, {
      'Accept-Language': 'fr-CA',
    });
    expect(refused.status, 503);
    final problem = Problem.fromJson(refused.json);
    expect(
      (problem.code, problem.detail, problem.language),
      ('maintenance', 'Un disque.', 'fr'),
    );
    expect(refused.headers['Content-Language'], 'fr');
    expect(refused.headers['Retry-After'], '${problem.maintenance!.retry}');
    expect(problem.maintenance!.open, ['requests']);

    await rig.expects(200, '/requests', readerToken);
    await rig.expects(503, '/saves', readerToken);
    await rig.expects(503, '/changes?wait=0&since=$since', readerToken);
    expect((await rig.handle('POST', '/pairing', null)).status, 503);
    expect((await rig.handle('GET', '/pairing/p_none', null)).status, 503);
    final about = (await rig.ask(wellKnown, readerToken)).json['about']! as Map;
    await rig.expects(200, (about['icon'] as Map)['url'] as String, null);
    rig.maintenance.stop();
    await rig.expects(200, '/apps', readerToken);
  });

  // L-4.4-4
  test('it comes after the refusals', () async {
    rig.maintenance.plan();
    await rig.expects(401, '/apps', null);
    await rig.expects(401, '/apps', unknownToken);
    await rig.expects(403, '/admin/users', readerToken);
    await rig.expects(404, '/holograms', readerToken);
    await rig.expects(404, '/files/f_none', readerToken);
  });

  // L-4.4-5
  test('accounts that cannot be read refuse nobody', () async {
    rig.maintenance.plan(
      const PlannedMaintenance(
        accounts: false,
        text: 'The accounts are being restored.',
      ),
    );
    for (final path in [wellKnown, '/apps', '/admin/users']) {
      for (final token in [ownerToken, readerToken, unknownToken]) {
        final answer = await rig.ask(path, token);
        expect(answer.status, 503);
        expect(answer.maintenance!.keys, ['active', 'retry']);
      }
    }
    final anonymous = await rig.ask(wellKnown, null);
    expect(anonymous.status, 200);
    expect(anonymous.maintenance!.keys, ['active', 'retry']);
    rig.maintenance.stop();
    await rig.expects(401, '/apps', unknownToken);
  });

  // L-4.4-6
  test("its words are for the server's people", () async {
    rig.maintenance.plan(
      PlannedMaintenance(start: rig.at(60), text: 'Tonight.'),
    );
    expect((await rig.ask(wellKnown, null)).maintenance, isNull);
    rig.pass(60);
    expect((await rig.ask(wellKnown, null)).maintenance!.keys, [
      'active',
      'retry',
    ]);
    expect(
      (await rig.ask(wellKnown, readerToken)).maintenance!['text'],
      'Tonight.',
    );
  });

  // L-4.4-7
  test('its end is still to come', () async {
    expect(
      () => rig.maintenance.plan(
        PlannedMaintenance(start: rig.now, end: rig.now),
      ),
      refusedPlan,
    );
    rig.maintenance.plan(
      const PlannedMaintenance(longest: Duration(seconds: 100)),
    );
    expect(
      (await rig.ask(wellKnown, readerToken)).maintenance,
      isNot(contains('end')),
    );
    rig.pass(100);
    expect((await rig.ask(wellKnown, readerToken)).maintenance, isNull);

    // Kept, and over before the server was back
    rig.maintenance.plan(
      PlannedMaintenance(start: rig.at(-100), end: rig.at(-1)),
    );
    expect(rig.maintenance.planned, isNull);
  });

  test('what an owner may not plan', () {
    final maintenance = ServerMaintenance();
    for (final wrong in [
      const PlannedMaintenance(spread: Duration(seconds: 59)),
      const PlannedMaintenance(spread: Duration(seconds: 3601)),
      const PlannedMaintenance(spread: Duration(milliseconds: 61500)),
      const PlannedMaintenance(longest: Duration.zero),
      const PlannedMaintenance(longest: Duration(days: 100000)),
      const PlannedMaintenance(grace: Duration(seconds: -1)),
      const PlannedMaintenance(open: ['holograms']),
      PlannedMaintenance(text: 'x' * 513),
      const PlannedMaintenance(texts: {'en': ' ', 'fr': 'Un disque.'}),
      const PlannedMaintenance(texts: {}),
      const PlannedMaintenance(text: 'a', texts: {'en': 'a'}),
      const PlannedMaintenance(text: 'a\u001b[2J'),
    ]) {
      expect(
        () => maintenance.plan(wrong),
        refusedPlan,
        reason: '${wrong.toJson()}',
      );
    }
    expect(maintenance.planned, isNull);
  });

  // L-4.4-8, L-4.4-9
  for (final (left, spread) in const [
    (0, 60),
    (7200, 60),
    (7200, 3600),
    (30, 60),
    (30, 900),
    (899, 3600),
  ]) {
    test(
      'its retry is drawn, $left s before the end, over $spread s',
      () async {
        rig.maintenance.plan(
          PlannedMaintenance(
            spread: Duration(seconds: spread),
            end: left > 0 ? rig.at(left) : null,
          ),
        );
        final drawn = [
          for (var i = 0; i < 400; i++)
            (await rig.ask(wellKnown, null)).maintenance!['retry']! as int,
        ];
        final (least, most) = (drawn.reduce(min), drawn.reduce(max));
        expect(least, greaterThan(left <= 900 ? left : 0));
        expect(most, lessThanOrEqualTo(3600));
        expect(most - least, greaterThan(0.7 * min(spread, 3600 - left)));
      },
    );
  }

  // L-4.4-10
  test('a file begun goes on for a while', () async {
    final file = await rig.file();
    Future<void> expects(int status, String range) =>
        rig.expects(status, file, readerToken, {'Range': 'bytes=$range'});
    await expects(206, '0-99');
    rig.maintenance.plan(
      PlannedMaintenance(
        start: rig.at(300),
        grace: const Duration(minutes: 10),
      ),
    );
    rig.pass(300);
    await expects(206, '100-199');
    expect((await rig.handle('HEAD', file, readerToken)).status, 200);
    rig.pass(599);
    await expects(206, '200-299');
    await expects(416, '99999999-');
    rig.pass(1);
    await expects(503, '300-399');
  });

  // L-4.4-10
  test('who had not begun a file waits', () async {
    final file = await rig.file();
    await rig.handle('HEAD', file, readerToken); // no byte of it
    const plan = PlannedMaintenance(admin: false);
    rig.maintenance.plan(plan);
    await rig.expects(503, file, readerToken);
    rig.maintenance.stop();
    await rig.expects(200, file, ownerToken);
    rig.pass(700); // and long since over
    rig.maintenance.plan(plan);
    await rig.expects(503, file, ownerToken);
    rig.maintenance.stop();
    await rig.expects(200, file, ownerToken);
    rig.maintenance.plan(
      const PlannedMaintenance(admin: false, grace: Duration.zero),
    );
    await rig.expects(503, file, ownerToken);
  });

  // L-4.4-12
  test('the owner looks before the others', () async {
    rig.maintenance.plan(const PlannedMaintenance(open: []));
    await rig.expects(200, '/apps', ownerToken);
    await rig.expects(200, '/admin/users', ownerToken);
    final hello = await rig.ask(wellKnown, ownerToken);
    expect(hello.maintenance!['open'], {
      for (final f in (hello.json['features']! as Map).entries)
        if ((f.value as int) > 0) f.key,
    });
    rig.maintenance.plan(const PlannedMaintenance(open: [], admin: false));
    await rig.expects(503, '/apps', ownerToken);
  });

  // L-4.4-11
  test('a restart changes nothing', () {
    var now = DateTime.now().toUtc();
    final first = ServerMaintenance(clock: () => now)
      ..plan(
        const PlannedMaintenance(
          texts: {'en': 'A disk.', 'fr': 'Un disque.'},
          open: [],
          grace: Duration.zero,
          longest: Duration(seconds: 1000),
          spread: Duration(minutes: 15),
          admin: false,
          accounts: false,
        ),
      );
    final kept = jsonEncode(first.planned!.toJson());
    now = now.add(const Duration(seconds: 400));
    final again = ServerMaintenance(clock: () => now)
      ..plan(PlannedMaintenance.fromJson(jsonDecode(kept)));
    expect(jsonEncode(again.planned!.toJson()), kept);
    expect((first.active, again.active), (true, true));
    now = now.add(const Duration(seconds: 600));
    expect((first.active, again.active), (false, false));

    expect(
      PlannedMaintenance.fromJson(jsonDecode('{"later":1}')).toJson(),
      const PlannedMaintenance().toJson(),
    );
    for (final wrong in [
      '[]',
      '{"start":"soon"}',
      '{"start":1}',
      '{"start":"2026-12-25T20:00:00"}',
      '{"open":"events"}',
      '{"grace":1e300}',
      '{"admin":1}',
      '{"text":{}}',
      '{"text":{"en":1}}',
    ]) {
      expect(
        () => PlannedMaintenance.fromJson(jsonDecode(wrong)),
        refusedPlan,
        reason: wrong,
      );
    }
  });

  // L-4.4-13
  test('it is told once, before any answer', () async {
    final heard = <(bool, int)>[];
    final leave = rig.maintenance.listen(
      (active, spread) => heard.add((active, spread.inMinutes)),
    );
    void expects(List<(bool, int)> wanted) {
      expect(heard, wanted);
      heard.clear();
    }

    PlannedMaintenance plan(DateTime start, int end) => PlannedMaintenance(
      start: start,
      end: start.add(Duration(seconds: end)),
      spread: const Duration(minutes: 5),
    );
    final start = rig.at(100);
    rig.maintenance.plan(plan(start, 100));
    rig.maintenance.plan(plan(start, 150));
    rig.maintenance.plan(plan(start, 150)); // the same
    await rig.ask('/apps', readerToken);
    expects([(false, 5), (false, 5)]);
    rig.pass(100);
    await rig.ask(wellKnown, readerToken);
    expects([(true, 5)]);
    rig.pass(150);
    await rig.ask('/apps', readerToken);
    expects([(false, 5)]);
    rig.maintenance.plan(PlannedMaintenance(start: rig.at(100)));
    rig.maintenance.stop();
    rig.maintenance.stop();
    expects([(false, 1), (false, 1)]);
    leave();
    rig.maintenance.plan();
    expects([]);
  });

  test('it begins and ends with nobody asking', () async {
    final maintenance = ServerMaintenance()
      // One that fails keeps nothing from the others
      ..listen((_, _) => throw StateError('told'));
    final told = StreamController<(bool, DateTime)>();
    addTearDown(told.close);
    maintenance.listen((active, _) => told.add((active, DateTime.now())));
    // Long enough that a slow machine does not sleep through it
    const step = Duration(seconds: 2);
    final start = DateTime.now().add(const Duration(milliseconds: 300));
    maintenance.plan(PlannedMaintenance(start: start, end: start.add(step)));
    final got = await told.stream
        .take(3)
        .toList()
        .timeout(const Duration(seconds: 10));
    expect([for (final g in got) g.$1], [false, true, false]);
    expect(got[1].$2.isBefore(start), isFalse);
    expect(got[2].$2.isBefore(start.add(step)), isFalse);
  });

  test('what comes while the others are told is told too', () async {
    var now = DateTime.utc(2026);
    final start = now.add(const Duration(seconds: 60));
    final end = start.add(const Duration(hours: 1));
    final maintenance = ServerMaintenance(clock: () => now);
    addTearDown(maintenance.stop);
    final told = StreamController<bool>();
    addTearDown(told.close);
    maintenance.listen((active, _) {
      told.add(active);
      now = active ? end : start; // it begins, then ends, before the next look
    });
    maintenance.plan(PlannedMaintenance(start: start, end: end));
    expect(
      await told.stream.take(3).toList().timeout(const Duration(seconds: 10)),
      [false, true, false],
    );
  });

  // It goes on when the events are open, and outlives accounts that cannot be
  // read
  for (final accounts in [true, false]) {
    test('a stream goes on, accounts read: $accounts', () async {
      final lines = await rig.stream();
      rig.maintenance.plan(PlannedMaintenance(accounts: accounts));
      await next(lines, told(true));
      rig.maintenance.stop();
      await next(lines, told(false));
    });
  }

  test('a stream that is closed says why first', () async {
    final lines = await rig.stream();
    rig.maintenance.plan(const PlannedMaintenance(open: []));
    await next(lines, told(true));
    expect(
      await lines.moveNext().timeout(const Duration(seconds: 10)),
      isFalse,
    );
    await rig.expects(503, '/events', readerToken);
  });

  test('a long poll hears it', () async {
    final poll = rig.ask(
      '/changes?wait=30&since=${await rig.since()}',
      readerToken,
    );
    await Future<void>.delayed(const Duration(milliseconds: 50));
    rig.maintenance.plan();
    final heard = await poll.timeout(const Duration(seconds: 10));
    expect(
      [for (final e in heard.json['events']! as List) (e as Map)['event']],
      ['maintenance'],
    );
  });

  test('an application closes its own routes', () async {
    final ours = Rig.request('GET', '/ours', readerToken);
    Future<ServerReply?> check(String family, [String? file]) =>
        rig.server.checkOpen(ours, family, file: file, length: 10);
    expect(await check('library', 'f_ours'), isNull);
    rig.maintenance.plan();
    expect(await check('library', 'f_ours'), isNull);
    expect(await check('events'), isNull);
    for (final file in ['f_other', null]) {
      final refused = await Answer.of((await check('library', file))!);
      expect(refused.status, 503);
      expect(refused.maintenance, isNotNull);
    }
    final unknown = await rig.server.checkOpen(
      Rig.request('GET', '/ours', unknownToken),
      'library',
    );
    expect(unknown!.status, 401);
  });

  test("a handler of the application's is closed, with shelf", () async {
    Future<shelf.Response> ours(String token) async {
      final request = shelf.Request(
        'GET',
        Uri.parse('http://127.0.0.1/ours'),
        headers: {'Authorization': 'Bearer $token'},
      );
      return await mounted.checkOpen(rig.server, request, 'library') ??
          shelf.Response(204);
    }

    expect((await ours(readerToken)).statusCode, 204);
    rig.maintenance.plan();
    final closed = await ours(readerToken);
    expect(closed.statusCode, 503);
    expect(closed.headers['Retry-After'], isNotNull);
    expect(await closed.readAsString(), contains('"maintenance"'));
    expect((await ours(ownerToken)).statusCode, 204);
  });

  // It is one of the hub's, with its id: a client that comes back after it reads
  // it
  test('its event is kept', () async {
    final store = MemoryEvents();
    final other = await Rig.start(store: store);
    other.maintenance.plan();
    other.maintenance.stop();
    final kept = store.after(0).toList();
    expect(
      [for (final e in kept) (e.event, e.data['active'])],
      [('maintenance', true), ('maintenance', false)],
    );
    expect(kept.every((e) => e.id.isNotEmpty), isTrue);
  });

  test(
    'events that cannot be written keep no maintenance from anyone',
    () async {
      final failures = <Object>[];
      final server = LanternServer(
        await demoLibrary(),
        ServerOptions(
          uid: demoUid,
          name: 'Demo shelf',
          base: demoBase,
          events: EventOptions(store: _Broken()),
          onError: (_, error) => failures.add(error),
        ),
      );
      addTearDown(server.shutdown);
      server.maintenance.plan();
      expect(server.maintenance.active, isTrue);
      expect(failures, hasLength(1));
      server.maintenance.stop();
    },
  );
}

/// A journal of events that cannot be written.
final class _Broken implements EventStore {
  final MemoryEvents _inner = MemoryEvents();

  @override
  String get epoch => _inner.epoch;
  @override
  int get seq => 0;
  @override
  int get floor => 0;
  @override
  Duration? get poll => null;
  @override
  HubEvent add(HubEvent Function(int seq) make, {required int keep}) =>
      throw StateError('full');
  @override
  List<HubEvent> after(int seq) => const [];
  @override
  void forget(String user) {}
}
