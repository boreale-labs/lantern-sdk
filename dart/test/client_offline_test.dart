// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Files that go on while the server is away (SPEC.md § 27.6), over a network in
// memory whose lines a test cuts.

import 'dart:convert';
import 'dart:math' show min;
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/src/server/time.dart' show formatHttpDate;
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/console_peer.dart';
import 'support/offline_vectors.dart' show object;
import 'support/scripted.dart' show problemAnswer;

const int _now = 1798100000;
const int _day = 86400;
const String _host = 'https://shelf.example.org';
const String _unplugged = 'the cable is unplugged';

final Uint8List _seed = Uint8List.fromList(List.filled(32, 9));
final String _zero = '0' * 64;

late SigningKey _grants;

typedef _Handler = Future<Response> Function(Request request, int count);

/// What a server or a console of the library is asked by a client's request.
ServerRequest _asked(Request request) {
  final url = Uri.parse(request.url);
  final headers = Headers();
  for (final (name, value) in request.headers.entries) {
    headers.set(name, value);
  }
  return ServerRequest(
    method: request.method,
    path: url.path,
    query: url.query,
    headers: headers..set('Host', url.authority),
    body: request.body,
    secure: true,
    remote: '192.0.2.7',
  );
}

Future<Response> _answered(ServerReply reply) async =>
    Response.bytes(reply.status, reply.headers, await reply.bytes());

Response _bare(int status, [Map<String, String> headers = const {}]) =>
    Response.bytes(status, Headers.of(headers), Uint8List(0));

/// The line to the server, which a test cuts: `online`, `unplugged` or
/// `<status> <code>`.
final class _Line implements Transport {
  final _Shelf _shelf;

  /// Put in place of the mirrors of a permit's answer.
  final Object? mirrors;
  final List<String> paths = [];
  String says = 'online';
  _Line(this._shelf, [this.mirrors]);

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    paths.add(request.url);
    if (says == 'unplugged') {
      throw const TransportException(_unplugged);
    }
    if (says != 'online') {
      return problemAnswer(
        int.parse(says.substring(0, 3)),
        says.substring(4),
        headers: {'Date': formatHttpDate(_shelf.clock)},
      );
    }
    final reply = await _shelf.server.handle(_asked(request));
    if (mirrors == null || !request.url.endsWith('/v1/offline')) {
      return _answered(reply);
    }
    final said = object(jsonDecode(utf8.decode(await reply.bytes())));
    return Response.bytes(
      200,
      Headers.of({'Content-Type': 'application/json'}),
      utf8.encode(jsonEncode({...said, 'mirrors': mirrors})),
    );
  }

  @override
  void pinSeen(String spki) {}
}

/// One address of the network, over TLS with a certificate of its own.
final class _Place {
  final String origin;
  final _Handler _handler;
  final List<Request> seen = [];

  /// Whether a CA vouches for its certificate.
  bool known = false;
  _Place(this.origin, this._handler);

  String get key => sha256Hex(utf8.encode(origin));

  String get url => '$origin$demoBase';

  Future<Response> ask(Request request) async {
    seen.add(request);
    final said = await _handler(request, seen.length);
    return Response(
      status: said.status,
      headers: said.headers,
      body: said.body,
      spki: key,
    );
  }
}

/// The mirrors' way, and the consoles'.
final class _Network implements SourceTransport {
  final Map<String, _Place> _places = {};

  _Place add(_Handler handler) {
    final origin = 'https://192.168.1.${_places.length + 1}:47116';
    return _places[origin] = _Place(origin, handler);
  }

  _Place at(String url) => _places[Uri.parse(url).origin]!;

  @override
  Future<Response> send(
    Request request, {
    required Duration timeout,
    String? spki,
  }) async {
    final place = at(request.url);
    return (spki == null ? place.known : spki == place.key)
        ? place.ask(request)
        : throw const TransportException('an unknown certificate');
  }
}

final class _Consoles implements PeerTransport {
  final _Network _network;
  final Map<String, String> _allowed = {};
  _Consoles(this._network);

  @override
  Future<String> presentedKey(String url) async => _network.at(url).key;

  @override
  void allowKey(String url, String spki) =>
      _allowed[Uri.parse(url).origin] = spki;

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    final place = _network.at(request.url);
    expect(_allowed[place.origin], place.key);
    return place.ask(request);
  }

  @override
  void pinSeen(String spki) {}
}

/// A holder of the network, and what it was asked.
final class _Near {
  final _Place place;
  final ConsolePeer console;
  _Near(this.place, this.console);

  int get count => place.seen.length;

  OfflineMirror get mirror => OfflineMirror(url: place.url, spki: place.key);

  /// The console, as discovery finds it.
  Peer found({String? spki, bool tls = true}) {
    final url = Uri.parse(place.url);
    return Peer(
      address: url.host,
      port: url.port,
      base: demoBase,
      tls: tls,
      name: 'Attic',
      slots: 2,
      servers: const [demoUid],
      url: tls ? place.url : place.url.replaceFirst('https', 'http'),
      uid: consoleUid,
      spki: spki,
    );
  }

  /// What it answers itself, whoever asks.
  ServerReply gives(Request request, [Uint8List Function(Uint8List)? change]) {
    final sha = request.url.split('/').last;
    final index = request.url.contains('/chunks/');
    final data = (index ? console.indexes : console.files)[sha]!;
    return ConsolePeer.serve(
      request.headers['Range'],
      sha,
      change?.call(data) ?? data,
      index: index,
    );
  }
}

/// A server whose line a test cuts, and what a client keeps of it.
final class _Shelf {
  final MemoryTokens tokens = MemoryTokens();
  final MemoryLibrary library;
  final _Network network = _Network();
  late final LanternServer server;

  /// The line of the clients that a test makes.
  late final _Line cut = _Line(this);
  late final App app;

  /// The same, without a chunk index.
  late final App plain;
  late final KeptPermit kept;
  int clock = _now;

  /// The time that sources are measured by, in seconds.
  double ticks = 0;
  int _drawn = 0;

  _Shelf._(this.library);

  static Future<_Shelf> start([int size = 600000]) async {
    final shelf = _Shelf._(await demoLibrary());
    final accounts = MemoryAccounts();
    for (final name in ['lea', 'noor']) {
      accounts.insert(AccountInfo(name, const ['library']));
    }
    shelf.server = LanternServer(
      shelf.library,
      ServerOptions(
        uid: demoUid,
        name: 'Demo shelf',
        base: demoBase,
        auth: ServerAuth(accounts, shelf.tokens),
        peers: PeersOptions(seed: _seed),
        offline: OfflineOptions(
          store: MemoryOffline(),
          settings: const OfflineSettings(peers: true),
        ),
        clock: () => shelf.clock,
      ),
    );
    final app = shelf.library.addAppBytes(
      const App(
        id: 'a_offline-large',
        platform: 'switch',
        titleId: '0100BB9900050000',
        appId: '0100BB9900050000',
        type: 'base',
        format: 'nsp',
        name: 'Quiet Harbor',
        versionCode: 0,
        size: 0,
        sha256: '',
        file: '',
        added: '2026-09-01T10:00:00Z',
      ),
      blob('offline', size),
    );
    shelf.app = await shelf.library.addChunkIndex(app.id, chunkerSize: 65536);
    expect(shelf.app.chunks, isNotNull);
    shelf.plain = App.fromJson(shelf.app.toJson()..remove('chunks'));
    await shelf.pair('lea', 'salon');
    await shelf.pair('noor', 'attic');
    shelf.kept = await shelf.newPermit('salon');
    return shelf;
  }

  static String _token(String device) => 'et_$device-0123456789';

  static Future<SigningKey> keyOf(String device) =>
      SigningKey.fromSeed(utf8.encode(device.padRight(32, '.')));

  Future<void> pair(String account, String device, {bool bound = true}) async =>
      tokens.insert(
        tokenHash(_token(device)),
        TokenRecord(
          id: 'd_$device',
          account: account,
          device: device,
          scopes: const ['library'],
          created: _now,
          key: bound ? (await keyOf(device)).publicKey : null,
        ),
      );

  void revoke(String device) =>
      expect(tokens.revoke(tokenHash(_token(device))), isTrue);

  int paths(String part) => cut.paths.where((p) => p.contains(part)).length;

  /// A client of this device, on the line that a test cuts or on another.
  Future<Client> client(
    String device, {
    _Line? line,
    bool bound = true,
  }) async => Client(
    _host,
    line ?? cut,
    ClientOptions(
      clock: () => clock.toDouble(),
      patience: const Duration(milliseconds: 1),
      entropy: (buffer) => buffer
        ..fillRange(0, buffer.length, 0)
        ..[0] = ++_drawn
        ..[1] = _drawn >> 8,
    ),
  )..setToken(_token(device), bound ? await keyOf(device) : null);

  Future<KeptPermit> newPermit(String device) async =>
      (await (await client(device, line: _Line(this))).permit(null))!;

  /// A holder of the library's files, whose server's line is never cut.
  Future<_Near> holder({
    bool empty = false,
    int Function()? now,
    Duration Function()? elapsed,
  }) async {
    final console = await ConsolePeer.of(library, _grants, rate: 10000);
    if (empty) {
      console.files.clear();
      console.indexes.clear();
    }
    final asker = await client('attic', line: _Line(this));
    final place = network.add(
      (request, _) async => _answered(await console.handle(_asked(request))),
    );
    console.holder = await Holder.open(
      HolderOptions(
        uid: demoUid,
        key: _grants.publicKey,
        ask: asker.askWithdrawn,
        now: now ?? () => clock,
        elapsed: elapsed,
        spki: place.key,
      ),
    );
    return _Near(place, console);
  }

  /// A holder that [handler] stands for.
  _Near other(_Near like, _Handler handler) =>
      _Near(network.add(handler), like.console);

  Sources from([List<Peer> peers = const []]) => Sources(
    peers: peers,
    peerTransport: _Consoles(network),
    sourceTransport: network,
    memory: MirrorMemory(clock: () => ticks),
  );

  Future<Source> get(
    Client client,
    App app,
    KeptPermit? kept, [
    List<Peer> peers = const [],
  ]) async {
    final sink = MemorySink();
    final source = await client.downloadWithoutServer(
      app,
      kept,
      sink,
      from(peers),
    );
    expect(sha256Hex(sink.bytes), app.sha256);
    return source;
  }

  Future<Source> salon(App app, List<OfflineMirror> mirrors) async =>
      get(await client('salon'), app, await _with(kept, mirrors));

  Future<Source> consoles(App app, List<Peer> peers) async =>
      get(await client('salon'), app, await _with(kept, const []), peers);

  /// A holder whose answers to the paths with [what] drip, so many bytes a
  /// second.
  _Near dripping(_Near like, String what, [int rate = 64]) =>
      other(like, (request, _) async {
        if (request.url.contains('/cards/')) {
          return Response(
            status: 200,
            headers: Headers.of({'Content-Type': 'application/json'}),
            body: _drip(Uint8List(60000)..fillRange(0, 60000, 0x20), rate),
          );
        }
        final reply = like.gives(request);
        return request.url.contains(what)
            ? Response(
                status: reply.status,
                headers: reply.headers,
                body: _drip(await reply.bytes(), rate),
              )
            : _answered(reply);
      });

  Stream<List<int>> _drip(Uint8List data, int rate) async* {
    for (var at = 0; at < data.length; at += rate) {
      ticks += 1;
      yield Uint8List.sublistView(data, at, min(at + rate, data.length));
    }
  }
}

/// A permit with these mirrors.
Future<KeptPermit> _with(
  KeptPermit kept,
  List<OfflineMirror> mirrors, {
  bool peers = true,
}) async => (await KeptPermit.of(
  kept.permit,
  uid: kept.says.uid,
  serverKey: kept.serverKey,
  files: kept.files,
  mirrors: mirrors,
  peers: peers,
  asked: kept.asked,
))!;

/// Nobody gave the file: the error is the server's own.
Future<void> _away(String what, Future<Object?> got) => expectLater(
  got,
  throwsA(
    isA<TransportException>().having(
      (e) => e.message,
      'message',
      contains(_unplugged),
    ),
  ),
  reason: what,
);

Matcher _problem(int status, String code) => isA<ProblemException>().having(
  (e) => '${e.status} ${e.code}',
  'status and code',
  '$status $code',
);

void main() {
  setUpAll(() async => _grants = await SigningKey.fromSeed(_seed));

  // L-27.2-2 L-27.6-2
  test('a permit is kept a day', () async {
    final shelf = await _Shelf.start();
    Future<KeptPermit> back(int asked) async => (await KeptPermit.fromJson({
      ...object(jsonDecode(jsonEncode(shelf.kept.toJson()))),
      'asked': asked,
    }))!;
    final kept = await back(_now);
    expect(kept.lists(shelf.app.sha256), isTrue);
    final client = await shelf.client('salon');
    expect(await client.permit(kept), same(kept));
    expect(shelf.paths('/v1/offline'), 0);
    final again = (await client.permit(await back(_now - _day - 1)))!;
    expect((again.says.root, again.asked), (kept.says.root, _now));
    expect(
      shelf.paths('/offline/files/'),
      0,
      reason: 'the same list is not read again',
    );
    for (final (said, gone) in [
      ('401 unauthorized', true),
      ('403 account_frozen', true),
      ('503 maintenance', false),
      ('403 forbidden', false),
    ]) {
      shelf.cut.says = said;
      final asking = await shelf.client('salon');
      await expectLater(
        asking.permit(null),
        throwsA(
          isA<LanternException>().having(erasesPermit, 'erases it', gone),
        ),
        reason: said,
      );
    }
    shelf.cut.says = 'online';
    shelf.server.offlineSettings = const OfflineSettings(off: true);
    expect(await (await shelf.client('salon')).permit(null), isNull);
    expect(await (await shelf.client('salon')).permit(kept), isNull);
  });

  // One that this library cannot read is passed by, not its permit
  test('a permit reads its mirrors one by one', () async {
    final shelf = await _Shelf.start();
    final client = await shelf.client(
      'salon',
      line: _Line(shelf, [
        {'url': 'https://a.example.org/lantern', 'spki': 5},
        'x',
        {'url': 'http://b.example.org/lantern'},
        {'url': 'https://c.example.org/lantern/'},
      ]),
    );
    final kept = (await client.permit(null))!;
    expect(kept.mirrors.map((m) => m.url), ['https://c.example.org/lantern']);
  });

  // L-27.1-2
  test('a permit needs a device key', () async {
    final shelf = await _Shelf.start();
    await shelf.pair('lea', 'phone', bound: false);
    final phone = await shelf.client('phone', bound: false);
    expect(await phone.permit(null), isNull);
    await expectLater(
      shelf.get(phone, shelf.app, shelf.kept),
      throwsA(isA<DocumentException>()),
    );
  });

  // L-27.6-1 L-27.6-2 L-25.5-1
  test('the server is asked first', () async {
    final shelf = await _Shelf.start();
    final near = await shelf.holder();
    expect(await shelf.salon(shelf.app, [near.mirror]), Source.server);
    for (final (status, code) in [
      (404, 'not_found'),
      (401, 'unauthorized'),
      (403, 'account_frozen'),
      (503, 'queued'),
    ]) {
      shelf.cut.says = '$status $code';
      for (final app in [shelf.app, shelf.plain]) {
        await expectLater(
          shelf.salon(app, [near.mirror]),
          throwsA(_problem(status, code)),
        );
      }
    }
    expect(near.count, 0);
  });

  // L-27.6-1 L-27.6-3 L-27.6-4 L-27.6-8
  test('a mirror gives while the server is away', () async {
    final shelf = await _Shelf.start();
    final near = await shelf.holder();
    for (final said in [
      'unplugged',
      '500 internal',
      '503 unavailable',
      '503 maintenance',
    ]) {
      shelf.cut.says = said;
      for (final app in [shelf.app, shelf.plain]) {
        expect(
          await shelf.salon(app, [near.mirror]),
          Source.named,
          reason: said,
        );
      }
    }
    Future<Uint8List> read(App app) async {
      final got = BytesBuilder();
      await (await shelf.client('salon')).readWithoutServer(
        app,
        await _with(shelf.kept, [near.mirror]),
        shelf.from(),
        (chunk) async => got.add(chunk),
      );
      return got.takeBytes();
    }

    expect(sha256Hex(await read(shelf.app)), shelf.app.sha256);
    // Without an index nothing can be checked as it comes
    await expectLater(read(shelf.plain), throwsA(isA<DocumentException>()));

    // What a holder is sent names nothing of the user, the device or the server
    for (final request in near.place.seen) {
      for (final (name, _) in request.headers.entries) {
        expect(
          name.toLowerCase(),
          isIn(const {
            'user-agent', 'accept-encoding', 'range', 'signature', //
            'signature-input', 'lantern-permit', 'lantern-proof',
            'lantern-holder',
          }),
        );
      }
    }
  });

  // L-27.6-1
  test("with nobody to give it, the error is the server's", () async {
    final shelf = await _Shelf.start();
    final empty = await shelf.holder(empty: true);
    final near = await shelf.holder();
    shelf.cut.says = 'unplugged';
    await _away(
      'no permit',
      shelf.get(await shelf.client('salon'), shelf.app, null),
    );
    await _away('no mirror', shelf.salon(shelf.app, []));
    await _away(
      'a mirror without the file',
      shelf.salon(shelf.app, [empty.mirror]),
    );
    shelf.clock += 8 * _day;
    await _away('a permit that ended', shelf.salon(shelf.app, [near.mirror]));
    expect(near.count, 0);
  });

  // The server goes on once it is back, a minute later and no sooner (§ 27.6)
  for (final (step, back) in [(61.0, true), (0.001, false)]) {
    test('the server is tried again after $step s: $back', () async {
      final shelf = await _Shelf.start(9 << 20);
      final near = await shelf.holder();
      final relay = shelf.other(near, (request, _) {
        if (request.url.contains('/blobs/')) {
          shelf.cut.says = 'online';
          shelf.ticks += step;
        }
        return _answered(near.gives(request));
      });
      shelf.cut.says = 'unplugged';
      expect(
        await shelf.salon(shelf.app, [relay.mirror]),
        back ? Source.server : Source.named,
      );
      expect(shelf.paths('/files/') > 0, back);
    });
  }

  // L-27.6-5
  test('a clock that drifted signs once more', () async {
    final shelf = await _Shelf.start();
    final near = await shelf.holder(now: () => shelf.clock + 5000);
    shelf.cut.says = 'unplugged';
    await shelf.salon(shelf.plain, [near.mirror]);
    expect(near.count, 2);
    await shelf.salon(shelf.app, [near.mirror]);
    expect(near.count, 5, reason: 'the index twice, then the file');
  });

  // L-27.4-5 L-27.4-6: within a minute, and it gets nothing nearby
  test('a revoked device gets nothing', () async {
    final shelf = await _Shelf.start();
    await shelf.pair('lea', 'lent');
    var elapsed = Duration.zero;
    final near = await shelf.holder(elapsed: () => elapsed);
    final lent = await _with(await shelf.newPermit('lent'), [near.mirror]);
    shelf.cut.says = 'unplugged';
    Future<Source> get() async =>
        shelf.get(await shelf.client('lent'), shelf.app, lent);
    expect(await get(), Source.named);
    shelf.revoke('lent');
    elapsed = const Duration(seconds: 61);
    await _away('revoked', get());
    expect(await shelf.salon(shelf.app, [near.mirror]), Source.named);
  });

  // L-27.5-7 L-27.5-9 L-27.6-8
  test('a console that the server vouches for gives', () async {
    final shelf = await _Shelf.start();
    final near = await shelf.holder();
    final spki = near.place.key;
    final attic = await shelf.client('attic', line: _Line(shelf));
    near.console.card = await attic.shareCard(consoleUid, spki);
    shelf.cut.says = 'unplugged';
    expect(await shelf.consoles(shelf.app, [near.found()]), Source.peer);
    // What discovery announces is not what decides
    expect(
      await shelf.consoles(shelf.app, [near.found(spki: _zero)]),
      Source.peer,
    );
    await _away(
      'consoles that may not give',
      shelf.get(
        await shelf.client('salon'),
        shelf.app,
        await _with(shelf.kept, const [], peers: false),
        [near.found()],
      ),
    );
    final before = near.count;
    await _away(
      'over plain HTTP',
      shelf.consoles(shelf.app, [near.found(tls: false)]),
    );
    expect(near.count, before);

    // Another device's console has this uid
    final salon = await shelf.client('salon', line: _Line(shelf));
    await expectLater(
      salon.shareCard(consoleUid, spki),
      throwsA(_problem(409, 'conflict')),
    );
    await attic.dropCard();
    for (final (peer, key) in [('x', spki), (consoleUid, 'x')]) {
      await expectLater(
        attic.shareCard(peer, key),
        throwsA(isA<DocumentException>()),
      );
    }
    shelf.server.offlineSettings = const OfflineSettings();
    await expectLater(
      attic.shareCard(consoleUid, spki),
      throwsA(_problem(403, 'forbidden')),
    );
  });

  CardPayload cardOf(
    _Near near, {
    String? peer,
    String? spki,
    int? exp,
    String? uid,
  }) => CardPayload(
    exp: exp ?? _now + _day,
    iat: _now,
    peer: peer ?? consoleUid,
    spki: spki ?? near.place.key,
    uid: uid ?? demoUid,
  );

  // L-27.5-7 L-27.5-8
  for (final what in [
    'none', 'peer', 'certificate', 'ended', 'server', 'forged', //
  ]) {
    test(
      'a console that nobody vouches for is sent no permit: $what',
      () async {
        final shelf = await _Shelf.start();
        shelf.cut.says = 'unplugged';
        final near = await shelf.holder();
        final other = await SigningKey.fromSeed(Uint8List(32));
        near.console.card = switch (what) {
          'none' => null,
          'peer' => await signCard(_grants, cardOf(near, peer: demoUid)),
          'certificate' => await signCard(
            _grants,
            cardOf(near, spki: '77' * 32),
          ),
          'ended' => await signCard(_grants, cardOf(near, exp: _now - 1)),
          'server' => await signCard(_grants, cardOf(near, uid: consoleUid)),
          _ => await signCard(other, cardOf(near)),
        };
        await _away(what, shelf.consoles(shelf.app, [near.found()]));
        expect(near.place.seen, isNotEmpty);
        for (final request in near.place.seen) {
          expect(request.url, contains('/offline/cards/'));
          expect(request.headers.contains(permitHeader), isFalse);
          expect(request.headers.contains('Signature'), isFalse);
        }
      },
    );
  }

  // L-19.5-2
  test('two consoles without the file hide none that has it', () async {
    final shelf = await _Shelf.start();
    final peers = <Peer>[];
    for (final empty in [true, true, false]) {
      final near = await shelf.holder(empty: empty);
      near.console.card = await signCard(_grants, cardOf(near));
      peers.add(near.found());
    }
    shelf.cut.says = 'unplugged';
    for (final app in [shelf.app, shelf.plain]) {
      expect(await shelf.consoles(app, peers), Source.peer);
    }
  });

  // L-27.6-3 L-27.6-8
  test('the certificate decides', () async {
    final shelf = await _Shelf.start();
    final impostor = await shelf.holder();
    final north = await shelf.holder();
    shelf.cut.says = 'unplugged';
    await shelf.salon(shelf.app, [
      OfflineMirror(url: impostor.place.url, spki: _zero),
      OfflineMirror(url: '${impostor.place.url}/x'),
      north.mirror,
    ]);
    expect(impostor.count, 0);

    // One that a CA vouches for, without a key of the server's
    north.place.known = true;
    final before = north.count;
    await shelf.salon(shelf.app, [OfflineMirror(url: north.place.url)]);
    expect(north.count, greaterThan(before));
    for (final request in north.place.seen.skip(before)) {
      expect(
        request.headers[holderHeader],
        request.method == 'HEAD' ? isNull : north.place.key,
      );
    }
  });

  // L-27.6-3 L-27.6-4 L-27.6-5 L-27.6-7
  for (final how in [
    'bytes', 'size', 'redirect', 'unauthorized', 'stops', 'clock', //
  ]) {
    test('a holder that lies is left: $how', () async {
      final shelf = await _Shelf.start();
      final north = await shelf.holder();
      shelf.cut.says = 'unplugged';
      Stream<List<int>> severed(Uint8List data) async* {
        yield Uint8List.sublistView(data, 0, data.length ~/ 2);
        throw const TransportException('cut');
      }

      Future<Response> lie(Request request, int n) async {
        switch (how) {
          case 'bytes':
            return _answered(
              north.gives(
                request,
                (d) => Uint8List.fromList([for (final b in d) b ^ 1]),
              ),
            );
          case 'size':
            return _answered(
              north.gives(request, (d) => Uint8List.fromList([...d, 0])),
            );
          case 'redirect':
            final at = request.url.indexOf('/v1/');
            return _bare(302, {
              'Location': north.place.url + request.url.substring(at),
            });
          case 'unauthorized':
            return _bare(401);
          case 'clock':
            return _bare(403, {'Date': formatHttpDate(_now + 9999 * n)});
          default:
            final reply = north.gives(request);
            return Response(
              status: reply.status,
              headers: reply.headers,
              body: severed(await reply.bytes()),
            );
        }
      }

      for (final app in [shelf.app, shelf.plain]) {
        final bad = shelf.other(north, lie);
        expect(
          await shelf.salon(app, [bad.mirror, north.mirror]),
          Source.named,
        );
        // Signed once more, never a third time for one question
        expect(bad.count, how == 'clock' ? 2 : greaterThan(0));
        final before = north.count;
        await _away(how, shelf.salon(app, [bad.mirror]));
        expect(north.count, before, reason: 'no redirect was followed');
      }
    });
  }

  // Annex B.2, B.19
  test('a holder that drips is left, or asks to wait for ever', () async {
    final shelf = await _Shelf.start();
    final north = await shelf.holder();
    shelf.cut.says = 'unplugged';
    for (final what in ['/chunks/', '/blobs/']) {
      final bad = shelf.dripping(north, what);
      final before = north.count;
      await shelf.salon(shelf.app, [bad.mirror, north.mirror]);
      expect(bad.count, greaterThan(0), reason: what);
      expect(north.count, greaterThan(before), reason: what);
    }
    await _away(
      'the only one hardly gives anything',
      shelf.salon(shelf.app, [shelf.dripping(north, '/blobs/').mirror]),
    );
    final began = shelf.ticks;
    await _away(
      'a console drips its card',
      shelf.consoles(shelf.app, [shelf.dripping(north, '/cards/').found()]),
    );
    expect(shelf.ticks - began, lessThan(15));

    final busy = shelf.other(
      north,
      (_, _) async => _bare(429, {'Retry-After': '1000000000'}),
    );
    await _away(
      'one that asks to wait for ever',
      shelf.salon(shelf.plain, [busy.mirror]),
    );
    expect(busy.count, 1);
    expect(
      await shelf.salon(shelf.plain, [busy.mirror, north.mirror]),
      Source.named,
    );
  });

  // § 27.6
  test('a slow holder that is alone gives the file', () async {
    final shelf = await _Shelf.start();
    final north = await shelf.holder();
    shelf.cut.says = 'unplugged';
    final slow = shelf.dripping(north, '/blobs/', 5000);
    expect(await shelf.salon(shelf.app, [slow.mirror]), Source.named);
    expect(shelf.ticks, inInclusiveRange(100, 400));
  });

  // L-27.4-6: what a holder asks never fails
  test('what was withdrawn is asked without an error', () async {
    final shelf = await _Shelf.start();
    final client = await shelf.client('attic');
    final said = await client.askWithdrawn();
    expect(said.status, 200);
    expect(
      await readWithdrawn(said.document, demoUid, _grants.publicKey),
      isNotNull,
    );
    shelf.cut.says = 'unplugged';
    for (final asker in [client, await shelf.client('attic')]) {
      final none = await asker.askWithdrawn();
      expect((none.status, none.document, none.date), (null, null, null));
    }
    shelf.cut.says = '403 forbidden';
    final refused = await (await shelf.client('attic')).askWithdrawn();
    expect((refused.status, refused.document, refused.date), (403, null, _now));
  });
}
