// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What a server signs for when it is away, and takes back (SPEC.md § 27), and
// the holders that serve its files on it.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/src/offline.dart' show isPermitAccount;
import 'package:lantern_protocol/src/server/holder.dart' show awakeAndAsleep;
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/offline_store.dart';
import 'support/offline_vectors.dart';

const int _now = 1798100000;
const int _day = 86400;
const String _peer = '0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23';
const List<String> _scopes = ['library', 'cheats'];

final String _certificate = '77ab01c4' * 8;
final String _zero = '0' * 64;
final Uint8List _seed = Uint8List.fromList(List.filled(32, 7));

/// A library that lost a file.
final class _Lacking extends LanternLibrary {
  final MemoryLibrary _inner;
  String? lost;
  _Lacking(this._inner);

  @override
  bool offers(String family) => _inner.offers(family);

  @override
  Future<List<App>> apps() async => [
    for (final app in await _inner.apps())
      if (app.sha256 != lost) app,
  ];

  @override
  Future<LibraryFile> file(String id) => _inner.file(id);

  @override
  Future<List<Title>> titles(List<String> languages) =>
      _inner.titles(languages);

  @override
  Future<List<Homebrew>> homebrew(List<String> languages) =>
      _inner.homebrew(languages);
}

/// Tokens that run something, once, after their list was read.
final class _Paired implements Tokens {
  final MemoryTokens _inner = MemoryTokens();
  Future<void> Function()? during;

  @override
  void insert(String hash, TokenRecord record) => _inner.insert(hash, record);

  @override
  TokenRecord? find(String hash) => _inner.find(hash);

  @override
  Future<List<(String, TokenRecord)>> list() async {
    final found = _inner.list();
    final work = during;
    during = null;
    await work?.call();
    return found;
  }

  @override
  bool revoke(String hash) => _inner.revoke(hash);

  @override
  TokenRecord? update(
    String hash, {
    String? device,
    ClientApp? app,
    int? lastUsed,
  }) => _inner.update(hash, device: device, app: app, lastUsed: lastUsed);
}

typedef _Said = ({int status, Headers headers, Map<String, Object?> doc});

OfflineOptions _memory({
  OfflineSettings settings = const OfflineSettings(peers: true),
  OfflineMirrorNamer? mirrors,
  Iterable<String> Function()? away,
}) => OfflineOptions(
  store: MemoryOffline(),
  settings: settings,
  mirrors: mirrors,
  away: away,
);

/// A server that signs permits: lea with a console and a child's one, noor with
/// one, all bound to a key.
final class _Rig {
  final _Lacking library;
  final MemoryAccounts accounts = MemoryAccounts();
  final _Paired tokens = _Paired();
  final Map<String, SigningKey?> _keys = {};
  final Uint8List grants;
  late LanternServer server;
  int time = _now;
  String remote = '192.0.2.7';
  int _drawn = 0;

  _Rig._(this.library, this.grants);

  static Future<_Rig> start([OfflineOptions? offline]) async {
    final rig = _Rig._(
      _Lacking(await demoLibrary()),
      (await SigningKey.fromSeed(_seed)).publicKey,
    );
    for (final name in ['lea', 'noor']) {
      rig.accounts.insert(AccountInfo(name, _scopes));
    }
    rig.restart(offline ?? _memory());
    await rig.pair('lea', 'salon');
    await rig.pair('lea', 'kid', cap: const RatingCap(age: 3));
    await rig.pair('noor', 'attic');
    return rig;
  }

  void restart(OfflineOptions offline) => server = LanternServer(
    library,
    ServerOptions(
      uid: demoUid,
      name: 'Demo shelf',
      base: demoBase,
      auth: ServerAuth(accounts, tokens, admin: accounts),
      peers: PeersOptions(seed: _seed),
      offline: offline,
      clock: () => time,
    ),
  );

  Uint8List _draw(int size) => Uint8List(size)
    ..[0] = ++_drawn
    ..[1] = _drawn >> 8;

  static String _token(String device) => 'et_$device-0123456789';

  Future<void> pair(
    String account,
    String device, {
    String scope = 'library',
    bool bound = true,
    RatingCap? cap,
  }) async {
    final key = bound ? await SigningKey.fromSeed(_draw(32)) : null;
    _keys[device] = key;
    tokens.insert(
      tokenHash(_token(device)),
      TokenRecord(
        id: 'd_$device',
        account: account,
        device: device,
        scopes: [scope],
        created: time,
        key: key?.publicKey,
        ratingCap: cap,
      ),
    );
  }

  SigningKey keyOf(String device) => _keys[device]!;

  void revoke(String device) =>
      expect(tokens.revoke(tokenHash(_token(device))), isTrue);

  Future<_Said> call(
    String device,
    String method,
    String path, [
    Object? body,
  ]) async {
    final full = path.startsWith('/.') || path.startsWith(demoBase)
        ? path
        : '$demoBase/v1$path';
    final raw = Uint8List.fromList(
      body == null ? const [] : utf8.encode(jsonEncode(body)),
    );
    final headers = Headers.of({
      'Host': 'shelf.example.org',
      if (body != null) 'Content-Type': 'application/json',
    });
    if (_keys.containsKey(device)) {
      final bearer = 'Bearer ${_token(device)}';
      headers.set('Authorization', bearer);
      final signed = await _keys[device]?.signRequest(
        method: method,
        url: 'https://shelf.example.org$full',
        authorization: bearer,
        body: raw,
        created: time,
        nonce: toBase64Url(_draw(16)),
      );
      if (signed != null) {
        headers
          ..set('Signature-Input', signed.signatureInput)
          ..set('Signature', signed.signature);
        if (signed.contentDigest case final digest?) {
          headers.set('Content-Digest', digest);
        }
      }
    }
    final cut = full.split('?');
    final reply = await server.handle(
      ServerRequest(
        method: method,
        path: cut.first,
        query: cut.length > 1 ? cut[1] : '',
        headers: headers,
        body: raw,
        secure: true,
        remote: remote,
      ),
    );
    final bytes = await reply.bytes();
    return (
      status: reply.status,
      headers: reply.headers,
      doc: bytes.isEmpty
          ? const <String, Object?>{}
          : object(jsonDecode(utf8.decode(bytes))),
    );
  }

  Future<_Said> get(String device, String path) => call(device, 'GET', path);

  Future<int> status(String device, String path) async =>
      (await get(device, path)).status;

  /// What a new permit states, and its list, checked as a client does.
  Future<(PermitPayload, List<String>)> permit(
    String device, [
    String query = '',
  ]) async {
    final said = await get(device, '/offline$query');
    expect(said.status, 200, reason: '${said.doc}');
    expect(said.headers['Cache-Control'], 'no-store'); // L-27.1-6
    final url = object(said.doc['files'])['url']! as String;
    final listed = await get(device, '$url$query');
    expect(listed.status, 200, reason: '${listed.doc}');
    expect(
      listed.headers['Cache-Control'],
      'private, max-age=31536000, immutable',
    );
    final files = strings(listed.doc['files']);
    final text = said.doc['permit']! as String;
    final problem = await permitProblem(
      text,
      files,
      PermitTerms(
        uid: demoUid,
        key: grants,
        deviceKey: keyOf(device).publicKey,
        lifetime: server.offlineSettings.lifetime,
        now: time,
      ),
    );
    expect(problem, isNull);
    return ((await readPermit(text, demoUid, grants))!, files);
  }

  Future<Withdrawn> withdrawn() async {
    final said = await get('attic', '/offline/withdrawn');
    final found = await readWithdrawn(said.doc, demoUid, grants);
    expect(found, isNotNull, reason: 'not signed: ${said.doc}');
    return found!;
  }
}

/// The request that a case states, from this device.
ServerRequest _asked(
  Map<String, Object?> c,
  Object? headers, {
  bool? secure,
  String remote = '127.0.0.1',
}) {
  final uri = Uri.parse(c['uri']! as String);
  final sent = Headers.of({'Host': uri.authority});
  for (final MapEntry(:key, :value) in object(headers ?? const {}).entries) {
    sent.set(key, value! as String);
  }
  return ServerRequest(
    method: c['method'] as String? ?? 'GET',
    path: uri.path,
    query: uri.query,
    headers: sent,
    secure: secure ?? uri.scheme == 'https',
    remote: remote,
  );
}

void main() {
  test('a store of permits, in memory', () {
    return checkOfflineStore(MemoryOffline.new);
  });

  // L-27.3-2
  test('what was signed outlives a restart', () async {
    final options = _memory();
    final rig = await _Rig.start(options);
    final (first, _) = await rig.permit('salon');
    rig.revoke('salon');
    rig.restart(options);
    final found = await rig.withdrawn();
    expect(found.ends(first, _zero), isTrue);
    rig.restart(options);
    final again = await rig.withdrawn();
    expect(again.iat, found.iat);
    expect(again.keys, found.keys);
  });

  // L-27-1 L-27.1-2
  test('who has a permit', () async {
    final rig = await _Rig.start();
    await rig.pair('lea', 'phone', bound: false);
    await rig.pair('lea', 'codes', scope: 'cheats');
    Future<Map<String, Object?>> hello(String who) async =>
        (await rig.get(who, wellKnown)).doc;
    Object? level(Map<String, Object?> hello) =>
        object(hello['features'])['offline'];
    var said = await hello('salon');
    expect(level(said), 1);
    expect(said['offline'], {'lifetime': 7 * _day, 'peers': true});
    for (final who in ['phone', 'codes']) {
      said = await hello(who);
      expect(level(said), 0);
      expect(said['offline'], isNull);
      for (final path in ['/offline', '/offline/withdrawn']) {
        expect((await rig.get(who, path)).doc['code'], 'forbidden');
      }
    }
    expect((await rig.get('', '/offline')).doc['code'], 'unauthorized');
    rig.server.offlineSettings = const OfflineSettings(off: true);
    expect(level(await hello('salon')), 0);
    expect(await rig.status('salon', '/offline'), 404);
    expect(
      () => rig.server.offlineSettings = const OfflineSettings(lifetime: 60),
      throwsA(isA<DocumentException>()),
    );

    LanternServer made({
      bool auth = true,
      bool peers = true,
      OfflineOptions? offline,
    }) => LanternServer(
      rig.library,
      ServerOptions(
        uid: demoUid,
        name: 'Demo shelf',
        auth: auth ? ServerAuth(rig.accounts, rig.tokens) : null,
        peers: peers ? const PeersOptions() : null,
        offline: offline,
      ),
    );
    made(offline: _memory());
    const month = OfflineSettings(lifetime: 31 * _day);
    for (final wrong in [
      () => made(auth: false, offline: _memory()),
      () => made(peers: false, offline: _memory()),
      () => made(offline: _memory(settings: month)),
    ]) {
      expect(wrong, throwsA(isA<DocumentException>()));
    }
    final plain = made();
    expect(plain.offlineSettings.off, isTrue);
    expect(
      () => plain.offlineSettings = const OfflineSettings(),
      throwsA(isA<DocumentException>()),
    );
  });

  // L-27.1-1 L-27.1-4 L-27.1-7 L-27.2-1
  test('only what the device may read', () async {
    final rig = await _Rig.start();
    final (whole, all) = await rig.permit('salon');
    final (capped, some) = await rig.permit('kid');
    expect(some.length, lessThan(all.length));
    expect(all, containsAll(some));
    for (final sha in all) {
      expect(
        await rig.status('kid', '/grants/sha256/$sha'),
        some.contains(sha) ? 200 : 404,
      );
    }
    final (_, switchOnly) = await rig.permit('salon', '?platform=switch');
    expect(switchOnly.length, lessThan(all.length));
    expect(await rig.status('kid', '/offline/files/${whole.root}'), 404);
    for (final root in [_zero, 'x']) {
      expect(await rig.status('salon', '/offline/files/$root'), 404);
    }
    final (other, _) = await rig.permit('attic');
    expect(capped.account, whole.account);
    expect(other.account, isNot(whole.account));
    expect(isPermitAccount(whole.account), isTrue);
    expect(whole.exp - whole.iat, 7 * _day);
  });

  // L-27.3-1 L-27.3-2 L-27.3-4
  test('a device revoked', () async {
    final rig = await _Rig.start();
    final (first, _) = await rig.permit('salon');
    final (kid, _) = await rig.permit('kid');
    final before = await rig.withdrawn();
    expect(before.keys, isEmpty);
    expect(before.files, isEmpty);
    rig.revoke('salon');
    final now = await rig.withdrawn();
    expect(now.keys, {keyId(rig.keyOf('salon').publicKey): rig.time});
    expect(now.files, isEmpty);
    expect(now.iat, greaterThan(before.iat));
    expect((now.ends(first, _zero), now.ends(kid, _zero)), (true, false));
    expect((await rig.withdrawn()).iat, now.iat);
    rig.time += 29 * _day;
    expect((await rig.withdrawn()).keys, hasLength(1));
    rig.time += 2 * _day;
    expect((await rig.withdrawn()).keys, isEmpty);
  });

  // L-27.3-1 L-27.3-3
  for (final how in ['frozen', 'deleted', 'scope', 'cap']) {
    test('a right taken from an account: $how', () async {
      final rig = await _Rig.start();
      final (first, _) = await rig.permit('salon');
      final (attic, _) = await rig.permit('attic');
      switch (how) {
        case 'frozen':
          expect(rig.accounts.setFrozen('lea', true), isTrue);
        case 'deleted':
          await rig.server.deleteAccount('lea');
        case 'scope':
          rig.accounts.insert(const AccountInfo('lea', ['cheats']));
        default:
          rig.accounts.insert(
            const AccountInfo('lea', _scopes, ratingCap: RatingCap(age: 3)),
          );
      }
      final found = await rig.withdrawn();
      expect(found.ends(first, _zero), isTrue);
      expect(found.ends(attic, _zero), isFalse);
      if (how == 'cap') {
        final (again, _) = await rig.permit('salon');
        expect(found.ends(again, _zero), isFalse);
        expect(again.count, lessThan(first.count));
      }
      if (how == 'deleted') {
        // Another account of the same name has another value
        rig.accounts.insert(const AccountInfo('lea', ['library']));
        await rig.pair('lea', 'new');
        final (another, _) = await rig.permit('new');
        expect(another.account, isNot(first.account));
      }
    });
  }

  // L-27.3-1 L-27.3-2 L-27.3-3
  test('a file that leaves and comes back', () async {
    Iterable<String> Function() away = () => const [];
    final rig = await _Rig.start(_memory(away: () => away()));
    final (first, files) = await rig.permit('salon');
    final gone = (await rig.library.apps()).first.sha256;
    rig.library.lost = gone;
    away = () => [gone];
    expect((await rig.withdrawn()).files, isEmpty);
    away = () =>
        throw ServerProblem.unavailable('The library is being read.', 30);
    final unknown = await rig.get('salon', '/offline');
    expect((unknown.status, unknown.headers['Retry-After']), (503, '30'));
    away = () => const [];
    final found = await rig.withdrawn();
    expect(found.files, {gone: rig.time});
    expect(found.keys, isEmpty);
    expect(found.ends(first, gone), isTrue);
    expect(found.ends(first, files.firstWhere((f) => f != gone)), isFalse);
    rig.library.lost = null;
    final (later, _) = await rig.permit('salon');
    expect(later.root, first.root);
    expect((await rig.withdrawn()).ends(later, gone), isFalse);
  });

  // L-27.3-1: a shorter lifetime forgets no permit, and a device keeps one for
  // each platform
  test('the permits followed', () async {
    final options = _memory(
      settings: const OfflineSettings(lifetime: 30 * _day),
    );
    final rig = await _Rig.start(options);
    final (big, _) = await rig.permit('salon');
    rig.server.offlineSettings = const OfflineSettings(lifetime: 3600);
    expect((await rig.permit('salon')).$1.exp, lessThan(big.exp));
    await options.store.change(
      (state) => expect(state.permits().single.exp, big.exp),
    );
    final roots = [
      (await rig.permit('salon', '?platform=switch')).$1.root,
      (await rig.permit('salon', '?platform=android')).$1.root,
    ];
    expect(roots[0], isNot(roots[1]));
    for (final root in roots) {
      expect(await rig.status('salon', '/offline/files/$root'), 200);
    }
  });

  // The list just read does not have it
  test('a device paired while another asks keeps its permit', () async {
    final rig = await _Rig.start();
    await rig.permit('salon');
    late PermitPayload paired;
    rig.tokens.during = () async {
      await rig.pair('noor', 'new');
      (paired, _) = await rig.permit('new');
    };
    for (var i = 0; i < 2; i++) {
      final withdrawn = await rig.withdrawn();
      expect(withdrawn.ends(paired, _zero), isFalse);
    }
  });

  // L-27.5-1 L-27.5-2 L-27.5-3 L-27.5-4
  test('a console asks for its card', () async {
    final rig = await _Rig.start();
    Future<_Said> put(String who, {String? peer = _peer, String? spki}) =>
        rig.call(who, 'PUT', '/offline/card', {
          'schema': 1,
          'peer': peer,
          'spki': spki ?? _certificate,
        });
    for (var i = 0; i < 2; i++) {
      final said = await put('salon');
      expect(said.headers['Cache-Control'], 'no-store');
      Future<bool> vouched(int at) => vouchedFor(
        said.doc['card']! as String,
        demoUid,
        rig.grants,
        peer: _peer,
        presented: _certificate,
        now: at,
      );
      expect(await vouched(rig.time), isTrue);
      expect(await vouched(rig.time + 8 * _day), isFalse);
    }
    final stolen = await put('attic');
    expect(stolen.status, 409);
    expect('${stolen.doc}', isNot(matches('lea|salon')));
    for (final (peer, spki) in [
      ('me', _certificate),
      (_peer, '77AB'),
      (_peer, _certificate.toUpperCase()),
      (null, _certificate),
    ]) {
      expect((await put('salon', peer: peer, spki: spki)).status, 400);
    }
    for (final who in ['attic', 'salon', 'salon']) {
      expect((await rig.call(who, 'DELETE', '/offline/card')).status, 204);
      if (who == 'attic') {
        // It dropped nothing of another's
        expect((await put('attic')).status, 409);
      }
    }
    expect((await put('attic')).status, 200);
    rig.server.offlineSettings = const OfflineSettings();
    expect((await put('attic')).status, 403);
  });

  // L-27.1-5 L-19.7-4
  test('the mirrors named', () async {
    final asked = <OfflineQuery>[];
    var fails = false;
    final rig = await _Rig.start(
      _memory(
        mirrors: (query) {
          asked.add(query);
          return fails
              ? throw const FileSystemException('no list today')
              : [
                  const OfflineMirror(url: 'http://192.0.2.4/lantern'),
                  OfflineMirror(
                    url: 'https://north.example.org/lantern',
                    spki: _certificate,
                  ),
                  const OfflineMirror(
                    url: 'https://south.example.org/lantern',
                    spki: 'nope',
                  ),
                  const OfflineMirror(url: 'https://192.168.1.9/lantern'),
                ];
        },
      ),
    );
    Future<Object?> named(String path) async =>
        (await rig.get('salon', path)).doc['mirrors'];
    final north = {
      'url': 'https://north.example.org/lantern',
      'spki': _certificate,
    };
    expect(await named('/offline?platform=switch'), [north]);
    final OfflineQuery(:platform, :address, :account, :deviceId) = asked.single;
    expect(
      (platform, address, account, deviceId),
      ('switch', '192.0.2.7', 'lea', 'd_salon'),
    );
    rig.remote = '192.168.1.20';
    expect(await named('/offline'), [
      north,
      {'url': 'https://192.168.1.9/lantern'},
    ]);
    fails = true;
    expect(await named('/offline'), isNull);
    expect(await rig.status('salon', '/offline'), 200);
  });

  group('its holders', () {
    final v = offlineVectors();
    final time = v['time']! as int;
    final served = cases(v, 'requests').first;
    final sha = served['sha256']! as String;

    HolderOptions options(
      Map<String, Object?> c,
      WithdrawnAnswer Function() ask, {
      String? uid,
      List<int>? key,
      String? account,
      String? spki,
      List<String> hosts = const [],
      HolderState? kept,
      FutureOr<void> Function(HolderState)? save,
      void Function(Object)? onError,
      int Function()? now,
      Duration Function()? elapsed,
    }) => HolderOptions(
      uid: uid ?? v['uid']! as String,
      key: key ?? fromBase64(object(v['key'])['public_key']! as String)!,
      ask: () async => ask(),
      spki: spki ?? c['holder_spki'] as String?,
      account: account,
      hosts: hosts,
      kept: kept,
      save: save,
      onError: onError,
      now: now ?? () => time,
      elapsed: elapsed,
    );

    // L-27.4-1 L-27.4-2 L-27.4-3 L-27.4-4 L-27.4-9 L-27.4-11 L-27.5-6
    test('what a holder serves', () async {
      for (final c in cases(v, 'requests')) {
        final holder = await Holder.open(
          options(
            c,
            () => WithdrawnAnswer(
              status: 200,
              document: c['withdrawn'],
              date: c['server_time'] as int?,
            ),
            account: c['account'] as String?,
            hosts: strings(c['holder_names'] ?? const <String>[]),
          ),
        );
        final file = c['sha256']! as String;
        final why = await holder.whyNot(_asked(c, c['headers']), file);
        expect(why == null, c['serves'], reason: '${c['name']}: $why');
        expect(
          await holder.whyNot(_asked(c, c['headers']), file),
          isNotNull,
          reason: '${c['name']}: the same nonce twice',
        );
      }
    });

    // L-27.4-5 L-27.4-6 L-27.4-7
    for (final restarts in [false, true]) {
      test('how a holder asks its server, restarted: $restarts', () async {
        for (final c in cases(v, 'visits')) {
          var after = 0;
          var said = const WithdrawnAnswer();
          String? kept;
          Future<Holder> start() => Holder.open(
            options(
              c,
              () => said,
              kept: kept == null
                  ? null
                  : HolderState.fromJson(jsonDecode(kept!)),
              save: (state) => kept = jsonEncode(state.toJson()),
              now: () => time + after,
              elapsed: () => Duration(seconds: after),
            ),
          );
          var holder = await start();
          for (final step in cases(c, 'steps')) {
            after = step['after']! as int;
            said = WithdrawnAnswer(
              status: step['status'] as int?,
              document: step['withdrawn'],
              date: time + after,
            );
            if (restarts && after > 0 && after % 60 == 0) {
              holder = await start();
            }
            final why = await holder.whyNot(
              _asked(c, step['headers']),
              c['sha256']! as String,
            );
            expect(
              why == null,
              step['serves'],
              reason: '${c['name']}, $after s: $why',
            );
          }
        }
      });
    }

    // L-27.5-10
    test('a holder keeps its card', () async {
      var said = WithdrawnAnswer(status: 200, document: served['withdrawn']);
      String? kept;
      Future<Holder> start() => Holder.open(
        options(
          {},
          () => said,
          kept: kept == null ? null : HolderState.fromJson(jsonDecode(kept!)),
          save: (state) => kept = jsonEncode(state.toJson()),
        ),
      );
      var holder = await start();
      expect(await holder.follow(), isTrue);
      expect(holder.card, isNull);
      expect(kept, isNot(contains('card')));
      holder = await start();
      holder.card = 'a.card';
      expect(holder.state.card, 'a.card');
      expect(await holder.follow(), isTrue);
      said = const WithdrawnAnswer();
      // Started again twice, its server away
      for (var i = 0; i < 2; i++) {
        holder = await start();
        expect(holder.card, 'a.card');
        expect(await holder.follow(), isTrue);
      }
      holder = await start();
      holder.card = null;
      await holder.follow();
      expect((await start()).card, isNull);
    });

    // L-27.4-3 L-27.4-8 L-27.4-9
    test('every refusal is the same', () async {
      final late = time + 1000;
      final holder = await Holder.open(
        options(
          served,
          () => WithdrawnAnswer(
            status: 200,
            document: served['withdrawn'],
            date: late,
          ),
          hosts: ['north.example.org'],
        ),
      );
      final bodies = <String>{};
      for (final (from, headers, want) in [
        ('192.0.2.7', served['headers'], HolderRefusal.plain),
        ('127.0.0.1', null, HolderRefusal.permit),
        // Signed long ago, by the server's time
        ('::ffff:127.0.0.1', served['headers'], HolderRefusal.signature),
      ]) {
        final request = _asked(served, headers, secure: false, remote: from);
        expect(await holder.whyNot(request, sha), want);
        final refused = (await holder.refuse(request, sha))!;
        expect(refused.status, 403);
        expect(refused.headers['WWW-Authenticate'], isNull);
        if (want != HolderRefusal.plain) {
          expect(holder.now, late);
          expect(refused.headers['Date'], holder.date);
        }
        bodies.add(utf8.decode(await refused.bytes()));
      }
      expect(bodies, hasLength(1));
    });

    // L-27.4-11
    test('a holder behind a proxy of its device', () async {
      final holder = await Holder.open(
        options(
          {},
          () => WithdrawnAnswer(status: 200, document: served['withdrawn']),
          hosts: ['North.example.org'],
        ),
      );
      final request = _asked(served, served['headers'], secure: false);
      expect(await holder.refuse(request, sha), isNull);
    });

    // L-27.4-5
    test('a holder that watches asks by itself', () async {
      final asked = Completer<void>();
      final holder = await Holder.open(
        options({}, () {
          asked.complete();
          return WithdrawnAnswer(status: 200, document: served['withdrawn']);
        }),
      );
      holder.watch();
      await asked.future.timeout(const Duration(seconds: 10));
      expect(await holder.follow(), isTrue);
      holder.stop();

      // An asking that breaks serves nobody, and holds nobody; a state that is
      // not kept is told
      final told = <Object>[];
      final broken = await Holder.open(
        options(
          {},
          () => throw StateError('no'),
          save: (_) => throw const FileSystemException('full'),
          onError: told.add,
        ),
      );
      expect(await broken.follow(), isFalse);
      expect(told.single, isA<FileSystemException>());
    });

    test('a holder is told whom it serves', () async {
      WithdrawnAnswer none() => const WithdrawnAnswer();
      await Holder.open(options({}, none));
      for (final wrong in [
        options({}, none, uid: 'me'),
        options({}, none, key: [1]),
        options({}, none, account: 'a'),
        options({}, none, spki: '77AB'),
      ]) {
        await expectLater(
          Holder.open(wrong),
          throwsA(isA<DocumentException>()),
        );
      }
    });

    // L-27.4-5: a console that slept asked its server long ago, and a clock put
    // back counts for nothing
    test('it counts the time asleep', () {
      var steady = Duration.zero;
      var wall = DateTime.utc(2026);
      final elapsed = awakeAndAsleep(() => steady, () => wall);
      void pass(int awake, int clock) {
        steady += Duration(seconds: awake);
        wall = wall.add(Duration(seconds: clock));
      }

      pass(5, 5);
      expect(elapsed().inSeconds, 5);
      pass(1, 3600);
      expect(elapsed().inSeconds, 3605);
      pass(10, -7200);
      expect(elapsed().inSeconds, 3615);
    });
  });
}
