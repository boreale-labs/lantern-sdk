// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A request under way while its account is deleted leaves nothing to the
// account made next under its name (L-5.7-7): each write is held between the
// reading of its token and the store, which is when the account goes.

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'support/served.dart';
import 'support/shelf.dart' show absent, api, game;

const _every = [
  'library',
  'saves',
  'requests',
  'account',
  'messages',
  'sync.read',
  'sync.write',
  'app_backups',
];

/// Accounts that hold the next reading of one of them, once it is read, until
/// let go.
final class _Held implements Accounts {
  final MemoryAccounts accounts;
  String? _name;
  Completer<void> _reached = Completer<void>();
  Completer<void> _going = Completer<void>();

  _Held(this.accounts);

  /// Holds the next reading of [name]: the future ends once it is read.
  Future<void> hold(String name) {
    _name = name;
    _reached = Completer<void>();
    _going = Completer<void>();
    return _reached.future;
  }

  void letGo() => _going.complete();

  @override
  Future<AccountInfo?> account(String name) async {
    final found = accounts.account(name);
    if (_name == name) {
      _name = null;
      _reached.complete();
      await _going.future;
    }
    return found;
  }
}

final class _Shelf {
  final Running running;
  final _Held held;
  final MemoryTokens tokens;

  _Shelf(this.running, this.held, this.tokens);

  static Future<_Shelf> open() async {
    final held = _Held(MemoryAccounts());
    final tokens = MemoryTokens();
    final running = await start(
      pairs: true,
      backups: true,
      sync: true,
      auth: ServerAuth(held, tokens)..admin = held.accounts,
    );
    addTearDown(running.stop);
    return _Shelf(running, held, tokens)
      ..make('lea', _every)
      ..make('noa', _every)
      ..make('ada', const ['library', 'admin']);
  }

  /// Makes an account, with a console whose token is always the same.
  void make(String name, List<String> scopes) {
    held.accounts.insert(AccountInfo(name, scopes));
    tokens.insert(
      tokenHash('tok_$name'),
      TokenRecord(
        id: 'd_$name',
        account: name,
        device: 'console',
        scopes: scopes,
        created: 1800000000,
      ),
    );
  }

  Future<Raw> call(
    String who,
    String method,
    String path, {
    Object? json,
    List<int>? body,
    Map<String, String> headers = const {},
  }) => raw(
    running,
    method,
    '$api$path',
    headers: {'Authorization': 'Bearer tok_$who', ...headers},
    json: json,
    body: body,
  );

  Future<Raw> send(
    String path,
    String type,
    Uint8List data, [
    Map<String, String> more = const {},
  ]) => call(
    'lea',
    'POST',
    path,
    body: data,
    headers: {
      'Content-Type': type,
      'Content-Digest': formatDigest(sha256Hex(data))!,
      'Lantern-Platform': 'switch',
      ...more,
    },
  );

  Future<int> total(String path, String list) async =>
      ((await call('lea', 'GET', path)).json[list]! as List<Object?>).length;

  Future<int> erase(String name) async =>
      (await call('ada', 'DELETE', '/admin/users/$name?confirm=$name')).status;

  /// What [write] gave, held while `lea` was deleted; `lea` is there anew when
  /// it returns.
  Future<T> deleteDuring<T>(Future<T> Function() write) async {
    final reached = held.hold('lea');
    final written = write();
    await reached;
    final erased = erase('lea');
    // It waits for the write; one that does not wait is over by now.
    await Future.any([
      erased,
      Future<void>.delayed(const Duration(milliseconds: 200)),
    ]);
    held.letGo();
    final answer = await written;
    expect(await erased, 204);
    make('lea', _every);
    return answer;
  }
}

final _zip = Uint8List(100)..setAll(0, const [0x50, 0x4b, 3, 4]);
final _sealed = Uint8List(200)..setAll(0, utf8.encode('LTNAPP01'));

Future<Raw> _save(_Shelf s) => s.send('/saves/$game', 'application/zip', _zip);

typedef _Write = Future<Raw> Function();

final Map<String, (String, String, Future<_Write> Function(_Shelf))> _writes = {
  'save': (
    '/saves',
    'saves',
    (s) async =>
        () => _save(s),
  ),
  'app backup': (
    '/app-backups',
    'items',
    (s) async =>
        () => s.send(
          '/app-backups/org.example.frostline',
          'application/octet-stream',
          _sealed,
          const {
            'Lantern-Save-Encryption':
                'lantern-app-e2e-1; key_id=0000000000000000',
          },
        ),
  ),
  'request': (
    '/requests',
    'requests',
    (s) async =>
        () => s.call(
          'lea',
          'POST',
          '/requests',
          json: {'schema': 1, 'platform': 'switch', 'title_id': absent},
        ),
  ),
  'message': (
    '/messages',
    'items',
    (s) async =>
        () => s.call(
          'lea',
          'POST',
          '/messages',
          json: {
            'schema': 1,
            'client_id': 'client-id-0000000001',
            'body': 'Hello',
          },
        ),
  ),
  'sync': (
    '/sync/wishes',
    'items',
    (s) async {
      final generation = (await s.call(
        'lea',
        'GET',
        '/sync',
      )).json['generation'];
      final now = DateTime.now().toUtc().toIso8601String();
      final item = {
        'key': 'switch/$game',
        'value': {'platform': 'switch', 'title_id': game},
        'updated': '${now.substring(0, 19)}Z',
      };
      return () => s.call(
        'lea',
        'PATCH',
        '/sync/wishes',
        json: {
          'schema': 1,
          'generation': generation,
          'items': [item],
        },
      );
    },
  ),
};

void main() {
  for (final MapEntry(key: what, value: (path, list, ready))
      in _writes.entries) {
    test('$what: nothing is left to the next account', () async {
      // [L-5.7-7]
      var s = await _Shelf.open();
      final seen = await (await ready(s))();
      expect(seen.status, anyOf(200, 201), reason: seen.text);
      expect(await s.total(path, list), 1); // it is seen where the test looks
      s = await _Shelf.open();
      final answer = await s.deleteDuring(await ready(s));
      expect(answer.status, seen.status); // it had begun: it ends as it would
      expect(await s.total(path, list), 0);
      expect(await s.total('/account/activity', 'items'), 0);
    });
  }

  test("a message of the server's own pages goes with the account", () async {
    // [L-5.7-7]
    final s = await _Shelf.open();
    await s.deleteDuring(
      () => s.running.server.writeMessage('Hello', user: 'lea'),
    );
    expect(await s.total('/messages', 'items'), 0);
  });

  test('a deletion holds no one back', () async {
    final s = await _Shelf.open();
    final reached = s.held.hold('lea');
    final written = _save(s);
    await reached;
    var over = false;
    final erased = s.erase('lea').whenComplete(() => over = true);
    while (s.held.accounts.account('lea') != null) {
      await Future<void>.delayed(const Duration(milliseconds: 1));
    }
    expect((await s.call('noa', 'GET', '/saves')).status, 200);
    // Gone at once, though what it had is still being erased.
    expect((await s.call('lea', 'GET', '/saves')).status, 401);
    expect(over, isFalse);
    s.held.letGo();
    expect((await written).status, 201);
    expect(await erased, 204);
  });

  test('two accounts are deleted at once', () async {
    final s = await _Shelf.open();
    final reached = s.held.hold('ada');
    final first = s.erase('lea');
    await reached;
    expect(await s.erase('noa'), 204); // it does not wait for the other
    s.held.letGo();
    expect(await first, 204);
  });
}
