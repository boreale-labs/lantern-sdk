// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The apps' own backups (SPEC.md § 9.5) on the server's side: its owner's
// mode, the scope, the limits, what is refused and what is kept.

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/served.dart';
import 'support/shelf.dart' show api, items, map;

const _frostline = 'org.example.frostline';
const _lamp = 'org.example.lamp';
const _keyId = '0a1b2c3d4e5f6071';
const _apps = ['library', 'account', 'app_backups'];

/// What a server takes for an encrypted backup: it can check no more than its
/// first bytes.
Uint8List _sealed([int mark = 0, int size = 200]) => Uint8List(size)
  ..fillRange(16, size, mark)
  ..setAll(0, utf8.encode('LTNAPP01'))
  ..setAll(8, fromHex(_keyId)!);

/// A server with two accounts that hold the scope, `lea` (two consoles) and
/// `noa`, and `sam`, an administrator who has saves but not this scope.
final class _Shelf {
  final Running running;

  _Shelf(this.running);

  static Future<_Shelf> begin({
    AppBackupsMode mode = AppBackupsMode.open,
    AppBackupLimits limits = const AppBackupLimits(),
    AppBackupStore? store,
    bool public = false,
    AppBackupParts? parts,
  }) async {
    final running = await start(
      pairs: true,
      backups: true,
      public: public,
      appBackups: AppBackupOptions(
        store ?? MemoryAppBackups(),
        mode: mode,
        limits: limits,
        parts: parts,
      ),
    );
    addTearDown(running.stop);
    for (final (user, device, scopes) in const [
      ('lea', 'lea', _apps),
      ('lea', 'lea-2', _apps),
      ('noa', 'noa', _apps),
      ('sam', 'sam', ['library', 'saves', 'account', 'admin']),
    ]) {
      if (device == user) {
        running.accounts.insert(AccountInfo(user, scopes));
      }
      running.tokens.insert(
        tokenHash('tok_$device'),
        TokenRecord(
          id: 'd_$device',
          account: user,
          device: device,
          scopes: scopes,
          created: 1800000000,
        ),
      );
    }
    return _Shelf(running);
  }

  LanternServer get server => running.server;

  Future<Raw> call(
    String? who,
    String method,
    String path, {
    Map<String, String> headers = const {},
    List<int>? body,
  }) => raw(
    running,
    method,
    path.startsWith('/.') ? path : '$api$path',
    headers: {if (who != null) 'Authorization': 'Bearer tok_$who', ...headers},
    body: body,
  );

  /// Sends [data] as a client does, but for the headers [but] gives; an empty
  /// one is not sent.
  Future<Raw> send(
    String who,
    Uint8List data, {
    String homebrew = _frostline,
    Map<String, String> but = const {},
  }) => call(
    who,
    'POST',
    '/app-backups/$homebrew',
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Digest': contentDigest(data),
      'Lantern-Save-Encryption': 'lantern-app-e2e-1; key_id=$_keyId',
      'Lantern-Platform': 'switch',
      ...but,
    }..removeWhere((_, value) => value.isEmpty),
    body: data,
  );

  /// Sends it, kept: its id.
  Future<String> kept(
    String who,
    Uint8List data, {
    String homebrew = _frostline,
    Map<String, String> but = const {},
  }) async {
    final r = await send(who, data, homebrew: homebrew, but: but);
    expect(r.status, 201, reason: r.text);
    return r.json['backup_id']! as String;
  }

  Future<List<Object?>> ids(String who, [String query = '']) async {
    final r = await call(who, 'GET', '/app-backups$query');
    expect(r.status, 200, reason: r.text);
    return [for (final i in items(r)) i['backup_id']];
  }

  Future<Map<String, Object?>> hello(String? who) async =>
      (await call(who, 'GET', '/.well-known/lantern')).json;
}

String _path([String? id, String homebrew = _frostline]) =>
    '/app-backups/$homebrew${id == null ? '' : '/$id'}';

const _android = {'Lantern-Platform': 'android'};

/// A store that fails.
final class _Broken implements AppBackupStore {
  @override
  Never backups(String user) => throw StateError('the disk is gone');
  @override
  Never archive(String user, String id) => throw StateError('no');
  @override
  Never keep(String user, AppBackup entry, Uint8List data) =>
      throw StateError('no');
  @override
  Never drop(String user, Set<String> ids) => throw StateError('no');
  @override
  Never forget(String user) => throw StateError('no');
  @override
  Never forgetParts() => throw StateError('no');
}

/// A store that answers later, as one on a disk does.
final class _Slow implements AppBackupStore {
  final MemoryAppBackups inner = MemoryAppBackups();

  Future<T> _later<T>(T Function() what) =>
      Future.delayed(const Duration(milliseconds: 5), what);

  @override
  Future<List<StoredAppBackup>> backups(String user) =>
      _later(() => inner.backups(user));
  @override
  Future<LibraryFile?> archive(String user, String id) =>
      _later(() => inner.archive(user, id));
  @override
  Future<void> keep(String user, AppBackup entry, Uint8List data) =>
      _later(() => inner.keep(user, entry, data));
  @override
  Future<void> drop(String user, Set<String> ids) =>
      _later(() => inner.drop(user, ids));
  @override
  Future<void> forgetParts() => _later(inner.forgetParts);
  @override
  Future<void> forget(String user) => _later(() => inner.forget(user));
}

void main() {
  // L-9.5-1
  test('off until its owner turns it on', () async {
    expect(AppBackupOptions(MemoryAppBackups()).mode, AppBackupsMode.off);
    final shelf = await _Shelf.begin(mode: AppBackupsMode.off);
    var hello = await shelf.hello('lea');
    expect(map(hello['features'])['app_backups'] ?? 0, 0);
    expect(map(hello['limits']).keys, isNot(contains('app_backup_size')));
    expect((await shelf.send('lea', _sealed())).status, 404);
    expect((await shelf.call('lea', 'GET', '/app-backups')).status, 404);

    shelf.server.appBackupsMode = AppBackupsMode.open;
    hello = await shelf.hello('lea');
    expect(map(hello['features'])['app_backups'], 1);
    final kept = await shelf.kept('lea', _sealed());

    // What was kept is no longer given, and is not erased
    shelf.server.appBackupsMode = AppBackupsMode.off;
    for (final path in ['/app-backups', _path(kept)]) {
      expect((await shelf.call('lea', 'GET', path)).status, 404);
    }
    expect(shelf.server.appBackupsMode, AppBackupsMode.off);
    shelf.server.appBackupsMode = AppBackupsMode.open;
    expect(await shelf.ids('lea'), [kept]);
  });

  // L-9.5-1
  test('the scope saves does not give it, nor a public library', () async {
    for (final public in [false, true]) {
      final shelf = await _Shelf.begin(public: public);
      for (final who in ['sam', null]) {
        final hello = await shelf.hello(who);
        expect(map(hello['features'])['app_backups'] ?? 0, 0);
        expect(
          map(
            hello['limits'] ?? const <String, Object?>{},
          ).keys.where((k) => k.startsWith('app_backup')),
          isEmpty,
        );
      }
      expect((await shelf.call('sam', 'GET', '/app-backups')).status, 403);
      expect((await shelf.call(null, 'GET', '/app-backups')).status, 401);
      final account = await shelf.call('sam', 'GET', '/account');
      expect(
        map(account.json['totals'] ?? const <String, Object?>{}).keys,
        isNot(contains('app_backups')),
      );
    }
  });

  // L-9.5-7
  test('the limits it gives', () async {
    final shelf = await _Shelf.begin(
      limits: const AppBackupLimits(size: 1 << 20, kept: 3),
    );
    final limits = map((await shelf.hello('lea'))['limits']);
    expect(
      (limits['app_backup_size'], limits['app_backups_kept']),
      (1 << 20, 3),
    );
    expect(limits.keys, isNot(contains('app_backups_new')));
    await shelf.kept('lea', _sealed(0, 1 << 20));
    final over = await shelf.send('lea', _sealed(0, (1 << 20) + 1));
    expect((over.status, over.json['code']), (413, 'too_large'));
  });

  // L-9.5-8
  test('an entry says no more than the specification', () async {
    final shelf = await _Shelf.begin();
    final data = _sealed(1);
    final r = await shelf.send('lea', data);
    expect(r.status, 201);
    final entry = r.json;
    expect(
      entry.remove('created'),
      matches(RegExp(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')),
    );
    final id = entry['backup_id'];
    expect(entry, {
      'schema': 1,
      'platform': 'switch',
      'homebrew': _frostline,
      'backup_id': id,
      'size': data.length,
      'sha256': sha256Hex(data),
      'device': 'lea',
      'device_id': 'd_lea',
      'encryption': {'scheme': 'lantern-app-e2e-1', 'key_id': _keyId},
    });
    final got = await shelf.call('lea', 'GET', _path('$id'));
    expect(got.status, 200);
    expect(got.headers['content-type'], 'application/octet-stream');
    expect(got.body, data);
    final head = await shelf.call('lea', 'HEAD', _path('$id'));
    expect((head.status, head.body.length), (200, 0));
    expect(head.headers['content-length'], '${data.length}');
  });

  // L-9.5-5, L-9.5-6: and the answer does not say back what was sent
  test('what is not encrypted is refused and not kept', () async {
    final shelf = await _Shelf.begin();
    final good = _sealed();
    final clear = utf8.encode('{"history": "Mira played for nine hours"}' * 4);
    Map<String, String> encryption(String value) => {
      'Lantern-Save-Encryption': value,
    };
    for (final answer in [
      await shelf.send('lea', clear),
      for (final value in [
        '',
        'lantern-save-e2e-1; key_id=$_keyId',
        'lantern-app-e2e-1',
        'lantern-app-e2e-1; key_id=nine hours',
        'lantern-app-e2e-1; key_id=ffffffffffffffff',
      ])
        await shelf.send('lea', good, but: encryption(value)),
      await shelf.send(
        'lea',
        Uint8List.fromList([...utf8.encode('LTNE2E01'), ...good.skip(8)]),
      ),
      await shelf.send('lea', _sealed(0, 103)),
      await shelf.send('lea', Uint8List(0)),
      await shelf.send('lea', good, but: {'Content-Digest': ''}),
      await shelf.send('lea', good, but: {'Content-Digest': 'md5=:AAAA:'}),
      await shelf.send('lea', good, homebrew: 'frostline'),
      await shelf.send('lea', good, but: {'Lantern-Platform': ''}),
    ]) {
      expect(answer.status, 400, reason: answer.text);
      expect(answer.text, isNot(contains('nine hours')));
    }
    final wrong = await shelf.send(
      'lea',
      good,
      but: {'Content-Digest': contentDigest(const [])},
    );
    expect((wrong.status, wrong.json['code']), (422, 'digest_mismatch'));
    expect(await shelf.ids('lea'), isEmpty);
    await shelf.kept('lea', _sealed(0, 104));
  });

  // L-9.5-9: for that homebrew, by that device, while they are kept
  test('the same bytes again are the same backup', () async {
    final shelf = await _Shelf.begin();
    final first = await shelf.send('lea', _sealed());
    final again = await shelf.send('lea', _sealed());
    expect((first.status, again.status), (201, 200));
    expect(again.json, first.json);
    await shelf.kept('lea', _sealed(), homebrew: _lamp);
    await shelf.kept('lea', _sealed(), but: _android);
    await shelf.kept('lea-2', _sealed());
    await shelf.kept('noa', _sealed());
    expect(await shelf.ids('lea'), hasLength(4));
    final path = _path('${first.json['backup_id']}');
    expect((await shelf.call('lea', 'DELETE', path)).status, 204);
    await shelf.kept('lea', _sealed());
  });

  test('sent twice at once, it is kept once, whatever the store', () async {
    final shelf = await _Shelf.begin(store: _Slow());
    final both = await Future.wait([
      for (var n = 0; n < 2; n++) shelf.send('lea', _sealed()),
    ]);
    expect(both.map((r) => r.status).toSet(), {200, 201});
    expect(await shelf.ids('lea'), hasLength(1));
  });

  // L-9.5-10
  test('the oldest of one homebrew and device goes', () async {
    final shelf = await _Shelf.begin(limits: const AppBackupLimits(kept: 2));
    final other = [
      await shelf.kept('lea', _sealed(9), homebrew: _lamp),
      await shelf.kept('lea-2', _sealed(9)),
      await shelf.kept('lea', _sealed(9), but: _android),
    ];
    final mine = [
      for (var n = 0; n < 4; n++) await shelf.kept('lea', _sealed(n)),
    ];
    expect(await shelf.ids('lea'), [mine[3], mine[2], ...other.reversed]);
    expect((await shelf.call('lea', 'GET', _path(mine[0]))).status, 404);
  });

  // L-9.5-10
  test('an account that is full loses nothing', () async {
    final shelf = await _Shelf.begin(
      limits: const AppBackupLimits(
        size: 1 << 20,
        kept: 2,
        total: (1 << 20) + 500,
      ),
    );
    final small = await shelf.kept('lea', _sealed(1), homebrew: _lamp);
    final big = await shelf.kept('lea', _sealed(2, 1 << 20));
    final r = await shelf.send('lea', _sealed(3, 1000));
    expect((r.status, r.json['code']), (413, 'too_large'));
    expect(await shelf.ids('lea'), [big, small]);
    await shelf.kept('noa', _sealed(3, 1000)); // its room is its own
    await shelf.kept('lea', _sealed(4));
  });

  // L-9.5-22: what is there is still listed, given and erased
  test('closed to new ones', () async {
    final shelf = await _Shelf.begin();
    final kept = [
      for (var n = 0; n < 2; n++) await shelf.kept('lea', _sealed(n)),
    ];
    shelf.server.appBackupsMode = AppBackupsMode.closed;
    final hello = await shelf.hello('lea');
    expect(map(hello['features'])['app_backups'], 1);
    expect(map(hello['limits'])['app_backups_new'], isFalse);
    for (final data in [_sealed(7), _sealed(), utf8.encode('clear')]) {
      final r = await shelf.send('lea', data);
      expect((r.status, r.json['code']), (403, 'forbidden'));
    }
    expect(await shelf.ids('lea'), kept.reversed);
    expect((await shelf.call('lea', 'GET', _path(kept[0]))).status, 200);
    expect((await shelf.call('lea', 'DELETE', _path(kept[0]))).status, 204);
    expect((await shelf.call('lea', 'DELETE', _path())).status, 204);
    expect(await shelf.ids('lea'), isEmpty);
  });

  // L-9.5-4, L-9.5-11: an administrator's neither
  test("no one else's is listed, given or erased", () async {
    final shelf = await _Shelf.begin();
    final mine = await shelf.kept('lea', _sealed());
    Future<int> status(
      String who,
      String method,
      String path, [
      Map<String, String> headers = const {},
    ]) async => (await shelf.call(who, method, path, headers: headers)).status;
    expect(await shelf.ids('noa'), isEmpty);
    expect(await status('noa', 'GET', _path(mine)), 404);
    expect(await status('noa', 'DELETE', _path(mine)), 404);
    expect(await status('noa', 'DELETE', _path()), 204);
    expect(await status('sam', 'GET', _path(mine)), 403);
    // The account's own other console sees it
    expect(await shelf.ids('lea-2'), [mine]);
    expect(await status('lea', 'GET', _path(mine, _lamp)), 404);
    expect(await status('lea', 'GET', _path(mine), _android), 404);
    expect(await status('lea-2', 'DELETE', _path(mine)), 204);
    expect(await status('lea', 'GET', _path(mine)), 404);
    expect(await status('lea', 'DELETE', _path(mine)), 404);
  });

  // L-9.5-4, L-9.5-11
  test("the list, and erasing a homebrew's", () async {
    final shelf = await _Shelf.begin();
    final ids = [
      for (var n = 0; n < 5; n++)
        await shelf.kept(
          'lea',
          _sealed(n),
          homebrew: n.isOdd ? _lamp : _frostline,
        ),
    ];
    final android = await shelf.kept('lea', _sealed(9), but: _android);
    expect(await shelf.ids('lea'), [android, ...ids.reversed]);
    expect(await shelf.ids('lea', '?homebrew=$_lamp'), [ids[3], ids[1]]);
    expect(await shelf.ids('lea', '?platform=android'), [android]);
    Future<int> status(String query) async =>
        (await shelf.call('lea', 'GET', '/app-backups$query')).status;
    expect(await status('?homebrew=lamp'), 400);
    final page = await shelf.call('lea', 'GET', '/app-backups?page_size=4');
    expect((page.json['total'], items(page).length), (6, 4));
    final next = page.json['next'];
    expect(await shelf.ids('lea', '?page_size=4&cursor=$next'), [
      ids[1],
      ids[0],
    ]);
    expect(await status('?homebrew=$_lamp&cursor=$next'), 400);

    Future<int> erase([Map<String, String> headers = const {}]) async =>
        (await shelf.call('lea', 'DELETE', _path(), headers: headers)).status;
    expect(await erase({'Lantern-Platform': 'switch'}), 204);
    expect(await shelf.ids('lea'), [android, ids[3], ids[1]]);
    expect(await erase(), 204);
    expect(await erase(), 204, reason: 'none left: no error');
    expect(await shelf.ids('lea'), [ids[3], ids[1]]);
  });

  test('an address with an empty part is no route', () async {
    final shelf = await _Shelf.begin();
    for (final path in ['/app-backups/', '${_path()}/', '/app-backups//b_1']) {
      expect((await shelf.call('lea', 'GET', path)).status, 404, reason: path);
    }
  });

  // L-5.7-7: also while the family is closed or off
  for (final mode in AppBackupsMode.values) {
    test('an account deleted takes them along, ${mode.name}', () async {
      final store = MemoryAppBackups();
      final shelf = await _Shelf.begin(store: store);
      await shelf.kept('lea', _sealed());
      await shelf.kept('noa', _sealed());
      shelf.server.appBackupsMode = mode;
      await shelf.server.deleteAccount('lea');
      expect(store.backups('lea'), isEmpty);
      expect(store.backups('noa'), hasLength(1));
    });
  }

  test('a store that fails gives 500, and no detail', () async {
    final shelf = await _Shelf.begin(store: _Broken());
    final r = await shelf.send('lea', _sealed());
    expect(r.status, 500);
    expect(r.text, isNot(contains('disk')));
  });

  const told = {
    'Lantern-App-Backup-Parts': 'activity, settings',
    'Lantern-App-Version': '1.5.0',
  };

  // L-9.5-32, L-9.5-33, L-9.5-35, L-9.5-37
  for (final asked in [null, ...AppBackupParts.values]) {
    test('what a backup holds, asked: ${asked?.name ?? 'no'}', () async {
      final shelf = await _Shelf.begin(parts: asked);
      final limits = map((await shelf.hello('lea'))['limits']);
      expect(limits['app_backup_parts'], asked?.name);
      final bare = await shelf.send('lea', _sealed(1));
      expect(bare.status, asked == AppBackupParts.required ? 403 : 201);
      final kept = (await shelf.send('lea', _sealed(2), but: told)).json;
      expect(kept['parts'], asked == null ? null : ['activity', 'settings']);
      expect(kept['app_version'], asked == null ? null : '1.5.0');
      // The same bytes again: the entry the server has, unchanged (L-9.5-9)
      final again = await shelf.send(
        'lea',
        _sealed(2),
        but: {...told, 'Lantern-App-Version': '2.0.0'},
      );
      expect(again.status, 200);
      expect(again.json, kept);
      final listed = items(await shelf.call('lea', 'GET', '/app-backups'));
      expect(listed.first, {...kept}..remove('schema'));
      var n = 3;
      for (final bad in [
        {'Lantern-App-Version': '1.5.0'},
        {'Lantern-App-Backup-Parts': 'activity'},
        {...told, 'Lantern-App-Backup-Parts': 'Activity'},
        {...told, 'Lantern-App-Backup-Parts': 'activity, activity'},
        {...told, 'Lantern-App-Backup-Parts': 'activity,'},
        {
          ...told,
          'Lantern-App-Backup-Parts': [
            for (var i = 0; i < 33; i++) 'p$i',
          ].join(','),
        },
        {...told, 'Lantern-App-Version': 'a' * 65},
      ]) {
        final r = await shelf.send('lea', _sealed(n++), but: bad);
        expect(r.status, asked == null ? 201 : 400, reason: '$bad');
      }
    });
  }

  // L-9.5-36
  test('a server that asks no more erases what it was told', () async {
    final store = MemoryAppBackups();
    final shelf = await _Shelf.begin(
      store: store,
      parts: AppBackupParts.optional,
    );
    final id = await shelf.kept('lea', _sealed(1), but: told);
    expect(store.backups('lea').single.entry.parts, ['activity', 'settings']);
    await shelf.server.setAppBackupParts(null);
    expect(shelf.server.appBackupParts, isNull);
    final kept = store.backups('lea').single.entry;
    expect((kept.backupId, kept.parts, kept.appVersion), (id, null, null));
    await shelf.server.setAppBackupParts(AppBackupParts.required);
    expect((await shelf.send('lea', _sealed(2))).status, 403);
    final limits = map((await shelf.hello('lea'))['limits']);
    expect(limits['app_backup_parts'], 'required');
    final asksNone = LanternServer(
      await demoLibrary(),
      ServerOptions(uid: demoUid, name: 'S'),
    );
    await expectLater(
      asksNone.setAppBackupParts(AppBackupParts.optional),
      throwsA(isA<DocumentException>()),
    );
  });

  // L-9.5-36
  test('a server that starts without asking erases too', () async {
    final store = MemoryAppBackups();
    final first = await _Shelf.begin(
      store: store,
      parts: AppBackupParts.proposed,
    );
    await first.kept('lea', _sealed(1), but: told);
    await _Shelf.begin(store: store);
    await pumpEventQueue();
    final kept = store.backups('lea').single.entry;
    expect((kept.parts, kept.appVersion), (null, null));
  });

  test('the options of the server', () async {
    final library = await demoLibrary();
    LanternServer make({bool pairs = true, AppBackupOptions? options}) =>
        LanternServer(
          library,
          ServerOptions(
            uid: demoUid,
            name: 'S',
            auth: pairs ? ServerAuth(MemoryAccounts(), MemoryTokens()) : null,
            appBackups: options,
          ),
        );
    Matcher refused(String words) => throwsA(
      isA<DocumentException>().having((e) => '$e', 'words', contains(words)),
    );
    expect(
      () => make(pairs: false, options: AppBackupOptions(MemoryAppBackups())),
      refused('give auth'),
    );
    for (final limits in const [
      AppBackupLimits(size: 1000),
      AppBackupLimits(size: 65 << 20),
      AppBackupLimits(kept: 0),
      AppBackupLimits(total: 1 << 20),
    ]) {
      expect(
        () =>
            make(options: AppBackupOptions(MemoryAppBackups(), limits: limits)),
        refused('app_backups.limits'),
      );
    }
    final none = make();
    expect(none.appBackupsMode, AppBackupsMode.off);
    none.appBackupsMode = AppBackupsMode.off;
    expect(
      () => none.appBackupsMode = AppBackupsMode.open,
      refused('need a store'),
    );
    expect(none.appBackupsMode, AppBackupsMode.off);
  });
}
