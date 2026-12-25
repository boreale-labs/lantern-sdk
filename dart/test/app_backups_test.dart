// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// An app's own backups (SPEC.md § 9.5): the vectors of lantern-app-e2e-1, and
// the client, over a scripted server, the Dart server, the specification's
// reference server, and against the Python library's encryption.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';
import 'support/served.dart';
import 'support/servers.dart';
import 'support/shelf.dart' show map;

const String frostline = 'org.example.frostline';
const String lamp = 'org.example.lamp';

final Map<String, Object?> vectors = map(
  jsonDecode(File('../spec/vectors/app-backups.json').readAsStringSync()),
);

List<Map<String, Object?>> cases(String name) => [
  for (final c in vectors[name]! as List<Object?>) map(c),
];

Uint8List hex(Object? text) => fromHex(text! as String)!;

Uint8List contentOf(Object? content) => content is String
    ? hex(content)
    : Uint8List.fromList([
        for (var i = 0; i < (map(content)['size']! as int); i++) i % 251,
      ]);

final Matcher refused = throwsA(isA<RefusedBackupException>());

Matcher refusedFor(String words) => throwsA(
  isA<RefusedBackupException>().having((e) => '$e', 'words', contains(words)),
);

Matcher wrong(String words) => throwsA(
  isA<DocumentException>().having((e) => '$e', 'words', contains(words)),
);

Future<Uint8List> seal(
  SaveKey key,
  List<int> content, [
  String homebrew = frostline,
]) async => encryptBackup(
  key,
  content,
  await newHeader(key, secureEntropy, homebrew: homebrew),
  homebrew: homebrew,
);

/// What passes for an encrypted backup when no key is at hand.
Uint8List looksSealed([int size = 200]) => Uint8List(size)
  ..setAll(0, e2eAppMagic)
  ..setAll(8, List.filled(8, 0x1a));

/// A server that says what it offers, and to which nothing else may be sent.
Scripted offering(Map<String, Object?>? limits) => Scripted((request, _) {
  expect(Uri.parse(request.url).path, '/.well-known/lantern');
  final hello =
      map(
          jsonDecode(
            File('../spec/examples/v1/handshake.json').readAsStringSync(),
          ),
        )
        ..['features'] = {'library': 1, if (limits != null) 'app_backups': 1}
        ..['limits'] = {...?limits};
  return Response.bytes(
    200,
    Headers.of({'Content-Type': 'application/json'}),
    utf8.encode(jsonEncode(hello)),
  );
});

Client over(Transport transport, {String? platform = 'switch'}) =>
    Client('https://shelf.example.org', transport, options(platform: platform));

/// Keeps what a client sends over HTTP.
final class Recorder implements Transport {
  final IoTransport inner = IoTransport();
  final List<Request> sent = <Request>[];

  @override
  Future<Response> send(Request request, {required Duration timeout}) {
    sent.add(request);
    return inner.send(request, timeout: timeout);
  }

  @override
  void pinSeen(String spki) => inner.pinSeen(spki);
}

/// The Dart server, and a device of `mila` that holds the scope.
Future<(Running, Client, Recorder)> served([AppBackupStore? store]) async {
  final running = await start(
    pairs: true,
    backups: true,
    appBackups: AppBackupOptions(
      store ?? MemoryAppBackups(),
      mode: AppBackupsMode.open,
    ),
  );
  addTearDown(running.stop);
  running.tokens.insert(
    tokenHash('tok_mila'),
    const TokenRecord(
      id: 'd_mila',
      account: 'mila',
      device: 'Living room Switch',
      scopes: ['library', 'account', 'app_backups'],
      created: 1800000000,
    ),
  );
  final recorder = Recorder();
  addTearDown(() => recorder.inner.close(force: true));
  final client = Client(
    running.url,
    recorder,
    const ClientOptions(platform: 'switch'),
  )..setToken('tok_mila');
  return (running, client, recorder);
}

/// What a store kept of a backup of `mila`.
Future<Uint8List> storedBytes(MemoryAppBackups store, String id) async {
  final file = store.archive('mila', id)!;
  final out = BytesBuilder();
  await file.open(0, file.size).forEach(out.add);
  return out.takeBytes();
}

Future<Uint8List> pythonLibrary(
  String what,
  SaveKey key,
  String homebrew,
  List<int> data,
) async {
  final process = await Process.start(python!, [
    'test/support/app_backups.py',
    what,
    toHex(key.raw),
    homebrew,
  ]);
  process.stdin.write(toHex(data));
  await process.stdin.close();
  final errors = process.stderr.transform(utf8.decoder).join();
  final out = await process.stdout.transform(utf8.decoder).join();
  expect(await process.exitCode, 0, reason: await errors);
  return hex(out.trim());
}

void main() {
  group('the vectors', () {
    test('the wrapping key of each homebrew', () async {
      expect(utf8.encode(vectors['magic']! as String), e2eAppMagic);
      expect((vectors['chunk'], vectors['header']), (e2eChunk, e2eHeader));
      for (final c in cases('wrapping')) {
        final key = await SaveKey.fromBytes(hex(c['save_key']));
        expect(key.keyId, c['key_id']);
        final wrapping = await key.appWrappingKey(c['homebrew']! as String);
        expect(toHex(wrapping), c['wrapping_key']);
        expect(wrapping, isNot(key.wrappingKey));
      }
    });

    for (final c in cases('backups')) {
      test('a backup: ${c['name']}', () async {
        final key = await SaveKey.fromBytes(hex(c['save_key']));
        final homebrew = c['homebrew']! as String;
        final content = contentOf(c['content']);
        final header = await makeHeader(
          key,
          hex(c['file_key']),
          hex(c['wrap_nonce']),
          homebrew: homebrew,
        );
        expect(toHex(header), c['header']);
        final data = await encryptBackup(
          key,
          content,
          header,
          homebrew: homebrew,
        );
        expect((data.length, sha256Hex(data)), (c['size'], c['sha256']));
        if (c['encrypted'] case final String whole) {
          expect(toHex(data), whole);
        }
        const step = e2eChunk + e2eTag;
        expect([
          for (var at = e2eHeader; at < data.length; at += step)
            toHex(
              data.sublist(
                (at + step < data.length ? at + step : data.length) - e2eTag,
                at + step < data.length ? at + step : data.length,
              ),
            ),
        ], c['chunk_tags']);
        expect(keyIdOf(data, app: true), key.keyId);
        expect(await decryptBackup(key, data, homebrew: homebrew), content);
      });
    }

    // L-9.4-1
    for (final c in cases('refused')) {
      test('refused: ${c['name']}', () async {
        final key = await SaveKey.fromBytes(hex(c['save_key']));
        final given = <int>[];
        await expectLater(
          decryptStream(
            key,
            Stream.value(hex(c['data'])),
            homebrew: c['homebrew']! as String,
          ).forEach(given.addAll),
          refused,
        );
        expect(given, isEmpty);
      });
    }
  });

  // L-9.4-3: and a new file key and nonce for each
  test("an app's backup is no save, and no other app's", () async {
    final key = await SaveKey.generate(secureEntropy);
    final one = await seal(key, utf8.encode('play history'));
    final two = await seal(key, utf8.encode('play history'));
    expect(one.sublist(0, 16), two.sublist(0, 16));
    expect(one.sublist(16, 40), isNot(two.sublist(16, 40)));
    expect(one.sublist(40, 88), isNot(two.sublist(40, 88)));
    await expectLater(decryptBackup(key, one), refusedFor('LTNE2E01'));
    await expectLater(
      decryptBackup(key, one, homebrew: lamp),
      refusedFor('another homebrew'),
    );
    final save = await encryptBackup(key, [
      1,
      2,
    ], await newHeader(key, secureEntropy));
    await expectLater(
      decryptBackup(key, save, homebrew: frostline),
      refusedFor('LTNAPP01'),
    );
    for (final bad in ['frostline', 'org.example.Frost line', '']) {
      await expectLater(key.appWrappingKey(bad), wrong('homebrew'));
      await expectLater(
        newHeader(key, secureEntropy, homebrew: bad),
        wrong('homebrew'),
      );
    }
    expect(
      encryptionHeader(key.keyId, app: true),
      'lantern-app-e2e-1; key_id=${key.keyId}',
    );
  });

  group('the client', () {
    // L-9.5-2, L-9.5-23
    test('sends nothing when it should not', () async {
      final absent = over(offering(null));
      expect(await absent.appBackupsOpen(), isFalse);
      await expectLater(
        absent.sendAppBackup(frostline, looksSealed()),
        wrong('does not offer'),
      );

      const most = {'app_backup_size': 1 << 20, 'app_backups_kept': 2};
      final closed = over(offering({...most, 'app_backups_new': false}));
      expect(await closed.offers('app_backups'), isTrue);
      expect(await closed.appBackupsOpen(), isFalse);
      await expectLater(
        closed.sendAppBackup(frostline, looksSealed()),
        wrong('takes no new backup'),
      );

      final open = offering(most);
      final client = over(open);
      expect(await client.appBackupsOpen(), isTrue);
      final clear = utf8.encode("Mira's lists" * 20);
      final save = looksSealed()..setAll(0, e2eMagic);
      for (final bytes in [Uint8List(0), clear, save, looksSealed(103)]) {
        await expectLater(client.sendAppBackup(frostline, bytes), refused);
      }
      await expectLater(
        client.sendAppBackup(frostline, looksSealed((1 << 20) + 1)),
        wrong('1048576 bytes at most'),
      );
      for (final bad in ['frostline', '../saves', '']) {
        await expectLater(
          client.sendAppBackup(bad, looksSealed()),
          wrong('homebrew'),
        );
        await expectLater(client.deleteAppBackups(bad), wrong('homebrew'));
        await expectLater(
          client.appBackups(AppBackupFilter(homebrew: bad)),
          wrong('homebrew'),
        );
      }
      await expectLater(
        over(open, platform: null).sendAppBackup(frostline, looksSealed()),
        wrong('needs a platform'),
      );
      expect(open.paths.toSet(), {'/.well-known/lantern'});
    });

    // L-9.5-15
    test('downloads no backup that will not open', () async {
      final key = await SaveKey.generate(secureEntropy);
      final transport = offering(const {});
      final client = over(transport);
      AppBackup entry({
        String scheme = e2eAppScheme,
        int size = 200,
        String id = 'b_1',
      }) => AppBackup(
        platform: 'switch',
        homebrew: frostline,
        backupId: id,
        created: '2026-12-22T09:00:00Z',
        size: size,
        sha256: '0' * 64,
        device: 'Living room Switch',
        deviceId: 'd_1',
        encryption: AppEncryption(scheme: scheme, keyId: key.keyId),
      );
      final other = await SaveKey.generate(secureEntropy);
      await expectLater(
        client.openAppBackup(frostline, entry(), other),
        refusedFor('of the key ${key.keyId}'),
      );
      await expectLater(
        client.openAppBackup(lamp, entry(), key),
        refusedFor('another homebrew'),
      );
      await expectLater(
        client.openAppBackup(
          frostline,
          entry(scheme: 'lantern-app-e2e-9'),
          key,
        ),
        refusedFor('not a backup encrypted with'),
      );
      for (final size in [-1, (64 << 20) + 1]) {
        await expectLater(
          client.openAppBackup(frostline, entry(size: size), key),
          refusedFor('at most'),
        );
      }
      for (final id in ['..', '.', 'a/b', '']) {
        await expectLater(
          client.openAppBackup(frostline, entry(id: id), key),
          wrong('backup'),
        );
        await expectLater(
          client.deleteAppBackup(entry(id: id)),
          wrong('backup'),
        );
      }
      expect(transport.sent, isEmpty);
    });

    // L-9.4-2, L-9.5-3
    test('never says the key, the phrase or the content', () async {
      final store = MemoryAppBackups();
      final (_, client, recorder) = await served(store);
      final key = await SaveKey.generate(secureEntropy);
      final content = utf8.encode("Mira's fictional play history" * 9);
      final sealed = await seal(key, content);
      final kept = await client.sendAppBackup(frostline, sealed);
      expect(await client.openAppBackup(frostline, kept, key), content);

      final post = recorder.sent.singleWhere((r) => r.method == 'POST');
      expect(
        {
          for (final (name, _) in post.headers.entries)
            if (RegExp('^(lantern|content)-').hasMatch(name.toLowerCase()))
              name.toLowerCase(),
        }.difference({'content-length'}),
        {
          'content-type',
          'content-digest',
          'lantern-save-encryption',
          'lantern-platform',
        },
      );
      expect(post.headers['Content-Digest'], contentDigest(sealed));
      expect(await storedBytes(store, kept.backupId), sealed);

      final seen = StringBuffer(
        jsonEncode([for (final b in store.backups('mila')) b.entry.toJson()]),
      );
      for (final r in recorder.sent) {
        seen
          ..write(r.url)
          ..write(latin1.decode(r.body));
        for (final (name, value) in r.headers.entries) {
          seen.write('$name: $value\n');
        }
      }
      final said = '$seen';
      expect(said, contains(key.keyId));
      final header = sealed.sublist(0, e2eHeader);
      for (final secret in [
        key.raw,
        key.wrappingKey,
        await key.appWrappingKey(frostline),
        await openHeader(key, header, homebrew: frostline),
        content,
      ]) {
        for (final spelling in [
          latin1.decode(secret),
          toHex(secret),
          toHex(secret).toUpperCase(),
          base64.encode(secret).replaceAll('=', ''),
          base64Url.encode(secret).replaceAll('=', ''),
        ]) {
          expect(said, isNot(contains(spelling)));
        }
      }
      for (final spelling in [
        key.phrase,
        key.phrase.replaceAll('-', ''),
        ...key.phrase.split('-'),
      ]) {
        expect(said, isNot(contains(spelling)));
      }
    });

    test('refuses another backup given in its place', () async {
      final store = MemoryAppBackups();
      final (_, client, _) = await served(store);
      final key = await SaveKey.generate(secureEntropy);
      final mine = await client.sendAppBackup(
        frostline,
        await seal(key, utf8.encode('mine')),
      );
      final other = await client.sendAppBackup(
        lamp,
        await seal(key, utf8.encode('lamp'), lamp),
      );
      final swapped = AppBackup.fromJson({
        ...mine.toJson(),
        'sha256': other.sha256,
      });
      await expectLater(
        client.openAppBackup(frostline, swapped, key),
        throwsA(isA<IntegrityException>()),
      );
      // A server that lies in its entry as well: the bytes open for the
      // homebrew they were made for alone
      store.keep(
        'mila',
        AppBackup.fromJson({
          ...other.toJson(),
          'homebrew': frostline,
          'backup_id': 'b_lie',
        }),
        await storedBytes(store, other.backupId),
      );
      final lie = (await client.allAppBackups(
        const AppBackupFilter(homebrew: frostline),
      )).singleWhere((b) => b.backupId == 'b_lie');
      await expectLater(
        client.openAppBackup(frostline, lie, key),
        refusedFor('another homebrew'),
      );
    });

    // L-9.5-9
    test('sends, lists, opens and erases, over the Dart server', () async {
      final (running, client, _) = await served();
      final key = await SaveKey.generate(secureEntropy);
      final content = utf8.encode('lists and settings' * 5000);
      expect(await client.appBackupsOpen(), isTrue);
      final sealed = await seal(key, content);
      final kept = await client.sendAppBackup(frostline, sealed);
      expect(
        (await client.sendAppBackup(frostline, sealed)).toJson(),
        kept.toJson(),
      );
      for (var n = 0; n < 3; n++) {
        await client.sendAppBackup(lamp, await seal(key, [n], lamp));
      }
      final page = await client.appBackups(
        const AppBackupFilter(list: AdminList(pageSize: 2)),
      );
      expect((page.total, page.items.length), (4, 2));
      final all = await client.allAppBackups(
        const AppBackupFilter(list: AdminList(pageSize: 2)),
      );
      expect(all.map((b) => b.homebrew), [lamp, lamp, lamp, frostline]);
      final found = await client.appBackups(
        const AppBackupFilter(homebrew: frostline),
      );
      expect(
        await client.openAppBackup(frostline, found.items.single, key),
        content,
      );
      expect((await client.account()).totals.appBackups, 4);

      running.server.appBackupsMode = AppBackupsMode.closed;
      await client.handshake();
      expect(await client.appBackupsOpen(), isFalse);
      expect(await client.openAppBackup(frostline, kept, key), content);
      await client.deleteAppBackup(kept);
      await client.deleteAppBackups(lamp);
      await client.deleteAppBackups(lamp);
      expect((await client.appBackups()).items, isEmpty);
    });
  });

  group('against what Dart did not write', () {
    Future<Client> reference(String mode) async {
      final server = await Served.start('dart/test/support/app_backups.py', [
        'serve',
        mode,
      ]);
      final transport = IoTransport();
      addTearDown(() async {
        transport.close(force: true);
        await server.stop();
      });
      return Client(
        server.text('url'),
        transport,
        const ClientOptions(platform: 'switch'),
      )..setToken(
        server.text('token'),
        await SigningKey.fromSeedBase64(server.text('seed')),
      );
    }

    test('the reference server keeps a backup and gives it back', () async {
      final client = await reference('open');
      expect(await client.appBackupsOpen(), isTrue);
      final key = await SaveKey.generate(secureEntropy);
      final content = Uint8List.fromList([
        for (var i = 0; i < 200000; i++) (i * 7) % 251,
      ]);
      final sealed = await seal(key, content);
      final kept = await client.sendAppBackup(frostline, sealed);
      expect(kept.size, encryptedSize(content.length));
      expect(kept.encryption.keyId, key.keyId);
      expect(
        (await client.sendAppBackup(frostline, sealed)).backupId,
        kept.backupId,
      );
      await client.sendAppBackup(lamp, await seal(key, [1], lamp));
      await client.sendAppBackup(lamp, await seal(key, [2], lamp));
      final all = await client.allAppBackups(
        const AppBackupFilter(list: AdminList(pageSize: 2)),
      );
      expect(all.map((b) => b.homebrew), [lamp, lamp, frostline]);
      expect(await client.openAppBackup(frostline, all.last, key), content);
      expect((await client.account()).totals.appBackups, 3);
      await client.deleteAppBackup(kept);
      await client.deleteAppBackups(lamp);
      expect((await client.appBackups()).total, 0);
    });

    // L-9.5-23
    test('the reference server closed to new ones is sent none', () async {
      final client = await reference('closed');
      expect(await client.offers('app_backups'), isTrue);
      expect(await client.appBackupsOpen(), isFalse);
      await expectLater(
        client.sendAppBackup(frostline, looksSealed()),
        wrong('takes no new backup'),
      );
    });

    test('the Python library opens what Dart seals, and the reverse', () async {
      final key = await SaveKey.generate(secureEntropy);
      for (final size in [0, 120, 70000]) {
        final content = Uint8List.fromList([
          for (var i = 0; i < size; i++) (i * 31 + 7) % 253,
        ]);
        final fromDart = await seal(key, content);
        expect(await pythonLibrary('open', key, frostline, fromDart), content);
        final fromPython = await pythonLibrary('seal', key, frostline, content);
        expect(fromPython.length, encryptedSize(size));
        expect(
          await decryptBackup(key, fromPython, homebrew: frostline),
          content,
        );
        await expectLater(
          decryptBackup(key, fromPython, homebrew: lamp),
          refused,
        );
      }
    });
  }, skip: skipWithoutPython);
}
