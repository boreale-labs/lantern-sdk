// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The demo server with all it can keep in files: the specification's conformance
// suite passes, and the server that is started again still knows its devices, and
// has what they did, wrote and sent.
//
// The suite needs a Python with `jsonschema` and `referencing`
// (spec/tools/requirements.txt): LANTERN_PYTHON names it, and its test is
// skipped without it.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';
import 'package:test/test.dart';

import '../../example/_demo_library.dart' show demoUid;
import '../../test/support/served.dart';

const List<String> _scopes = [
  'library',
  'cheats.write',
  'saves',
  'requests',
  'admin',
  'sync.read',
  'sync.write',
  'account',
  'messages',
  'app_backups',
  'groups',
];

/// Lea's agreement to sync her wishes with the demo server.
SyncState _agreed() => SyncState.off(demoUid, 'lea')..agree('wishes');

void main() {
  late Directory folder;
  setUp(() => folder = Directory.systemTemp.createTempSync('lantern-store'));
  tearDown(() => folder.deleteSync(recursive: true));

  /// A server over the files, and the end of both.
  Future<(Running, Future<void> Function())> launch() async {
    final accounts = SqliteAccounts.open('${folder.path}/accounts');
    if (accounts.account('mila') == null) {
      accounts.createUser(const AccountInfo('mila', [..._scopes]));
    }
    final requests = SqliteRequests.open('${folder.path}/requests');
    final sync = SqliteSync.open('${folder.path}/sync');
    final saves = await FileSaves.open('${folder.path}/saves');
    final events = SqliteEvents.open('${folder.path}/events');
    final appBackups = await FileAppBackups.open('${folder.path}/app-backups');
    final activity = SqliteActivity.open('${folder.path}/activity');
    final messages = SqliteMessages.open('${folder.path}/messages');
    final telemetry = SqliteTelemetry.open('${folder.path}/telemetry');
    final offline = SqliteOffline.open('${folder.path}/offline');
    final groups = SqliteGroups.open('${folder.path}/groups');
    final running = await start(
      pairs: true,
      backups: true,
      sync: true,
      auth: ServerAuth(accounts, accounts, admin: accounts, pairInterval: 1),
      requests: requests,
      syncStore: sync,
      appBackups: AppBackupOptions(appBackups, mode: AppBackupsMode.open),
      saveStore: saves,
      events: EventOptions(store: events),
      secret: Uint8List.fromList(List<int>.filled(32, 3)),
      peers: const PeersOptions(),
      activity: activity,
      messages: messages,
      telemetry: telemetry,
      offline: OfflineOptions(store: offline),
      groups: groups,
    );
    Future<void> stop() async {
      await running.stop();
      accounts.close();
      requests.close();
      sync.close();
      events.close();
      activity.close();
      messages.close();
      telemetry.close();
      offline.close();
      groups.close();
    }

    addTearDown(stop);
    return (running, stop);
  }

  /// A device paired with [running]: its token, and its key.
  Future<(Client, String token, SigningKey)> pair(Running running) async {
    final key = await SigningKey.fromSeed(List<int>.generate(32, (i) => i + 1));
    final client = clientOf(running);
    final pairing = await client.pair('Test console', _scopes, key: key);
    await running.server.approvePairing(
      running.server.pairings().single.id,
      'mila',
    );
    await Future<void>.delayed(const Duration(milliseconds: 1100));
    final token = (await client.pollPairing(pairing))!;
    return (client, token.token, key);
  }

  test('a server started again knows its devices and what they sent', () async {
    final (first, stop) = await launch();
    final (client, token, key) = await pair(first);
    final sent = await client.sendMessage(
      'Is it coming?',
      clientId: 'client-0000000001',
    );
    final asked = await client.requestTitle('0100EE1200010000');
    final syncer = client.syncer(_agreed());
    await syncer.pull('wishes');
    await syncer.push('wishes', [
      const SyncItem(
        key: 'switch/0100AB1200010000',
        value: {'platform': 'switch', 'title_id': '0100AB1200010000'},
        updated: '2026-12-04T11:00:00.000Z',
      ),
    ]);
    const homebrew = 'org.example.frostline';
    final saveKey = await SaveKey.fromBytes(List<int>.filled(32, 7));
    final sealed = await encryptBackup(
      saveKey,
      utf8.encode('level 3'),
      await newHeader(saveKey, secureEntropy, homebrew: homebrew),
      homebrew: homebrew,
    );
    await client.handshake(); // what the scopes it was given open
    final backup = await client.sendAppBackup(homebrew, sealed);
    final since = (await client.changes()).since;
    final archive = Uint8List.fromList([
      0x50, 0x4b, 0x03, 0x04, //
      ...List<int>.filled(60, 9),
    ]);
    final save = await client.saveUpload('0100AB1200010000', archive);
    final upload = await client.uploadStart('0100AB1200010000', archive);
    await client.uploadChunk(upload.upload, 0, archive.sublist(0, 20));
    await stop();

    final (second, _) = await launch();
    final again = clientOf(second)..setToken(token, key);
    // The upload goes on, and the stream says what came before the restart
    expect((await again.uploadState(upload.upload)).offset, 20);
    final done = await again.uploadChunk(
      upload.upload,
      20,
      archive.sublist(20),
    );
    expect(
      (await again.saves()).saves.map((s) => s.saveId),
      unorderedEquals([save.saveId, done!.saveId]),
    );
    final stream = again.events(EventsOptions(since: since));
    final came = await stream.events
        .where((e) => e.event == 'save')
        .take(2)
        .toList();
    await stream.close();
    expect(
      [for (final e in came) e.data['save_id']],
      [save.saveId, done.saveId],
    );
    final messages = await again.allMessages();
    expect(messages.map((m) => (m.id, m.body)), [(sent.id, 'Is it coming?')]);
    final activity = await again.allAccountActivity();
    expect(activity.map((a) => a.kind), [
      'save', 'save', 'request', 'signed_in', //
    ]);
    expect((await again.requests()).requests.single.id, asked.id);
    // With the state it kept: another generation would turn its sync off
    expect((await again.syncer(syncer.state).info()).generation, isNotEmpty);
    final wishes = await again.syncer(_agreed()).pull('wishes');
    expect(wishes.items.single.key, 'switch/0100AB1200010000');
    final [kept] = await again.allAppBackups();
    expect(kept.backupId, backup.backupId);
    final opened = await again.openAppBackup(homebrew, kept, saveKey);
    expect(utf8.decode(opened), 'level 3');
  });

  test('an account deleted takes what is in every file', () async {
    final (running, _) = await launch();
    final accounts = running.auth!.accounts as SqliteAccounts;
    accounts.createUser(const AccountInfo('lea', ['library']));
    // Approved, and not collected yet
    final client = clientOf(running);
    final key = await SigningKey.fromSeed(List<int>.filled(32, 9));
    final pairing = await client.pair('Test console', ['library'], key: key);
    await running.server.approvePairing(
      running.server.pairings().single.id,
      'lea',
    );
    expect(accounts.list(), hasLength(1));
    await running.server.deleteAccount('lea');
    expect(accounts.account('lea'), isNull);
    expect(accounts.list(), isEmpty);
    await Future<void>.delayed(const Duration(milliseconds: 1100));
    await expectLater(
      client.pollPairing(pairing),
      throwsA(isA<LanternException>()),
      reason: 'refused, not given a token that is dead',
    );
  });

  final python = Platform.environment['LANTERN_PYTHON'];
  test(
    'the conformance suite passes over the files',
    () async {
      final (running, _) = await launch();
      final (_, token, key) = await pair(running);
      final keyFile = File('${folder.path}/device.key')
        ..writeAsStringSync(key.seedBase64);
      final done = await Process.run(python!, [
        '../../spec/conformance/run.py',
        running.url,
        '--admin-writes',
        '--token',
        token,
        '--key',
        keyFile.path,
      ]);
      final out = '${done.stdout}';
      expect(done.exitCode, 0, reason: '$out${done.stderr}');
      expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
      for (final id in [
        'account.activity',
        'account.sign-out',
        'messages.list',
        'messages.write',
        'messages.admin',
        'messages.parts',
        'messages.quiet',
        'messages.image',
        'messages.answer',
        'messages.views',
        'telemetry.limits',
        'telemetry.list',
        'telemetry.refused',
        'telemetry.cycle',
        'telemetry.stop',
        'telemetry.uses',
        'telemetry.history',
        'telemetry.end',
        'offline.handshake',
        'offline.permit',
        'offline.files',
        'offline.withdrawn',
        'offline.card',
        'groups.bound',
        'groups.cycle',
        'groups.refused',
        'groups.erase',
        'account.view',
        'account.devices',
        'admin.devices',
        'admin.invitations',
        'admin.users',
        'admin.users-delete',
        'admin.users-write',
        'app-backups.cycle',
        'app-backups.erase',
        'app-backups.kept',
        'app-backups.list',
        'app-backups.parts',
        'requests.create',
        'requests.delete',
        'requests.list',
        'events.long-poll',
        'events.resume',
        'events.stream',
        'saves.heads',
        'saves.lineage',
        'saves.list',
        'saves.read',
        'saves.single',
        'saves.upload',
        'saves.upload-digest',
        'sync.generation',
        'sync.if-match',
        'sync.installed',
        'sync.overview',
        'sync.write',
      ]) {
        expect(
          out,
          matches(RegExp('PASS\\s+§ \\S+\\s+${RegExp.escape(id)}\\s')),
        );
      }
    },
    skip: python == null ? 'LANTERN_PYTHON is not set' : null,
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
