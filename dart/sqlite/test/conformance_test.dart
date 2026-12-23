// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The demo server with its activity, messages and telemetry in files: the specification's
// conformance suite passes, and what a device did and wrote is there for the
// server that is started again.
//
// The suite needs a Python with `jsonschema` and `referencing`
// (spec/tools/requirements.txt): LANTERN_PYTHON names it, and its test is
// skipped without it.

import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';
import 'package:test/test.dart';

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
];

void main() {
  late Directory folder;
  setUp(() => folder = Directory.systemTemp.createTempSync('lantern-store'));
  tearDown(() => folder.deleteSync(recursive: true));

  /// A server over the files, and a device paired with it, key in hand.
  Future<(Running, Client, String token, SigningKey)> open() async {
    final activity = SqliteActivity.open('${folder.path}/activity');
    final messages = SqliteMessages.open('${folder.path}/messages');
    final telemetry = SqliteTelemetry.open('${folder.path}/telemetry');
    final running = await start(
      pairs: true,
      backups: true,
      sync: true,
      events: const EventOptions(),
      peers: const PeersOptions(),
      activity: activity,
      messages: messages,
      telemetry: telemetry,
    );
    addTearDown(() async {
      await running.stop();
      activity.close();
      messages.close();
      telemetry.close();
    });
    final key = await SigningKey.fromSeed(List<int>.generate(32, (i) => i + 1));
    final client = clientOf(running);
    final pairing = await client.pair('Test console', _scopes, key: key);
    await running.server.approvePairing(
      running.server.pairings().single.id,
      'mila',
    );
    await Future<void>.delayed(const Duration(milliseconds: 1100));
    final token = (await client.pollPairing(pairing))!;
    return (running, client, token.token, key);
  }

  test('a server started again has what the devices did and wrote', () async {
    final (first, client, _, _) = await open();
    final sent = await client.sendMessage(
      'Is it coming?',
      clientId: 'client-0000000001',
    );
    await first.stop();

    final (_, again, _, _) = await open();
    final messages = await again.allMessages();
    expect(messages.map((m) => (m.id, m.body)), [(sent.id, 'Is it coming?')]);
    final activity = await again.allAccountActivity();
    expect(activity.map((a) => a.kind), ['signed_in', 'signed_in']);
  });

  final python = Platform.environment['LANTERN_PYTHON'];
  test(
    'the conformance suite passes over the files',
    () async {
      final (running, _, token, key) = await open();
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
