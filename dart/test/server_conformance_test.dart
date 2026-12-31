// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The specification's conformance suite (spec/conformance/run.py) against the
// demo server over loopback, twice: as a library served to everyone, and as a
// private one that pairs, with the token and the key of a device the test
// pairs and approves (SPEC.md § 5). The whole of it passes, nothing the server
// offers is skipped, and the levels reached are [levels].
//
// It needs a Python with `jsonschema` and `referencing`
// (spec/tools/requirements.txt): LANTERN_PYTHON names it, and the test is
// skipped without it.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import '../example/_demo_line.dart';
import 'support/console_peer.dart';
import 'support/served.dart';

/// The conformance levels the demo server reaches (SPEC.md § 17), to a caller
/// with a token: tools/site_data.py reads them from here for the site.
const String levels =
    'Lantern Core +titles +homebrew +saves +cheats +requests +account +messages +admin +events +peers +sync +encrypted_saves +app_backups +telemetry +deltas +offline +groups';

/// The levels reached without a token.
const String anonymousLevels =
    'Lantern Core +titles +homebrew +cheats +peers +deltas';

/// The checks of what the server offers: each must pass, not be skipped.
const List<String> required = [
  'handshake.well-known',
  'handshake.v1',
  'handshake.platforms',
  'auth.unknown-token',
  'apps.list',
  'files.range',
  'files.pace',
  'cors.preflight',
  'changes.token',
  'changes.bad-token',
  'titles.known',
  'titles.unknown',
  'titles.bulk',
  'titles.bulk-limit',
  'titles.images',
  'titles.changes',
  'titles.bad-token',
  'homebrew.entries',
  'homebrew.pages',
  'homebrew.filters',
  'homebrew.packages',
  'homebrew.manifests',
  'homebrew.updates',
  'homebrew.updates-platform',
  'homebrew.unknown',
  'cheats.sets',
  'cheats.text',
  'cheats.unknown',
  'schema.refused.homebrew',
  'compression.json',
  'compression.etag',
  'peers.handshake',
  'peers.grant',
  'peers.sources',
  'peers.sources-fetch',
  'deltas.index',
  'deltas.cut',
  'deltas.route',
  'deltas.update',
  'cache.immutable',
  'events.stream',
  'events.bad-token',
  'events.limit',
  'queue.look',
  'queue.file',
  'queue.leave',
  'queue.older',
  'queue.cleanup',
];

/// The checks that pass only with a token that may write cheat sets.
const List<String> requiredWithWrite = [
  'cheats.write-cycle',
  'saves.limits',
  'saves.list',
  'saves.no-platform',
  'saves.upload',
  'saves.read',
  'saves.upload-digest',
  'saves.upload-too-large',
  'saves.single',
  'saves.cleanup',
  'saves.lineage',
  'saves.heads',
  'e2e.upload',
  'requests.list',
  'requests.create',
  'requests.delete',
  'admin.refused',
  'admin.users',
  'admin.pairings',
  'admin.rating-cap',
  'admin.refuse',
  'admin.devices',
  'admin.invitations',
  'admin.requests',
  'admin.users-write',
  'admin.users-delete',
  'invitations.rate-limit',
  'schema.refused.saves',
  'schema.refused.requests',
  'events.resume',
  'events.heartbeat',
  'events.revoked',
  'events.long-poll',
  'events.rating-cap',
  'sync.overview',
  'sync.write',
  'sync.future',
  'sync.if-match',
  'sync.generation',
  'sync.installed',
  'sync.malformed',
  'sync.limits',
  'account.view',
  'account.devices',
  'account.activity',
  'account.own',
  'account.sign-out',
  'messages.limits',
  'messages.list',
  'messages.write',
  'messages.refused',
  'messages.rate-limit',
  'messages.admin',
  'messages.parts',
  'messages.quiet',
  'messages.image',
  'messages.answer',
  'messages.views',
  'messages.event',
  'app-backups.limits',
  'app-backups.list',
  'app-backups.refused',
  'app-backups.cycle',
  'app-backups.parts',
  'app-backups.erase',
  'telemetry.limits',
  'telemetry.list',
  'telemetry.refused',
  'telemetry.cycle',
  'telemetry.stop',
  'telemetry.uses',
  'telemetry.history',
  'telemetry.transfers',
  'telemetry.end',
  'groups.bound',
  'groups.cycle',
  'groups.refused',
  'groups.erase',
];

/// The checks of the permits, and of a console that gives on them.
const List<String> offline = [
  'offline.handshake',
  'offline.permit',
  'offline.files',
  'offline.withdrawn',
  'offline.card',
  'offline.holder',
  'offline.restart',
  'offline.restart-withdrawn',
  'offline.restart-card',
  'features.offline',
  'peer.refused',
  'peer.serves',
  'peer.rate',
  'peer.discovery',
];

/// The checks of LAN discovery, when the suite is given the responders.
const List<String> discovery = [
  'discovery.reply',
  'discovery.rate',
  'discovery.dns-sd',
];

/// The check that passes only for a caller who may not.
const List<String> requiredWithoutWrite = ['cheats.write'];

String? get _python => Platform.environment['LANTERN_PYTHON'];

Future<String> _suite(List<String> arguments) async {
  final done = await Process.run(_python!, [
    '../spec/conformance/run.py',
    ...arguments,
  ]);
  final out = '${done.stdout}';
  expect(done.exitCode, 0, reason: '$out${done.stderr}');
  return out;
}

void _check(
  String out, {
  required String reached,
  List<String> extra = const [],
}) {
  expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
  expect(
    out,
    contains('Levels reached (SPEC.md § 17, draft 0.12): $reached\n'),
  );
  final lines = out.split('\n');
  for (final id in [...required, ...extra]) {
    final form = RegExp('^\\w+\\s+§ \\S+\\s+${RegExp.escape(id)}\\s');
    final found = lines.where(form.hasMatch).toList();
    // A check the suite runs more than once passes each time
    for (final line in found) {
      expect(line, startsWith('PASS'), reason: id);
    }
  }
}

/// The options of the family `peers`, with a mirror of [library] named in each
/// grant (SPEC.md § 19.7).
Future<PeersOptions> _mirrored(LanternLibrary library) async {
  final (http, blobs) = await grantedBlobs(library);
  addTearDown(() => http.close(force: true));
  return PeersOptions(
    seed: grantSeed,
    sources: (q) => spread([GrantSource(url: '$blobs/${q.sha256}')], q),
  );
}

/// Told without `on` to a caller who has no account.
Pace _limited(PaceQuery _) =>
    const Pace.limited(on: PaceOn.account, endsIn: Duration(hours: 1));

void main() {
  // L-19.7-1 L-22.4-1
  test(
    'the suite passes over fixed chunks',
    () async {
      final library = await demoLibrary(fixedChunks: true);
      final running = await start(
        library: library,
        events: const EventOptions(),
        peers: await _mirrored(library),
        pace: _limited,
      );
      addTearDown(running.stop);
      final out = await _suite([
        running.url,
        '--origin',
        demoOrigin,
        '--fetch-mirrors',
      ]);
      _check(out, reached: anonymousLevels);
      expect(out, matches(RegExp(r'PASS\s+§ \S+\s+peers\.sources-fetch\s')));
      expect(out, matches(RegExp(r'PASS\s+§ \S+\s+deltas\.cut\s')));
    },
    skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    'the suite passes over the demo library, served to everyone',
    () async {
      final library = await demoLibrary();
      final running = await start(
        library: library,
        events: const EventOptions(),
        peers: await _mirrored(library),
        pace: _limited,
        queue: DemoLine(1000),
      );
      addTearDown(running.stop);
      // LAN discovery: the UDP responder and the DNS-SD advertiser, answering
      // on loopback ports the test chooses (no group is joined)
      final responder = await DiscoveryResponder.start(
        uid: running.server.uid,
        name: running.server.name,
        base: running.server.base,
        httpsPort: running.http.port,
        port: 0,
        host: InternetAddress.loopbackIPv4,
      );
      addTearDown(responder.stop);
      final probe = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      final mdns = probe.port;
      probe.close();
      final advertiser = await DnssdAdvertiser.start(
        name: running.server.name,
        port: running.http.port,
        txt: {'uid': running.server.uid, 'path': running.server.base, 'v': '1'},
        addresses: const ['127.0.0.1'],
        multicast: false,
        mdnsPort: mdns,
        host: InternetAddress.loopbackIPv4,
        ipVersion: IpVersion.v4,
      );
      addTearDown(advertiser.stop);
      final out = await _suite([
        running.url,
        '--origin',
        demoOrigin,
        '--fetch-mirrors',
        '--discover',
        '127.0.0.1',
        '--discover-port',
        '${responder.port}',
        '--dns-sd',
        '127.0.0.1:$mdns',
      ]);
      _check(
        out,
        reached: anonymousLevels,
        extra: [...requiredWithoutWrite, ...discovery],
      );
    },
    skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    'the suite passes over a private library, with a paired device\'s token and key',
    () async {
      final library = await demoLibrary();
      final running = await start(
        library: library,
        pairs: true,
        backups: true,
        events: const EventOptions(),
        sync: true,
        peers: await _mirrored(library),
        pace: _limited,
        queue: DemoLine(1000),
        offline: OfflineOptions(
          store: MemoryOffline(),
          settings: const OfflineSettings(peers: true),
        ),
      );
      addTearDown(running.stop);
      final key = await SigningKey.fromSeed(
        List<int>.generate(32, (i) => 7 * i + 1),
      );
      final console = clientOf(running);
      final pairing = await console.pair('Conformance console', [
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
      ], key: key);
      await running.server.approvePairing(
        running.server.pairings().single.id,
        'mila',
      );
      await Future<void>.delayed(const Duration(milliseconds: 1100));
      final token = (await console.pollPairing(pairing))!;
      // A console that shares the same files, and asks what was withdrawn
      final grants = await SigningKey.fromSeed(grantSeed);
      final peer = await ConsolePeer.of(library, grants);
      String? kept; // the file it keeps: nothing else goes through a restart
      Future<Holder> open(Future<WithdrawnAnswer> Function() ask) =>
          Holder.open(
            HolderOptions(
              uid: demoUid,
              key: grants.publicKey,
              ask: ask,
              kept: kept == null
                  ? null
                  : HolderState.fromJson(jsonDecode(kept!)),
              save: (state) => kept = jsonEncode(state.toJson()),
            ),
          );
      await console.handshake(); // now that it is paired
      final first = await open(console.askWithdrawn);
      first.card = await console.shareCard(consoleUid, 'ab' * 32);
      expect(await first.follow(), isTrue);
      peer.holder = first;
      final shared = await peer.listen();
      addTearDown(() => shared.close(force: true));
      final restarts = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => restarts.close(force: true));
      restarts.listen((request) async {
        final again = await open(
          request.uri.path == '/up'
              ? console.askWithdrawn
              : () async => const WithdrawnAnswer(),
        );
        await again.follow();
        peer.holder = again;
        request.response.statusCode = HttpStatus.noContent;
        await request.response.close();
      });
      final announced = await ConsolePeer.announce(shared.port);
      addTearDown(announced.close);
      final responder = await DiscoveryResponder.start(
        uid: running.server.uid,
        name: running.server.name,
        base: running.server.base,
        httpsPort: running.http.port,
        port: 0,
        host: InternetAddress.loopbackIPv4,
      );
      addTearDown(responder.stop);
      final folder = await Directory.systemTemp.createTemp('lantern-key');
      addTearDown(() => folder.delete(recursive: true));
      final keyFile = File('${folder.path}/device.key')
        ..writeAsStringSync(key.seedBase64);
      final out = await _suite([
        running.url,
        '--origin',
        demoOrigin,
        '--fetch-mirrors',
        '--admin-writes',
        '--token',
        token.token,
        '--key',
        keyFile.path,
        '--peer',
        'http://127.0.0.1:${shared.port}$demoBase',
        '--peer-offline',
        '--peer-restart',
        'http://127.0.0.1:${restarts.port}',
        '--discover',
        '127.0.0.1',
        '--discover-port',
        '${responder.port}',
        '--peer-discover-port',
        '${announced.port}',
      ]);
      _check(out, reached: levels, extra: requiredWithWrite);
      for (final id in offline) {
        expect(
          out,
          matches(RegExp('PASS\\s+§ \\S+\\s+${RegExp.escape(id)}\\s')),
          reason: id,
        );
      }
      expect(utf8.decode(utf8.encode(out)), isNot(contains('FAIL')));
    },
    skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
    timeout: const Timeout(Duration(minutes: 3)),
  );

  // L-4.4-1 to L-4.4-12: closed to its owner too
  for (final pairs in const [false, true]) {
    test(
      'the suite passes in maintenance, with a token: $pairs',
      () async {
        final running = await start(
          pairs: pairs,
          backups: true,
          events: const EventOptions(),
          peers: const PeersOptions(),
        );
        addTearDown(running.stop);
        const token = 'fictional-token-of-mila-0123456789abcdef';
        running.tokens.insert(
          tokenHash(token),
          TokenRecord(
            id: 'd_1',
            account: 'mila',
            device: 'console',
            scopes: const ['library', 'saves', 'requests', 'admin'],
            created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
          ),
        );
        running.server.maintenance.plan(
          PlannedMaintenance(
            end: DateTime.now().add(const Duration(hours: 1)),
            text: 'The shelf moves to a larger disk.',
            admin: false,
          ),
        );
        addTearDown(running.server.maintenance.stop);
        final out = await _suite([
          running.url,
          '--origin',
          demoOrigin,
          if (pairs) ...['--token', token],
        ]);
        expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
        expect(out, matches(RegExp(r'PASS\s+§ \S+\s+maintenance\.said\s')));
        expect(out, matches(RegExp(r'PASS\s+§ \S+\s+maintenance\.closed\s')));
      },
      skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
      timeout: const Timeout(Duration(minutes: 3)),
    );
  }

  // L-9.5-1, L-9.5-22
  for (final (mode, check) in const [
    (AppBackupsMode.closed, 'app-backups.closed'),
    (AppBackupsMode.off, null),
  ]) {
    test(
      "the suite passes with the apps' own backups ${mode.name}",
      () async {
        final running = await start(
          pairs: true,
          backups: true,
          appBackups: AppBackupOptions(MemoryAppBackups(), mode: mode),
        );
        addTearDown(running.stop);
        const token = 'fictional-token-of-mila-0123456789abcdef';
        running.tokens.insert(
          tokenHash(token),
          TokenRecord(
            id: 'd_1',
            account: 'mila',
            device: 'console',
            scopes: const ['library', 'app_backups'],
            created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
          ),
        );
        final out = await _suite([running.url, '--token', token]);
        expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
        final passed = [
          for (final m in RegExp(
            r'PASS\s+§ \S+\s+(app-backups\.\S+)',
          ).allMatches(out))
            m[1],
        ];
        expect(passed, check == null ? isEmpty : contains(check));
        expect(
          out.contains('not +app_backups: not offered to this caller'),
          check == null,
          reason: out,
        );
      },
      skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
      timeout: const Timeout(Duration(minutes: 3)),
    );
  }

  // L-5.10-5, L-5.10-23, L-5.10-36, L-5.10-43
  for (final uses in const [
    ['view', 'history'],
    ['statistics'],
    <String>[],
  ]) {
    test(
      'the suite passes with the uses $uses of telemetry, over an entry of view',
      () async {
        TelemetrySettings settings(List<String> uses) =>
            TelemetrySettings(uses: uses, historyDays: null, size: 1 << 16);
        final running = await start(
          pairs: true,
          backups: true,
          telemetrySettings: settings(['view']),
        );
        addTearDown(running.stop);
        const token = 'fictional-token-of-mira-0123456789abcdef';
        const scopes = ['library', 'account'];
        running.accounts.insert(const AccountInfo('mira', scopes));
        running.tokens.insert(
          tokenHash(token),
          TokenRecord(
            id: 'd_1',
            account: 'mira',
            device: 'console',
            scopes: scopes,
            created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
          ),
        );
        final sent = await raw(
          running,
          'PUT',
          '$demoBase/v1/telemetry/k7Xc2Rj9TqLw4VbZs81NfA/'
              'org.example.exampleshelf',
          headers: {
            'Authorization': 'Bearer $token',
            'Lantern-Platform': 'switch',
          },
          json: {
            'schema': 1,
            'consent': 'Zk3vQ0s1T9bXhR7mWc2LpA',
            'uses': ['view'],
            'app': {'name': 'ExampleShelf', 'version': '2.7.0'},
            'system': {'model': 'switch-oled', 'version': '23.0.1'},
          },
        );
        expect(sent.status, 201, reason: sent.text);
        await running.server.telemetry!.setSettings(settings(uses));
        final out = await _suite([running.url, '--token', token]);
        expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
        bool passed(String id) =>
            RegExp('PASS\\s+§ \\S+\\s+${RegExp.escape(id)}\\s').hasMatch(out);
        expect(passed('telemetry.list'), isTrue, reason: out);
        expect(passed('telemetry.cycle'), uses.isNotEmpty, reason: out);
        expect(
          out.contains('1 entries, 1 without a use in effect'),
          !uses.contains('view'),
          reason: out,
        );
      },
      skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
      timeout: const Timeout(Duration(minutes: 3)),
    );
  }

  // L-4.2-19, L-5.2-19, L-5.10-65, L-5.10-66, L-5.10-68, L-5.10-73, L-5.10-74:
  // the suite sends `agreed` by itself in its pairings when the server requires
  test(
    'the suite passes a server that requires',
    () async {
      final running = await start(
        pairs: true,
        backups: true,
        telemetrySettings: const TelemetrySettings(
          uses: ['view', 'statistics', 'history'],
          required: ['system', 'view', 'history'],
          proposed: ['play', 'statistics'],
        ),
      );
      addTearDown(running.stop);
      const token = 'fictional-token-of-mira-0123456789abcdef';
      const scopes = ['library', 'account'];
      running.accounts.insert(const AccountInfo('mira', scopes));
      running.tokens.insert(
        tokenHash(token),
        TokenRecord(
          id: 'd_1',
          account: 'mira',
          device: 'console',
          scopes: scopes,
          created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
        ),
      );
      final out = await _suite([running.url, '--token', token]);
      expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
      for (final id in [
        'handshake.asks',
        'pairing.state',
        'pairing.agreement',
      ]) {
        expect(
          RegExp('PASS\\s+§ \\S+\\s+${RegExp.escape(id)}\\s').hasMatch(out),
          isTrue,
          reason: '$id\n$out',
        );
      }
    },
    skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
    timeout: const Timeout(Duration(minutes: 3)),
  );

  // L-5.10-44, L-5.10-46, L-5.10-48, L-5.10-49, L-5.10-55, L-6.5-3
  for (final accounts in const [1, 2]) {
    test(
      'the suite passes with rankings from $accounts account(s)',
      () async {
        final running = await start(
          pairs: true,
          backups: true,
          telemetrySettings: TelemetrySettings(
            uses: const ['view', 'rankings'],
            rankingsAccounts: accounts,
          ),
        );
        addTearDown(running.stop);
        final weeks = rankingPeriod(DateTime.now().toUtc());
        const scopes = ['library', 'account'];
        String token(int n) => 'fictional-token-of-reader$n-0123456789abcdef';
        for (var n = 0; n < accounts; n++) {
          running.accounts.insert(AccountInfo('reader$n', scopes));
          running.tokens.insert(
            tokenHash(token(n)),
            TokenRecord(
              id: 'd_$n',
              account: 'reader$n',
              device: 'console',
              scopes: scopes,
              created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
            ),
          );
          final sent = await raw(
            running,
            'PUT',
            '$demoBase/v1/telemetry/k7Xc2Rj9TqLw4VbZs81NfA/'
                'org.example.exampleshelf',
            headers: {
              'Authorization': 'Bearer ${token(n)}',
              'Lantern-Platform': 'switch',
            },
            json: {
              'schema': 1,
              'consent': 'Zk3vQ0s1T9bXhR7mWc2LpA',
              'uses': ['rankings'],
              'rankings_accounts': accounts,
              'app': {'name': 'ExampleShelf', 'version': '2.7.0'},
              'play': {
                'first_week': weeks.first,
                'last_week': weeks.last,
                'titles': [
                  for (final id in const [
                    '0100CD3400020000',
                    '0100AA7800040000',
                    '0100AB1200010000',
                  ])
                    {
                      'title_id': id,
                      'weeks': {weeks.last: 60},
                    },
                ],
              },
            },
          );
          expect(sent.status, 201, reason: sent.text);
        }
        final out = await _suite([running.url, '--token', token(0)]);
        expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
        for (final id in const [
          'sections.rankings',
          'telemetry.rankings',
          'telemetry.limits',
          'telemetry.refused',
        ]) {
          expect(
            out,
            matches(RegExp('PASS\\s+§ \\S+\\s+${RegExp.escape(id)}\\s')),
          );
        }
      },
      skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
      timeout: const Timeout(Duration(minutes: 3)),
    );
  }
}
