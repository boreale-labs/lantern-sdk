// Serves a small fictional library with the Dart server, for the conformance
// suite and for trying a client.
//
//     dart run example/demo_server.dart --addr 127.0.0.1:8090
//     python3 spec/conformance/run.py http://127.0.0.1:8090/
//
// It speaks plain HTTP on a loopback address only (SPEC.md § 2): TLS is the
// application's, and this demo has none. `--pairing public` (or `private`,
// which asks for a token) also pairs devices (SPEC.md § 5.2) and takes tokens
// bound to a key (§ 5.4), keeps save backups (§ 9), the apps' own ones, which it
// cannot read (§ 9.5), requests (§ 11), what the devices did (§ 5.8), messages (§ 5.9) and the telemetry their users agreed to
// (§ 5.10), keeps the sealed documents one account's devices leave each other
// (§ 28), and offers the administration (§ 5.7). A demo has no sign-in, so it
// approves nothing: an application's own page calls
// `LanternServer.approvePairing`, as the tests do.

import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart' show telemetryUses;
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';

import '_demo_library.dart';
import '_demo_line.dart';

String? _argument(List<String> arguments, String name) {
  final at = arguments.indexOf(name);
  return at >= 0 && at + 1 < arguments.length ? arguments[at + 1] : null;
}

Future<void> main(List<String> arguments) async {
  final addr = _argument(arguments, '--addr') ?? '127.0.0.1:8090';
  final split = splitAddress(addr);
  final host = split?.$1 ?? '';
  final port = split?.$2;
  if (port == null || !(await InternetAddress.lookup(host)).first.isLoopback) {
    stderr.writeln(
      'demo: plain HTTP is for a loopback address only (SPEC.md § 2); '
      '$addr is not one',
    );
    exit(1);
  }
  ServerAuth? auth;
  MemoryAccounts? accounts;
  final mode = _argument(arguments, '--pairing');
  if (mode != null) {
    if (mode != 'public' && mode != 'private') {
      stderr.writeln('demo: --pairing: public or private, not $mode');
      exit(1);
    }
    accounts = MemoryAccounts()
      ..insert(
        const AccountInfo('demo', [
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
        ]),
      );
    auth = ServerAuth(
      accounts,
      MemoryTokens(),
      public: mode == 'public',
      admin: accounts,
    );
  }
  final line = DemoLine(1000);
  final server = LanternServer(
    await demoLibrary(),
    ServerOptions(
      uid: demoUid,
      name: 'Demo shelf',
      base: demoBase,
      softwareName: 'lantern-demo-dart',
      softwareVersion: lanternVersion,
      motd: 'A fictional library, for tests.',
      corsOrigins: const [demoOrigin],
      auth: auth,
      saves: auth == null ? null : SaveOptions(MemorySaves()),
      appBackups: auth == null
          ? null
          : AppBackupOptions(MemoryAppBackups(), mode: AppBackupsMode.open),
      about: demoAbout(),
      activity: auth == null ? null : MemoryActivity(),
      messages: auth == null ? null : MemoryMessages(),
      messageParts: const MessageParts(),
      telemetry: auth == null ? null : MemoryTelemetry(),
      telemetrySettings: auth == null
          ? const TelemetrySettings()
          : const TelemetrySettings(uses: telemetryUses),
      requests: auth == null ? null : MemoryRequests(),
      sync: auth == null ? null : MemorySyncStore(),
      groups: auth == null ? null : MemoryGroups(),
      events: const EventOptions(),
      peers: const PeersOptions(),
      offline: auth == null ? null : OfflineOptions(store: MemoryOffline()),
      queue: line,
    ),
  );
  line.tell = server.turnCame;
  final http = await serve(server, address: host, port: port);
  final shown = host.contains(':') ? '[$host]' : host;
  stderr.writeln('demo: serving on http://$shown:${http.port}$demoBase/v1');
}
