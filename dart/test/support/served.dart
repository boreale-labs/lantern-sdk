// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The Dart server the tests start in their own process, over the demo
// library, and a raw HTTP call to it (no client: what the server says, as it
// says it).

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';

import '../../example/_demo_library.dart';
import '../../example/_demo_line.dart';

/// A running server and what it was made with.
final class Running {
  /// The server.
  final LanternServer server;

  /// The listener.
  final HttpServer http;

  /// The accounts it knows, when it pairs.
  final MemoryAccounts accounts;

  /// The tokens it gave, when it pairs.
  final MemoryTokens tokens;

  /// The options it was made with.
  final ServerAuth? auth;

  Running(this.server, this.http, this.accounts, this.tokens, this.auth);

  /// Its address, as a client takes it.
  String get url => 'http://127.0.0.1:${http.port}/';

  /// Stops it.
  Future<void> stop() => http.close(force: true);
}

/// Starts the demo library: private or public, paired by [auth], or served to
/// everyone without it. [clock] is the server's. Accounts and tokens kept
/// elsewhere than in memory come in [auth], which [tune] is then given too.
Future<Running> start({
  bool pairs = false,
  bool public = false,
  bool bearerOnly = true,
  int? tokenLifetime,
  int Function()? clock,
  int pageLimit = 500,
  List<String> corsOrigins = const [demoOrigin],
  void Function(ServerAuth)? tune,
  ErrorHook? onError,
  LanternLibrary? library,
  bool backups = false,
  SaveStore? saveStore,
  SaveLimits saveLimits = const SaveLimits(),
  bool encrypted = true,
  AppBackupOptions? appBackups,
  EventOptions? events,
  Uint8List? secret,
  // A cursor says when it was made, to a sixtieth of its lifetime: a page the
  // conformance suite reads twice would differ, and its ETag, when that time
  // passes in between. One that lasts for ever says nothing.
  int cursorLifetime = 1 << 40,
  bool sync = false,
  ServerAuth? auth,
  RequestStore? requests,
  SyncStore? syncStore,
  PeersOptions? peers,
  Pacer? pace,
  ServerMaintenance? maintenance,
  FileLine? queue,
  OfflineOptions? offline,
  ServerAbout? about,
  ActivityStore? activity,
  GroupStore? groups,
  bool groupsNew = true,
  int activityDays = 30,
  MessageStore? messages,
  MessageLimits messageLimits = const MessageLimits(),
  MessageParts messageParts = const MessageParts(),
  TelemetryStore? telemetry,
  TelemetrySettings telemetrySettings = const TelemetrySettings(
    uses: telemetryUses,
  ),
  Map<String, Map<String, String>> rankingTitles = const {},
}) async {
  final accounts = MemoryAccounts()
    ..insert(
      AccountInfo('mila', [
        'library',
        'cheats.write',
        if (backups) ...[
          'saves',
          'requests',
          'admin',
          'sync.read',
          'sync.write',
          'account',
          'messages',
          'app_backups',
          'groups',
        ],
      ]),
    );
  final tokens = MemoryTokens();
  if (!pairs) {
    auth = null;
  } else {
    auth ??= ServerAuth(
      accounts,
      tokens,
      public: public,
      bearerOnly: bearerOnly,
      tokenLifetime: tokenLifetime,
      pairInterval: 1,
    );
    if (backups) {
      auth.admin ??= accounts;
    }
    tune?.call(auth);
  }
  final server = LanternServer(
    library ?? await demoLibrary(clock: clock),
    ServerOptions(
      uid: demoUid,
      name: 'Demo shelf',
      base: demoBase,
      corsOrigins: corsOrigins,
      auth: auth,
      saves: backups && pairs
          ? SaveOptions(
              saveStore ?? MemorySaves(),
              limits: saveLimits,
              encrypted: encrypted,
            )
          : null,
      appBackups:
          appBackups ??
          (backups && pairs
              ? AppBackupOptions(MemoryAppBackups(), mode: AppBackupsMode.open)
              : null),
      about: about ?? demoAbout(),
      activity: activity ?? (backups && pairs ? MemoryActivity() : null),
      activityDays: activityDays,
      messages: messages ?? (backups && pairs ? MemoryMessages() : null),
      messageLimits: messageLimits,
      messageParts: messageParts,
      telemetry: telemetry ?? (backups && pairs ? MemoryTelemetry() : null),
      telemetrySettings: backups && pairs
          ? telemetrySettings
          : const TelemetrySettings(),
      rankingTitles: rankingTitles,
      requests: backups && pairs ? requests ?? MemoryRequests() : null,
      sync: sync && backups && pairs
          ? syncStore ??
                MemorySyncStore(
                  clock: clock == null ? null : () => clock() * 1000,
                )
          : null,
      groups: backups && pairs ? groups ?? MemoryGroups() : null,
      groupsNew: groupsNew,
      events: events,
      secret: secret,
      cursorLifetime: cursorLifetime,
      peers: peers,
      pace: pace,
      maintenance: maintenance,
      queue: queue,
      offline: offline,
      clock: clock,
      pageLimit: pageLimit,
      onError: onError,
    ),
  );
  if (queue is DemoLine) {
    queue.tell = server.turnCame;
  }
  final http = await serve(server);
  return Running(server, http, accounts, tokens, auth);
}

/// What a raw call got.
final class Raw {
  /// The status.
  final int status;

  /// The headers, names in lower case.
  final Map<String, String> headers;

  /// The body.
  final Uint8List body;

  Raw(this.status, this.headers, this.body);

  /// The body as text.
  String get text => utf8.decode(body);

  /// The body as a JSON object.
  Map<String, Object?> get json =>
      (jsonDecode(text) as Map<Object?, Object?>).cast<String, Object?>();
}

/// A call to [url] + [path], with nothing the client would add.
Future<Raw> raw(
  Running running,
  String method,
  String path, {
  Map<String, String> headers = const {},
  Object? json,
  List<int>? body,
  bool gzipOk = false,
}) async {
  final client = HttpClient()..autoUncompress = false;
  try {
    final request = await client.openUrl(
      method,
      Uri.parse('${running.url.substring(0, running.url.length - 1)}$path'),
    );
    request.headers.removeAll('accept-encoding');
    headers.forEach(request.headers.set);
    final bytes = json != null ? utf8.encode(jsonEncode(json)) : body;
    if (json != null && !headers.containsKey('Content-Type')) {
      request.headers.set('Content-Type', 'application/json');
    }
    if (bytes != null) {
      request.headers.contentLength = bytes.length;
      request.add(bytes);
    }
    final response = await request.close();
    final out = BytesBuilder();
    await for (final chunk in response) {
      out.add(chunk);
    }
    final got = <String, String>{};
    response.headers.forEach((name, values) => got[name] = values.join(', '));
    return Raw(response.statusCode, got, out.takeBytes());
  } finally {
    client.close(force: true);
  }
}

/// A client of [running], over a transport that takes plain HTTP on loopback.
Client clientOf(Running running, {String platform = 'switch'}) => Client(
  running.url,
  IoTransport(),
  ClientOptions(platform: platform, userAgent: 'ServerTest/1.0'),
);

/// The seed of the grant key of a server whose mirror [grantedBlobs] is.
final Uint8List grantSeed = Uint8List.fromList(List.filled(32, 9));

/// A mirror that asks for a grant (SPEC.md § 19.7) of the server [grantSeed]
/// signs for: the files of [library] at `/blobs/sha256/{hex}`. Gives where they
/// are.
Future<(HttpServer, String)> grantedBlobs(LanternLibrary library) async {
  final key = toBase64((await SigningKey.fromSeed(grantSeed)).publicKey);
  final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  Future<void> answer(HttpRequest request) async {
    final sha = request.uri.pathSegments.last;
    final reply = request.response;
    final grant = await verifyGrant(request.headers.value(grantHeader) ?? '', {
      demoUid: key,
    }, DateTime.now().millisecondsSinceEpoch ~/ 1000);
    if (grant == null || grant.sha256 != sha) {
      reply
        ..statusCode = 403
        ..headers.set('Content-Type', 'application/problem+json')
        ..write(
          '{"schema":1,"status":403,"code":"forbidden",'
          '"title":"This file needs a grant"}',
        );
      return reply.close();
    }
    for (final app in await library.apps()) {
      if (app.sha256 == sha) {
        final file = await library.file(app.file.split('/').last);
        reply.headers.set('Repr-Digest', formatDigest(sha)!);
        reply.contentLength = file.size;
        await reply.addStream(file.open(0, file.size));
        return reply.close();
      }
    }
    reply.statusCode = 404;
    return reply.close();
  }

  http.listen((request) => answer(request).onError((_, _) {}));
  return (http, 'http://127.0.0.1:${http.port}/blobs/sha256');
}
