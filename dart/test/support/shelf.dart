// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A server with a few accounts and an administrator, for the tests of the
// account and of the messages (SPEC.md § 5.8, § 5.9).

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../../example/_demo_library.dart';
import 'served.dart';

const String api = '$demoBase/v1';
const String game = '0100AB1200010000';
const String absent = '0500ABCDEF120000';
const List<String> all = [
  'library',
  'saves',
  'requests',
  'account',
  'messages',
];

Map<String, Object?> map(Object? v) =>
    (v! as Map<Object?, Object?>).cast<String, Object?>();
List<Map<String, Object?>> items(Raw r) => [
  for (final i in r.json['items']! as List<Object?>) map(i),
];

/// A server with two accounts, `lea` and `noa`, each with a device, and an
/// administrator, `ada`.
final class Shelf {
  final Running running;
  final Map<String, String> ids = <String, String>{};
  int now = 1800000000;
  int _drawn = 0;

  Shelf._(this.running);

  static Future<Shelf> start({
    ActivityStore? activity,
    int activityDays = 30,
    MessageStore? messages,
    MessageLimits limits = const MessageLimits(),
    EventOptions? events,
    TelemetryStore? telemetry,
    TelemetrySettings telemetrySettings = const TelemetrySettings(
      uses: telemetryUses,
    ),
  }) async {
    late Shelf shelf;
    final running = await _start(
      () => shelf.now,
      activity,
      activityDays,
      messages,
      limits,
      events,
      telemetry,
      telemetrySettings,
    );
    shelf = Shelf._(running);
    addTearDown(running.stop);
    for (final (name, scopes) in [
      ('lea', all),
      ('noa', all),
      ('ada', const ['library', 'admin']),
    ]) {
      running.accounts.insert(AccountInfo(name, scopes, created: shelf.now));
      shelf.pair(name, name, scopes: scopes);
    }
    return shelf;
  }

  static Future<Running> _start(
    int Function() clock,
    ActivityStore? activity,
    int activityDays,
    MessageStore? messages,
    MessageLimits limits,
    EventOptions? events,
    TelemetryStore? telemetry,
    TelemetrySettings telemetrySettings,
  ) {
    var ready = false;
    final started = startServer(
      () => ready ? clock() : 1800000000,
      activity,
      activityDays,
      messages,
      limits,
      events,
      telemetry,
      telemetrySettings,
    );
    return started.whenComplete(() => ready = true);
  }

  LanternServer get server => running.server;

  void pair(
    String user,
    String device, {
    List<String> scopes = all,
    RatingCap? cap,
    ClientApp? app,
  }) {
    running.tokens.insert(
      tokenHash('tok_$device'),
      TokenRecord(
        id: ids[device] = 'd_$device',
        account: user,
        device: device,
        scopes: scopes,
        created: now,
        ratingCap: cap,
        app: app,
      ),
    );
  }

  Future<Raw> call(
    String who,
    String method,
    String path, [
    Object? json,
    Map<String, String> headers = const {},
    List<int>? body,
  ]) => raw(
    running,
    method,
    path.startsWith('/api') ? path : '$api$path',
    headers: {'Authorization': 'Bearer tok_$who', ...headers},
    json: json,
    body: body,
  );

  String cid() => 'client-id-${'${++_drawn}'.padLeft(10, '0')}';

  Future<Raw> write([
    String text = 'Hello',
    Map<String, Object?> more = const {},
    String who = 'lea',
  ]) => call(who, 'POST', '/messages', {
    'schema': 1,
    'client_id': cid(),
    'body': text,
    ...more,
  });

  Future<Raw> answer(String text, Map<String, Object?> more) => call(
    'ada',
    'POST',
    '/admin/messages',
    {'schema': 1, 'client_id': cid(), 'body': text, ...more},
  );
}

Future<Running> startServer(
  int Function() clock,
  ActivityStore? activity,
  int activityDays,
  MessageStore? messages,
  MessageLimits limits,
  EventOptions? events,
  TelemetryStore? telemetry,
  TelemetrySettings telemetrySettings,
) => start(
  pairs: true,
  backups: true,
  clock: clock,
  activity: activity,
  activityDays: activityDays,
  messages: messages,
  messageLimits: limits,
  events: events,
  telemetry: telemetry,
  telemetrySettings: telemetrySettings,
);
