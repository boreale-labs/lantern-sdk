// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What the server adds past the library (SPEC.md § 18 to § 22): the long poll
// and the stream of events, sync, grants and chunk indexes, and the coding of
// answers (br, zstd, gzip), over a real socket.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/server.dart';
import 'package:libcompress/libcompress.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'server_families_test.dart' show list, map, tokenOf;
import 'support/served.dart';

const String api = '$demoBase/v1';
const String wish = 'switch/0100AB1200010000';

Map<String, String> auth(String token) => {'Authorization': 'Bearer $token'};

Future<Running> serving({EventOptions events = const EventOptions()}) => start(
  pairs: true,
  backups: true,
  events: events,
  sync: true,
  peers: const PeersOptions(),
);

/// The lines an event stream says, until [stop] says so.
Future<List<String>> stream(
  Running running,
  String token,
  bool Function(List<String>) stop, {
  String? last,
  Duration within = const Duration(seconds: 10),
}) async {
  final client = HttpClient();
  try {
    final request = await client.getUrl(
      Uri.parse('${running.url}${api.substring(1)}/events'),
    );
    auth(token).forEach(request.headers.set);
    if (last != null) {
      request.headers.set('Last-Event-ID', last);
    }
    final response = await request.close();
    expect(response.statusCode, 200);
    expect(response.headers.contentType?.mimeType, 'text/event-stream');
    final lines = <String>[];
    final done = Completer<void>();
    final subscription = response
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
          lines.add(line);
          if (!done.isCompleted && stop(lines)) {
            done.complete();
          }
        });
    await done.future.timeout(within);
    await subscription.cancel();
    return lines;
  } finally {
    client.close(force: true);
  }
}

/// The events of a journal that another process writes to as well.
final class _Shared implements EventStore {
  final MemoryEvents _events = MemoryEvents();

  @override
  Duration get poll => const Duration(milliseconds: 20);

  @override
  String get epoch => _events.epoch;

  @override
  int get seq => _events.seq;

  @override
  int get floor => _events.floor;

  @override
  HubEvent add(HubEvent Function(int seq) make, {required int keep}) =>
      _events.add(make, keep: keep);

  @override
  List<HubEvent> after(int seq) => _events.after(seq);

  @override
  void forget(String user) => _events.forget(user);
}

void main() {
  group('events', () {
    // [L-18.1-1, L-18.1-4]
    test('an id holds for a server started again over its events', () async {
      final store = MemoryEvents();
      final secret = Uint8List.fromList(List<int>.filled(32, 5));
      final library = await demoLibrary();
      Future<(Running, String)> launch(LanternLibrary library) async {
        final running = await start(
          pairs: true,
          backups: true,
          library: library,
          secret: secret,
          events: EventOptions(store: store),
        );
        addTearDown(running.stop);
        return (
          running,
          tokenOf(running, 'watcher', ['library', 'events', 'saves']),
        );
      }

      Future<Raw> poll(Running running, String token, String since) => raw(
        running,
        'GET',
        '$api/changes?since=${Uri.encodeQueryComponent(since)}&wait=0',
        headers: auth(token),
      );

      final (first, before) = await launch(library);
      final now = await raw(
        first,
        'GET',
        '$api/changes',
        headers: auth(before),
      );
      final since = now.json['since']! as String;
      first.server.emit('save', {'title_id': '0100AB1200010000'});
      first.server.shutdown();
      await first.stop();

      final (second, after) = await launch(library);
      final read = await stream(
        second,
        after,
        (l) => l.contains('event: save') && l.last.isEmpty,
        last: since,
      );
      expect(read, contains('id: $since'), reason: 'ready is where it starts');
      expect(read, isNot(contains('event: shutdown')));
      final missed = await poll(second, after, since);
      final [event] = list(missed.json['events']);
      expect(read, contains('id: ${map(event)['id']}'));
      expect(missed.json['since'], map(event)['id']);
      final rest = await poll(second, after, missed.json['since']! as String);
      expect(rest.json['events'], isEmpty);

      // A library whose own journal began again cannot tell what changed
      final (third, last) = await launch(await demoLibrary());
      expect((await poll(third, last, since)).status, 410);
    });

    // The heartbeat option is the longest silence a client may see, so the
    // line leaves before it, not at it. 20 seconds and not the least of 5, so
    // that a slow machine keeps some seconds of margin. [L-18.1-6]
    test('a heartbeat leaves before its limit', () async {
      final running = await serving(events: const EventOptions(heartbeat: 20));
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events']);
      final silence = Stopwatch()..start();
      await stream(
        running,
        token,
        (l) => l.contains(': heartbeat'),
        within: const Duration(seconds: 40),
      );
      expect(silence.elapsed, lessThan(const Duration(seconds: 20)));
    }, timeout: const Timeout(Duration(seconds: 60)));

    test('an event of another process reaches those that wait', () async {
      final store = _Shared();
      final running = await serving(events: EventOptions(store: store));
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events', 'saves']);
      final now = await raw(
        running,
        'GET',
        '$api/changes',
        headers: auth(token),
      );
      final since = Uri.encodeQueryComponent(now.json['since']! as String);
      final read = stream(running, token, (l) => l.contains('event: save'));
      final poll = raw(
        running,
        'GET',
        '$api/changes?since=$since&wait=30',
        headers: auth(token),
      );
      await Future<void>.delayed(const Duration(milliseconds: 300));
      final watch = Stopwatch()..start();
      store.add(
        (seq) => HubEvent(
          seq: seq,
          id: 'theirs',
          event: 'save',
          data: const {'schema': 1},
          audience: const EventAudience(scope: 'saves'),
        ),
        keep: 10,
      );
      expect(await read, contains('id: theirs'));
      expect(map(list((await poll).json['events']).single)['id'], 'theirs');
      expect(watch.elapsed, lessThan(const Duration(seconds: 5)));
    });

    /// The account `lea`, made with a device, whose token this gives.
    String lea(Running running, String device) {
      const scopes = ['library', 'saves', 'requests', 'messages'];
      running.accounts.insert(const AccountInfo('lea', scopes));
      running.tokens.insert(
        tokenHash('tok_$device'),
        TokenRecord(
          id: 'd_$device',
          account: 'lea',
          device: device,
          scopes: scopes,
          created: 0,
        ),
      );
      return 'tok_$device';
    }

    Future<Raw> poll(Running running, String token, String since, int wait) =>
        raw(
          running,
          'GET',
          '$api/changes?since=${Uri.encodeQueryComponent(since)}&wait=$wait',
          headers: auth(token),
        );

    Future<String> since(Running running, String token) async =>
        (await raw(
              running,
              'GET',
              '$api/changes',
              headers: auth(token),
            )).json['since']!
            as String;

    // [L-5.7-7]: not even with an id its devices had kept
    test('an account made again reads none of the one deleted', () async {
      final running = await serving();
      addTearDown(running.stop);
      final server = running.server;
      final admin = tokenOf(running, 'phone', ['library', 'admin']);
      final other = tokenOf(running, 'tablet', ['library', 'messages']);
      const hers = EventAudience(user: 'lea');
      Future<List<(Object?, Object?)>> told(String token, String from) async =>
          [
            for (final e in list(
              (await poll(running, token, from, 0)).json['events'],
            ))
              (
                map(e)['event'],
                map(map(e)['data'])['user'] ?? map(map(e)['data'])['unread'],
              ),
          ];

      final before = lea(running, 'before');
      final old = await since(running, before);
      server
        ..emit('save', const {'save_id': 's_1'}, audience: hers)
        ..emit('request', const {'id': 'r_1'}, audience: hers);
      await server.writeMessage('Hello', user: 'lea');
      await server.writeMessage('To all', everyone: true);
      expect(await told(before, old), [
        ('save', null),
        ('request', null),
        ('message', 1),
        ('message', 2),
      ]);
      expect(await told(admin, old), contains(('request', 'lea')));

      await server.deleteAccount('lea');
      final after = lea(running, 'after');
      expect(await told(after, old), isEmpty);
      expect(await told(admin, old), [('message', null)]);
      expect(await told(other, old), [('message', 1)]);
      server.emit('save', const {'save_id': 's_2'}, audience: hers);
      expect(await told(after, old), [('save', null)]);
    });

    // [L-18.1-8]: what is told of the new one is not told to the old one's
    test('a device of an account deleted is told no more', () async {
      final store = _Shared();
      final running = await serving(events: EventOptions(store: store));
      addTearDown(running.stop);
      final before = lea(running, 'before');
      final waiting = poll(running, before, await since(running, before), 30);
      final client = HttpClient();
      addTearDown(() => client.close(force: true));
      final request = await client.getUrl(
        Uri.parse('${running.url}${api.substring(1)}/events'),
      );
      auth(before).forEach(request.headers.set);
      final streamed = (await request.close()).transform(utf8.decoder).join();
      await Future<void>.delayed(const Duration(milliseconds: 300));
      // As another process does it: this one is woken by the event alone
      running.accounts.deleteUser('lea');
      running.tokens.revoke(tokenHash(before));
      lea(running, 'after');
      store.add(
        (seq) => HubEvent(
          seq: seq,
          id: 'new',
          event: 'save',
          data: const {'schema': 1},
          audience: const EventAudience(scope: 'saves', user: 'lea'),
        ),
        keep: 10,
      );
      expect((await waiting).status, 401);
      expect(await streamed, isNot(contains('id: new')));
    });

    // [L-18.1-8]: revoked or frozen, the poll left waiting ends at once
    for (final (end, status) in [('revoked', 401), ('frozen', 403)]) {
      test('a long poll ends with its token, $end', () async {
        final running = await serving();
        addTearDown(running.stop);
        final token = lea(running, 'console');
        final admin = tokenOf(running, 'phone', ['library', 'admin']);
        final waiting = poll(running, token, await since(running, token), 30);
        await Future<void>.delayed(const Duration(milliseconds: 300));
        if (end == 'revoked') {
          expect(await running.server.revokeDevice('d_console'), isTrue);
        } else {
          final frozen = await raw(
            running,
            'PATCH',
            '$api/admin/users/lea',
            headers: {...auth(admin), 'Content-Type': 'application/json'},
            body: utf8.encode('{"schema":1,"state":"frozen"}'),
          );
          expect(frozen.status, 200);
        }
        expect(
          (await waiting.timeout(const Duration(seconds: 10))).status,
          status,
        );
      });
    }

    // [L-18.2-2]
    test('a server that stops says so, and when to come back', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events']);
      final read = stream(
        running,
        token,
        (l) => l.contains('event: shutdown') && l.last.isEmpty,
      );
      await Future<void>.delayed(const Duration(milliseconds: 300));
      running.server.shutdown(retry: 7);
      expect(await read, contains('data: {"schema":1,"retry":7}'));
    });

    test('the long poll hands over an event after its token', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events', 'saves']);
      final first = await raw(
        running,
        'GET',
        '$api/changes?since=&wait=0',
        headers: auth(token),
      );
      // A token that was never given is refused
      expect(first.status, 400, reason: first.text);
      final start = await raw(
        running,
        'GET',
        '$api/changes',
        headers: auth(token),
      );
      expect(start.status, 200, reason: start.text);
      final since = start.json['since']! as String;
      running.server.emit('save', {'title_id': '0100AB1200010000'});
      final poll = await raw(
        running,
        'GET',
        '$api/changes?since=${Uri.encodeQueryComponent(since)}&wait=5',
        headers: auth(token),
      );
      expect(poll.status, 200, reason: poll.text);
      final events = list(poll.json['events']);
      expect(events.map((e) => map(e)['event']), ['save']);
      expect(poll.headers['cache-control'], 'no-store');
      expect(poll.headers['etag'], isNull);
    });

    test('an event is seen by a scope that may read it only', () async {
      final running = await serving();
      addTearDown(running.stop);
      final reader = tokenOf(running, 'reader', ['library', 'events']);
      final since =
          (await raw(
                running,
                'GET',
                '$api/changes',
                headers: auth(reader),
              )).json['since']!
              as String;
      running.server.emit('save', {'title_id': '0100AB1200010000'});
      final poll = await raw(
        running,
        'GET',
        '$api/changes?since=${Uri.encodeQueryComponent(since)}&wait=0',
        headers: auth(reader),
      );
      expect(poll.status, 200, reason: poll.text);
      expect(list(poll.json['events']), isEmpty);
    });

    test(
      'the stream says ready, then what comes, and frees its slot',
      () async {
        final running = await serving(events: const EventOptions(streams: 1));
        addTearDown(running.stop);
        final token = tokenOf(running, 'watcher', [
          'library',
          'events',
          'saves',
        ]);
        final pending = stream(
          running,
          token,
          (lines) => lines.contains('event: save'),
        );
        await Future<void>.delayed(const Duration(milliseconds: 300));
        running.server.emit('save', {'title_id': '0100AB1200010000'});
        final lines = await pending;
        expect(lines.first, startsWith('retry: '));
        expect(lines, contains('event: ready'));
        expect(lines.where((l) => l.startsWith('id: ')), hasLength(2));
        // Closed by the client, the stream gives its slot back: another opens
        final again = await stream(
          running,
          token,
          (lines) => lines.contains('event: ready'),
        );
        expect(again, contains('event: ready'));
      },
    );

    // L-18.4-2
    test('too many streams at once is 429', () async {
      final running = await serving(events: const EventOptions(streams: 1));
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events']);
      final client = HttpClient();
      addTearDown(() => client.close(force: true));
      final open = await client.getUrl(
        Uri.parse('${running.url}${api.substring(1)}/events'),
      );
      auth(token).forEach(open.headers.set);
      final first = await open.close();
      expect(first.statusCode, 200);
      final second = await raw(
        running,
        'GET',
        '$api/events',
        headers: auth(token),
      );
      expect(second.status, 429);
      expect(second.headers['retry-after'], isNotNull);
    });

    test('a waiting long poll holds a slot, as many as a stream\'s', () async {
      final running = await serving(events: const EventOptions(streams: 1));
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events', 'saves']);
      final start = await raw(
        running,
        'GET',
        '$api/changes',
        headers: auth(token),
      );
      final since = Uri.encodeQueryComponent(start.json['since']! as String);
      final waiting = raw(
        running,
        'GET',
        '$api/changes?since=$since&wait=30',
        headers: auth(token),
      );
      await Future<void>.delayed(const Duration(milliseconds: 300));
      // The poll holds the token's slot: a second poll is 429 with a Retry-After
      final second = await raw(
        running,
        'GET',
        '$api/changes?since=$since&wait=0',
        headers: auth(token),
      );
      expect(second.status, 429);
      expect(second.headers['retry-after'], isNotNull);
      expect(second.json['code'], 'slow_down');
      // The streams are counted apart
      final opened = await stream(
        running,
        token,
        (lines) => lines.contains('event: ready'),
      );
      expect(opened, contains('event: ready'));
      // The event ends the wait, and the slot is free again
      running.server.emit('save', {'title_id': '0100AB1200010000'});
      final answered = await waiting;
      expect(answered.status, 200, reason: answered.text);
      expect(list(answered.json['events']), hasLength(1));
      final free = await raw(
        running,
        'GET',
        '$api/changes?since=$since&wait=0',
        headers: auth(token),
      );
      expect(free.status, 200, reason: free.text);
    });

    test('a stream whose caller never reads gives its slot back', () async {
      final running = await serving(events: const EventOptions(streams: 1));
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events', 'saves']);
      // A caller that asks for the stream, then reads nothing
      final socket = await Socket.connect('127.0.0.1', running.http.port);
      addTearDown(socket.destroy);
      socket.write(
        'GET $api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n'
        'Authorization: Bearer $token\r\n\r\n',
      );
      await socket.flush();
      await Future<void>.delayed(const Duration(milliseconds: 300));
      // Far more than the sockets hold: the rest piles up in the stream
      final fat = 'x' * 60000;
      for (var i = 0; i < 400; i++) {
        running.server.emit('save', {
          'title_id': '0100AB1200010000',
          'pad': fat,
        });
      }
      var freed = false;
      final client = HttpClient();
      addTearDown(() => client.close(force: true));
      for (var i = 0; i < 50 && !freed; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
        final request = await client.getUrl(
          Uri.parse('${running.url}${api.substring(1)}/events'),
        );
        auth(token).forEach(request.headers.set);
        final response = await request.close();
        freed = response.statusCode == 200;
        if (!freed) {
          await response.drain<void>();
        }
      }
      expect(freed, isTrue, reason: 'the slot of a caller that cannot keep up');
    });

    test('an id that was never given is 400', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events']);
      final bad = await raw(
        running,
        'GET',
        '$api/events?since=nonsense',
        headers: auth(token),
      );
      expect(bad.status, 400);
    });
  });

  group('sync', () {
    Future<String> generation(Running running, String token) async {
      final a = await raw(running, 'GET', '$api/sync', headers: auth(token));
      expect(a.status, 200, reason: a.text);
      return a.json['generation']! as String;
    }

    Future<Raw> put(
      Running running,
      String token,
      String generation,
      List<Map<String, Object?>> items, {
      Map<String, String> extra = const {},
    }) => raw(
      running,
      'PATCH',
      '$api/sync/wishes',
      headers: {...auth(token), ...extra},
      json: {'schema': 1, 'generation': generation, 'items': items},
    );

    Map<String, Object?> item(String updated, {bool gone = false}) => {
      'key': wish,
      if (!gone)
        'value': {'platform': 'switch', 'title_id': '0100AB1200010000'},
      if (gone) 'deleted': true,
      'updated': updated,
    };

    test('an item is merged, read back, and a deletion is kept', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'phone', ['sync.read', 'sync.write']);
      final gen = await generation(running, token);
      final written = await put(running, token, gen, [
        item('2026-10-30T09:00:00.000Z'),
      ]);
      expect(written.status, 200, reason: written.text);
      expect(list(written.json['items']), hasLength(1));
      // An older write is no change: the newer item stays
      final older = await put(running, token, gen, [
        item('2026-10-30T08:00:00.000Z', gone: true),
      ]);
      expect(older.status, 200, reason: older.text);
      expect(map(list(older.json['items']).single)['deleted'], isNull);
      final read = await raw(
        running,
        'GET',
        '$api/sync/wishes',
        headers: auth(token),
      );
      expect(list(read.json['items']), hasLength(1));
      // A newer deletion replaces it, and is read from a revision
      final gone = await put(running, token, gen, [
        item('2026-10-30T10:00:00.000Z', gone: true),
      ]);
      expect(map(list(gone.json['items']).single)['deleted'], true);
      final since = await raw(
        running,
        'GET',
        '$api/sync/wishes?since=1',
        headers: auth(token),
      );
      expect(map(list(since.json['items']).single)['deleted'], true);
      final whole = await raw(
        running,
        'GET',
        '$api/sync/wishes',
        headers: auth(token),
      );
      expect(list(whole.json['items']), isEmpty);
    });

    // L-20.3-1
    test('a deletion is kept 30 days, then a read from before it is 410 '
        '(L-20.5-2, X8)', () async {
      var now = 1800000000;
      final running = await start(
        pairs: true,
        backups: true,
        sync: true,
        clock: () => now,
      );
      addTearDown(running.stop);
      final token = tokenOf(running, 'phone', ['sync.read', 'sync.write']);
      final gen = await generation(running, token);
      final stamp = DateTime.fromMillisecondsSinceEpoch(
        now * 1000,
        isUtc: true,
      ).toIso8601String();
      await put(running, token, gen, [item(stamp)]);
      final gone = await put(running, token, gen, [
        item(
          DateTime.fromMillisecondsSinceEpoch(
            now * 1000 + 1000,
            isUtc: true,
          ).toIso8601String(),
          gone: true,
        ),
      ]);
      expect(gone.status, 200, reason: gone.text);
      Future<Raw> since(int rev) => raw(
        running,
        'GET',
        '$api/sync/wishes?since=$rev',
        headers: auth(token),
      );
      // 29 days on: the deletion is still told
      now += 29 * 86400;
      final kept = await since(1);
      expect(kept.status, 200, reason: kept.text);
      expect(map(list(kept.json['items']).single)['deleted'], true);
      // 31 days on: it is gone, and a device that missed it reads whole
      now += 2 * 86400;
      final late = await since(1);
      expect(late.status, 410, reason: late.text);
      expect(late.json['code'], 'gone');
      final whole = await raw(
        running,
        'GET',
        '$api/sync/wishes',
        headers: auth(token),
      );
      expect(whole.status, 200);
      expect(list(whole.json['items']), isEmpty);
    });

    test('another generation is 409, a stale If-Match 412', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'phone', ['sync.read', 'sync.write']);
      final gen = await generation(running, token);
      final other = await put(running, token, 'g_other', [
        item('2026-10-30T09:00:00.000Z'),
      ]);
      expect(other.status, 409);
      final stale = await put(
        running,
        token,
        gen,
        [item('2026-10-30T09:00:00.000Z')],
        extra: {'If-Match': '"$gen-7"'},
      );
      expect(stale.status, 412);
    });

    test(
      'a reader may not write, and erasing changes the generation',
      () async {
        final running = await serving();
        addTearDown(running.stop);
        final reader = tokenOf(running, 'reader', ['sync.read']);
        final gen = await generation(running, reader);
        final refused = await put(running, reader, gen, [
          item('2026-10-30T09:00:00.000Z'),
        ]);
        expect(refused.status, 403);
        final writer = tokenOf(running, 'writer', ['sync.read', 'sync.write']);
        final erased = await raw(
          running,
          'DELETE',
          '$api/sync',
          headers: auth(writer),
        );
        expect(erased.status, 204);
        expect(await generation(running, writer), isNot(gen));
      },
    );

    test('a write that says the same thing twice is 400', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'phone', ['sync.read', 'sync.write']);
      final gen = await generation(running, token);
      final twice = await put(running, token, gen, [
        item('2026-10-30T09:00:00.000Z'),
        item('2026-10-30T09:00:00.000Z'),
      ]);
      expect(twice.status, 400);
    });
  });

  group('the handshake, grants and chunks', () {
    test(
      'it offers events, sync, peers and deltas, with their limits',
      () async {
        final running = await serving();
        addTearDown(running.stop);
        final token = tokenOf(running, 'all', [
          'library',
          'events',
          'sync.read',
        ]);
        final hello = (await raw(
          running,
          'GET',
          '/.well-known/lantern',
          headers: auth(token),
        )).json;
        final features = map(hello['features']);
        for (final f in ['events', 'sync', 'peers', 'deltas']) {
          expect(features[f], 1, reason: f);
        }
        final limits = map(hello['limits']);
        expect(limits['heartbeat'], 15);
        expect(limits['event_streams'], 2);
        expect(limits['wait'], 60);
        expect(map(hello['peers'])['key'], isNotNull);
      },
    );

    test('a chunk index is immutable and a grant is not cached', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'reader', ['library']);
      final apps = await raw(
        running,
        'GET',
        '$api/apps?platform=switch',
        headers: auth(token),
      );
      final app = list(
        apps.json['items'],
      ).map(map).firstWhere((a) => a['chunks'] != null);
      final ref = map(app['chunks']);
      final url = (ref['url']! as String).replaceFirst(
        RegExp(r'^https?://[^/]+'),
        '',
      );
      final index = await raw(running, 'GET', url, headers: auth(token));
      expect(index.status, 200, reason: index.text);
      expect(index.body.length, ref['size']);
      expect(index.headers['cache-control'], contains('immutable'));
      final grant = await raw(
        running,
        'GET',
        '$api/grants/sha256/${app['sha256']}',
        headers: auth(token),
      );
      expect(grant.status, 200, reason: grant.text);
      expect(grant.headers['cache-control'], contains('no-store'));
    });
  });

  group('compression', () {
    final decoders = <String, List<int> Function(Uint8List)>{
      'br': (b) => BrotliCodec(maxSize: null).decompress(b),
      'zstd': (b) => ZstdCodec(maxSize: null).decompress(b),
      'gzip': gzip.decode,
    };
    for (final coding in decoders.keys) {
      test(
        '$coding is used, tagged, and decodes to the same document',
        () async {
          final running = await serving();
          addTearDown(running.stop);
          final token = tokenOf(running, 'reader', ['library']);
          final path = '$api/apps';
          final plain = await raw(running, 'GET', path, headers: auth(token));
          final coded = await raw(
            running,
            'GET',
            path,
            headers: {...auth(token), 'Accept-Encoding': coding},
          );
          expect(coded.status, 200);
          expect(coded.headers['content-encoding'], coding);
          expect(coded.headers['vary'], contains('Accept-Encoding'));
          expect(coded.headers['etag'], endsWith('-$coding"'));
          expect(coded.headers['etag'], isNot(plain.headers['etag']));
          expect(coded.body.length, lessThan(plain.body.length));
          expect(utf8.decode(decoders[coding]!(coded.body)), plain.text);
        },
      );
    }
  });
}
