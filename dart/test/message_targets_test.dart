// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Messages whose readers were chosen by telemetry (SPEC.md § 5.9, § 5.10): the
// server's own pages choose, the message says so, and whoever stops is chosen
// no more. The same cases as python/tests/test_message_targets.py.

import 'dart:async';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/shelf.dart';

const _shelf = 'org.example.exampleshelf';
const _notes = 'org.example.frostline-notes';
const _console = 'k7Xc2Rj9TqLw4VbZs81NfA';
const _other = 'Hq3mUe5YpB0dWt6KoGx9Cr';
const _first = 'Zk3vQ0s1T9bXhR7mWc2LpA';
const _second = 'b8NwYf6JrD1uEo5SaHi7Mg';
const _clientId = 'a-client-id-of-the-page';
const _one = '/$_console/$_shelf';

Map<String, Object?> _document({
  List<String> uses = const ['view', 'messages'],
  String consent = _first,
}) => {
  'schema': 1,
  'consent': consent,
  'uses': uses,
  'refused': <Object?>[],
  'app': {'name': 'ExampleShelf', 'version': '2.7.0'},
  'system': {'model': 'switch-oled', 'version': '23.0.1'},
};

/// A server where `lea` (three devices), `noa` and an administrator, `ada`,
/// have messages and telemetry.
final class _Desk {
  final Shelf shelf;

  _Desk(this.shelf);

  static Future<_Desk> open({
    MessageStore? messages,
    TelemetrySettings settings = const TelemetrySettings(
      uses: ['view', 'messages'],
      days: 30,
    ),
    EventOptions? events,
  }) async {
    final shelf = await Shelf.start(
      messages: messages ?? MemoryMessages(),
      telemetry: MemoryTelemetry(),
      telemetrySettings: settings,
      events: events,
    );
    shelf
      ..pair('lea', 'lea-2')
      ..pair('lea', 'lea-3');
    return _Desk(shelf);
  }

  TelemetryRecords get records => shelf.server.telemetry!;

  Future<int> send({
    String who = 'lea',
    String console = _console,
    String homebrew = _shelf,
    Map<String, Object?>? document,
  }) async => (await shelf.call(
    who,
    'PUT',
    '/telemetry/$console/$homebrew',
    document ?? _document(),
    {'Lantern-Platform': 'switch'},
  )).status;

  Future<void> sent({
    String who = 'lea',
    String console = _console,
    String homebrew = _shelf,
    Map<String, Object?>? document,
  }) async => expect(
    await send(
      who: who,
      console: console,
      homebrew: homebrew,
      document: document,
    ),
    201,
  );

  Future<void> erase([String path = '']) async => expect(
    (await shelf.call('lea-3', 'DELETE', '/telemetry$path')).status,
    204,
  );

  Future<List<StoredTelemetry>> choose() => records.entries(use: 'messages');

  Future<List<String>> write({
    List<StoredTelemetry>? consoles,
    String? clientId,
    String level = 'info',
    String? author,
  }) async => [
    for (final m in await shelf.server.writeToConsoles(
      'Hello',
      consoles ?? await choose(),
      clientId: clientId,
      level: level,
      author: author,
    ))
      m.id,
  ];

  Future<List<Message>> messages([String who = 'lea-3']) async {
    final r = await shelf.call(who, 'GET', '/messages');
    expect(r.status, 200, reason: r.text);
    return Messages.fromJson(r.json).items;
  }

  /// The consoles the account's last message names; `null` when it names none,
  /// though it was chosen.
  Future<Map<String, String>?> targets([String who = 'lea-3']) async {
    final last = (await messages(who)).first;
    expect([last.targeted, last.body], [true, 'Hello']);
    final targets = last.targets;
    if (targets == null) {
      return null;
    }
    final named = {for (final t in targets) t.console: t.device};
    expect(named, hasLength(targets.length), reason: 'each once');
    return named;
  }

  Future<Message> administered() async => AdminMessages.fromJson(
    (await shelf.call('ada', 'GET', '/admin/messages')).json,
  ).items.first;
}

Matcher _refused(int status, String said) => throwsA(
  isA<ServerProblem>()
      .having((e) => e.status, 'status', status)
      .having((e) => '$e', 'said', contains(said)),
);

/// The accounts of a server, whose answer takes [wait] first.
final class _Asked implements Accounts {
  final Accounts of;
  Future<void> Function()? wait;

  _Asked(this.of);

  @override
  Future<AccountInfo?> account(String name) async {
    await wait?.call();
    return of.account(name);
  }
}

/// A store that answers later, for what the test below asks of it.
final class _Later implements MessageStore {
  final MemoryMessages of;

  _Later(this.of);

  Future<T> _later<T>(T Function() ask) =>
      Future<T>.delayed(Duration.zero, ask);

  @override
  Future<StoredMessage> add(
    StoredMessage message, [
    List<String> to = const <String>[],
    List<Target>? targets,
  ]) => _later(() => of.add(message, to, targets));

  @override
  Future<StoredMessage?> find(String sender, String by, String clientId) =>
      _later(() => of.find(sender, by, clientId));

  @override
  Future<List<StoredMessage>> view(String user) => _later(() => of.view(user));

  @override
  Future<List<StoredMessage>> every([String? user]) =>
      _later(() => of.every(user));

  @override
  Future<int> readUpTo(String user) => _later(() => of.readUpTo(user));

  @override
  Future<Map<String, String>> answers(String user) =>
      _later(() => of.answers(user));

  @override
  Future<Map<String, List<Target>>> targets([String? user]) =>
      _later(() => of.targets(user));

  @override
  Future<void> untarget([TelemetryKey? entry]) =>
      _later(() => of.untarget(entry));

  @override
  Future<void> trim(String? user, int kept) =>
      _later(() => of.trim(user, kept));

  @override
  Future<void> purge(int until, int now) => _later(() => of.purge(until, now));

  @override
  Future<void> sweepImages(int before) => _later(() => of.sweepImages(before));

  @override
  Object? noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('${invocation.memberName}');
}

void main() {
  test('a message says that it was chosen, and for which consoles', () async {
    // [L-5.9-48] [L-5.9-50]
    final desk = await _Desk.open();
    await desk.sent();
    await desk.sent(who: 'lea-2', console: _other);
    // The same console by another of its apps
    await desk.sent(who: 'lea-2', console: _other, homebrew: _notes);
    // Shared, and not to be chosen by
    await desk.sent(
      who: 'noa',
      document: _document(uses: ['view']),
    );
    final every = await desk.records.entries();
    expect([every.length, (await desk.choose()).length], [4, 3]);
    // Whatever it is given, that use is the agreement
    expect(await desk.write(consoles: every), hasLength(1));
    expect(await desk.messages('noa'), isEmpty);
    const named = {_console: 'lea', _other: 'lea-2'};
    expect(await desk.targets('lea'), named);
    expect(await desk.targets('lea-2'), named);
    final administered = await desk.administered();
    expect([administered.targeted, administered.user], [true, 'lea']);
    expect(administered.targets, hasLength(2));
    final last = (await desk.messages()).first;
    expect(shown(last, const Abilities()).stop, isTrue);
    await desk.shelf.server.writeMessage('Everyone', everyone: true);
    final everyone = (await desk.messages()).first;
    expect([everyone.body, everyone.targeted], ['Everyone', null]);
    expect(everyone.targets, isNull);
  });

  test('each account has its own message, and the same send again is the same '
      'ones', () async {
    final desk = await _Desk.open();
    await desk.sent();
    await desk.sent(who: 'noa', console: _other);
    Future<List<String>> write() =>
        desk.write(clientId: _clientId, level: 'quiet', author: 'Ada');
    final made = await write();
    expect(made, hasLength(2));
    expect(await desk.targets(), {_console: 'lea'});
    expect(await desk.targets('noa'), {_other: 'noa'});
    final mine = (await desk.messages()).single;
    expect([mine.id, mine.level, mine.author], [made.first, 'quiet', 'Ada']);
    expect(await write(), made);
    await expectLater(
      desk.write(clientId: _clientId),
      _refused(409, 'client_id'),
    );
    await expectLater(
      desk.write(clientId: 'short'),
      _refused(400, 'client_id'),
    );
    await expectLater(desk.write(level: 'loud'), _refused(400, 'level'));
    expect(await desk.messages(), hasLength(1));
    expect(await desk.write(consoles: []), isEmpty);
  });

  test('a send cut short is finished by the same one', () async {
    final desk = await _Desk.open();
    await desk.sent();
    await desk.sent(who: 'noa', console: _other);
    final chosen = await desk.choose();
    final first = await desk.write(
      consoles: [
        for (final e in chosen)
          if (e.key.user == 'lea') e,
      ],
      clientId: _clientId,
    );
    final both = await desk.write(consoles: chosen, clientId: _clientId);
    expect([both.length, both.first], [2, first.single]);
    expect(await desk.messages(), hasLength(1));
    expect(await desk.messages('noa'), hasLength(1));
  });

  group('a console that stops is chosen no more (L-5.9-51):', () {
    final stops = <String, Future<void> Function(_Desk)>{
      'the use': (d) => d.erase('$_one/messages'),
      'the last use': (d) async {
        await d.erase('$_one/view');
        await d.erase('$_one/messages');
      },
      'the entry': (d) => d.erase(_one),
      'all': (d) => d.erase(),
      'a new document without it': (d) async => expect(
        await d.send(
          document: _document(uses: ['view'], consent: _second),
        ),
        200,
      ),
      'signing out': (d) async {
        const path = '/account/devices/current';
        expect((await d.shelf.call('lea', 'DELETE', path)).status, 204);
      },
      'the device revoked': (d) async =>
          expect(await d.shelf.server.revokeDevice('d_lea'), isTrue),
      'the device revoked, not through the server': (d) async =>
          expect(d.shelf.running.tokens.revoke(tokenHash('tok_lea')), isTrue),
      'the owner': (d) =>
          d.records.setSettings(const TelemetrySettings(uses: ['view'])),
      'its age': (d) async => d.shelf.now += 31 * 86400,
    };
    for (final MapEntry(key: how, value: stop) in stops.entries) {
      test(how, () async {
        final desk = await _Desk.open();
        await desk.sent();
        final prepared = await desk.choose();
        await desk.write();
        expect(await desk.targets(), {_console: 'lea'});
        await stop(desk);
        expect(await desk.targets(), isNull); // the message stays, without it
        final administered = await desk.administered();
        expect([administered.targeted, administered.targets], [true, null]);
        expect(await desk.write(consoles: prepared), isEmpty);
        expect(await desk.messages(), hasLength(1));
      });
    }
  });

  test('only what stopped is taken out', () async {
    // [L-5.9-51]
    final desk = await _Desk.open();
    await desk.sent();
    await desk.sent(homebrew: _notes);
    await desk.sent(who: 'lea-2', console: _other);
    await desk.sent(who: 'noa'); // the same id, for another account
    await desk.write();
    await desk.erase('$_one/view'); // not the use
    // By one app: the other still lets it be chosen
    await desk.erase('$_one/messages');
    expect(await desk.targets(), {_console: 'lea', _other: 'lea-2'});
    await desk.erase('/$_console/$_notes');
    expect(await desk.targets(), {_other: 'lea-2'});
    expect(await desk.targets('noa'), {_console: 'noa'});
  });

  test('an agreement made anew is another choice', () async {
    final desk = await _Desk.open();
    await desk.sent();
    final prepared = await desk.choose();
    await desk.write();
    await desk.erase();
    await desk.sent(document: _document(consent: _second));
    expect(await desk.targets(), isNull);
    expect(await desk.write(consoles: prepared), isEmpty);
    expect(await desk.write(), hasLength(1));
    expect(await desk.targets(), {_console: 'lea'});
  });

  test('an account deleted gets nothing', () async {
    final store = MemoryMessages();
    final desk = await _Desk.open(messages: store);
    await desk.sent();
    final prepared = await desk.choose();
    await desk.write();
    expect(store.targets(), hasLength(1));
    await desk.shelf.server.deleteAccount('lea');
    expect(await desk.write(consoles: prepared), isEmpty);
    expect(store.targets(), isEmpty);
  });

  test('a message names 64 consoles at most', () async {
    final desk = await _Desk.open(
      settings: const TelemetrySettings(uses: ['messages'], entries: 70),
    );
    final only = _document(uses: ['messages']);
    for (var n = 10; n < 76; n++) {
      final console = '${_console.substring(0, _console.length - 2)}$n';
      await desk.sent(console: console, document: only);
    }
    expect(await desk.write(), hasLength(1));
    expect(await desk.targets(), hasLength(64));
  });

  /// Another server over the accounts and the messages of [desk].
  Future<LanternServer> another(
    _Desk desk,
    MessageStore messages, {
    Accounts? accounts,
    TelemetryStore? telemetry,
  }) async => LanternServer(
    await demoLibrary(),
    ServerOptions(
      uid: demoUid,
      name: 'Another',
      auth: ServerAuth(
        accounts ?? desk.shelf.running.accounts,
        desk.shelf.running.tokens,
      ),
      messages: messages,
      telemetry: telemetry,
      telemetrySettings: telemetry == null
          ? const TelemetrySettings()
          : const TelemetrySettings(uses: ['view', 'messages']),
      clock: () => desk.shelf.now,
    ),
  );

  test('a server started again without its telemetry shares nothing any '
      'more', () async {
    // [L-5.9-51]
    final store = MemoryMessages();
    final desk = await _Desk.open(messages: store);
    await desk.sent();
    final chosen = await desk.choose();
    final made = (await desk.write(consoles: chosen)).single;
    expect(store.targets('lea')[made]?.single.device, 'lea');
    final without = await another(desk, store);
    expect(await without.messagesOf('lea'), hasLength(1));
    expect(store.targets(), {made: isEmpty});
    await expectLater(
      without.writeToConsoles('Hello', chosen),
      throwsStateError,
    );
  });

  test('a console that stops while its message is written is not named by '
      'it', () async {
    // [L-5.9-51]
    final desk = await _Desk.open();
    final store = MemoryMessages();
    final accounts = _Asked(desk.shelf.running.accounts);
    final server = await another(
      desk,
      store,
      accounts: accounts,
      telemetry: MemoryTelemetry(),
    );
    final records = server.telemetry!;
    await records.put(
      const TelemetryKey('lea', _console, _shelf),
      Telemetry.fromJson(_document()),
      platform: 'switch',
      device: 'lea',
      deviceId: 'd_lea',
    );
    final chosen = await records.entries(use: 'messages');
    Future<void>? stopped;
    // The console was found to share still, and its message is not kept yet
    accounts.wait = () {
      stopped ??= records.stopAll('lea');
      return Future<void>.delayed(const Duration(milliseconds: 20));
    };
    final made = await server.writeToConsoles('Hello', chosen);
    expect(stopped, isNotNull);
    await stopped;
    expect(store.targets(), {made.single.id: isEmpty});
  });

  test('writing while consoles stop, over a store that answers later: nobody '
      'waits for ever', () async {
    // [L-5.9-51]
    final memory = MemoryMessages();
    final desk = await _Desk.open(
      messages: _Later(memory),
      events: const EventOptions(),
    );
    var written = 0;
    Future<void> stop() async {
      for (var n = 0; n < 40; n++) {
        await desk.sent();
        await Future<void>.delayed(Duration(milliseconds: n % 5));
        await desk.erase('$_one/view');
        await desk.records.stopAll('lea');
        expect(await desk.send(), 410);
        await desk.records.forget('lea');
      }
    }

    Future<void> write() async {
      for (var n = 0; n < 40; n++) {
        written += (await desk.write()).length;
        await desk.messages('lea-2');
      }
    }

    await Future.wait([stop(), write(), write()]);
    expect(written, greaterThan(0));
    expect(memory.targets().values.where((t) => t.isNotEmpty), isEmpty);
  });
}
