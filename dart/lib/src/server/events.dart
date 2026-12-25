// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Events (SPEC.md § 18) on the server's side: the journal of what changed,
/// kept in an [EventStore], that the streams and the long polls read. The
/// routes are the server's own (`events_routes.dart`).
library;

import 'dart:async';
import 'dart:convert' show jsonEncode;
import 'dart:typed_data';

import '../client.dart' show Entropy, secureEntropy;
import '../signatures.dart' show toBase64Url;
import 'library.dart' show LibraryChange;

/// The limits of the events a server offers ([ServerOptions.events]); the
/// defaults are those of SPEC.md § 18.4.
final class EventOptions {
  /// The seconds between two lines on a stream at most
  /// (`limits.heartbeat`, 5 to 60; 15 by default).
  final int heartbeat;

  /// How many streams a token holds at once (`limits.event_streams`, 1 or
  /// more; 2 by default); an anonymous caller, an address.
  final int streams;

  /// The longest wait of a long poll, in seconds (`limits.wait`, 30 to 300; 60
  /// by default).
  final int wait;

  /// How many events are kept: an id older than the last [keep] is gone, 410
  /// (10000 by default).
  final int keep;

  /// How long a stream stays open before the server ends it, in seconds (an
  /// hour by default); a client then connects again with the last id it read.
  final int lifetime;

  /// The seconds a client waits before it connects again, which the stream
  /// says (`retry`, in milliseconds there) and `shutdown` too (5 by default, 1
  /// to 3600).
  final int retry;

  /// Where the events are kept: in memory by default ([MemoryEvents]), where a
  /// restart makes every id too old. Over one that survives it, give
  /// [ServerOptions.secret] too, the same each time: it seals the ids.
  final EventStore? store;

  /// The limits, validated by [LanternServer].
  const EventOptions({
    this.heartbeat = 15,
    this.streams = 2,
    this.wait = 60,
    this.keep = 10000,
    this.lifetime = 3600,
    this.retry = 5,
    this.store,
  });

  /// What is wrong with the limits, as (name, rule), or `null`.
  (String, String)? get problem {
    if (heartbeat < 5 || heartbeat > 60) {
      return ('events.heartbeat', '5 to 60 seconds (SPEC.md § 18.4)');
    }
    if (streams < 1) {
      return ('events.streams', '1 or more (SPEC.md § 18.4)');
    }
    if (wait < 30 || wait > 300) {
      return ('events.wait', '30 to 300 seconds (SPEC.md § 18.4)');
    }
    if (keep < 1) {
      return ('events.keep', '1 or more');
    }
    if (lifetime < 1) {
      return ('events.lifetime', '1 second or more');
    }
    if (retry < 1 || retry > 3600) {
      return ('events.retry', '1 to 3600 seconds');
    }
    return null;
  }
}

/// Who may see an event, beside the scope its type asks for.
final class EventAudience {
  /// The scope a caller needs, when not its type's (an event of the
  /// application's own); a kept event has its type's here.
  final String? scope;

  /// The account it is for (a request's, a backup's, sync's).
  final String? user;

  /// The platform it is of, when it is of one.
  final String? platform;

  /// A title it is of: hidden from a caller whose rating cap hides it
  /// (SPEC.md § 5.6).
  final String? titleId;

  /// An audience.
  const EventAudience({this.scope, this.user, this.platform, this.titleId});
}

/// The scope each event asks for (SPEC.md § 18.2); `ready`,
/// `maintenance` and `shutdown` go to every stream.
const Map<String, String> eventScopes = <String, String>{
  'library': 'library',
  'request': 'requests',
  'save': 'saves',
  'pairing': 'admin',
  'sync': 'sync.read',
  'message': 'messages',
  'turn': 'library',
};

/// An event as kept: its place in the journal, its id, its type, its data, and
/// who may see it.
final class HubEvent {
  /// Its place.
  final int seq;

  /// Its id: a token that also says where the library's journal was when it
  /// was written, so that `changes` resumes from there.
  final String id;

  /// Its type.
  final String event;

  /// Its data, with the `schema`.
  final Map<String, Object?> data;

  /// Who may see it.
  final EventAudience audience;

  /// What the library changed, for `library`.
  final List<LibraryChange> changes;

  /// An event.
  const HubEvent({
    required this.seq,
    required this.id,
    required this.event,
    required this.data,
    this.audience = const EventAudience(),
    this.changes = const <LibraryChange>[],
  });

  /// What is left of it once the account [user] is deleted (SPEC.md § 5.7):
  /// `null` for an event about the account; a `message` told to others without
  /// the account's counts; any other as it is.
  HubEvent? without(String user) {
    if (audience.user == user) {
      return null;
    }
    bool counted(Object? value) =>
        value is Map<String, Object?> && value.containsKey(user);
    if (event != 'message' ||
        !(counted(data['unread']) || counted(data['unread_quiet']))) {
      return this;
    }
    return HubEvent(
      seq: seq,
      id: id,
      event: event,
      data: {
        for (final MapEntry(:key, :value) in data.entries)
          key: switch (value) {
            final Map<String, Object?> counts
                when key == 'unread' || key == 'unread_quiet' =>
              {...counts}..remove(user),
            _ => value,
          },
      },
      audience: audience,
      changes: changes,
    );
  }
}

/// Where a server keeps its events ([EventOptions.store]). Its calls answer at
/// once: an event is written while the server does what it tells of.
abstract interface class EventStore {
  /// Names this journal: an id of another one is too old (410).
  String get epoch;

  /// The place of the last event, 0 before the first.
  int get seq;

  /// The place of the last event dropped, 0 before one is: an id older than
  /// it is gone. It never goes back.
  int get floor;

  /// How often to look for the events that other processes write to the same
  /// journal; `null` when none does.
  Duration? get poll;

  /// Keeps the event that [make] gives for its place, the one after [seq], and
  /// of all of them the last [keep] alone.
  HubEvent add(HubEvent Function(int seq) make, {required int keep});

  /// The events after [seq], in order.
  List<HubEvent> after(int seq);

  /// Erases what is kept of an account deleted (SPEC.md § 5.7, L-5.7-7): of
  /// each event, [HubEvent.without] is left. [seq] and [floor] stay, so that
  /// the ids of the others stay good.
  void forget(String user);
}

/// An [EventStore] in memory: what a restart loses.
final class MemoryEvents implements EventStore {
  @override
  final String epoch;

  int _seq = 0;
  int _floor = 0;
  final List<HubEvent> _events = <HubEvent>[];

  /// An empty journal. [entropy] draws its epoch.
  MemoryEvents({Entropy entropy = secureEntropy}) : epoch = _draw(entropy);

  static String _draw(Entropy entropy) {
    final raw = Uint8List(6);
    entropy(raw);
    return toBase64Url(raw);
  }

  @override
  int get seq => _seq;

  @override
  int get floor => _floor;

  @override
  Duration? get poll => null;

  @override
  HubEvent add(HubEvent Function(int seq) make, {required int keep}) {
    final event = make(_seq + 1);
    _seq++;
    _events.add(event);
    if (_events.length > keep) {
      final dropped = _events.length - keep;
      _floor = _events[dropped - 1].seq;
      _events.removeRange(0, dropped);
    }
    return event;
  }

  @override
  List<HubEvent> after(int seq) => [
    for (final e in _events)
      if (e.seq > seq) e,
  ];

  @override
  void forget(String user) {
    final left = [for (final e in _events) ?e.without(user)];
    _events
      ..clear()
      ..addAll(left);
  }
}

/// The events of a server, and what streams and long polls wait on.
final class EventHub {
  /// Where they are kept.
  final EventStore store;

  /// The most events kept.
  final int keep;

  int? _retry;
  int _seen = 0;
  Timer? _watch;
  final Set<Completer<void>> _waiters = <Completer<void>>{};

  /// A hub over [store], which keeps [keep] events.
  EventHub(this.store, {this.keep = 10000});

  /// Changes with the journal: an id of another epoch is too old (410).
  String get epoch => store.epoch;

  /// The place of the last event.
  int get seq => store.seq;

  /// The oldest event an id may resume after.
  int get floor => store.floor;

  /// Whether the server is stopping.
  bool get stopping => _retry != null;

  /// The seconds a client waits before it connects again to a server that
  /// stopped.
  int get retry => _retry ?? 30;

  /// Records an event, whose id [idOf] gives for its place.
  void emit(
    String event,
    Map<String, Object?> data,
    String Function(int seq) idOf, {
    EventAudience audience = const EventAudience(),
    List<LibraryChange> changes = const <LibraryChange>[],
  }) {
    store.add(
      (seq) => HubEvent(
        seq: seq,
        id: idOf(seq),
        event: event,
        data: {'schema': 1, ...data},
        audience: EventAudience(
          scope: audience.scope ?? eventScopes[event],
          user: audience.user,
          platform: audience.platform,
          titleId: audience.titleId,
        ),
        changes: changes,
      ),
      keep: keep,
    );
    wake();
  }

  /// The events after [seq], in order.
  List<HubEvent> after(int seq) => store.after(seq);

  /// Erases what is kept of an account deleted, and ends its streams.
  void forget(String user) {
    store.forget(user);
    wake();
  }

  /// Wakes every stream and long poll: an event came, or an account changed.
  void wake() {
    final waiters = _waiters.toList();
    _waiters.clear();
    for (final w in waiters) {
      if (!w.isCompleted) {
        w.complete();
      }
    }
  }

  /// Waits for an event after [seq], another process's included, or a wake;
  /// [limit] at most, or until [until] completes.
  Future<void> wait(int seq, Duration limit, [Future<void>? until]) {
    final last = store.seq;
    if (stopping || last > seq) {
      return Future<void>.value();
    }
    final done = Completer<void>();
    void finish() {
      if (!done.isCompleted) {
        done.complete();
      }
    }

    final timer = Timer(limit.isNegative ? Duration.zero : limit, finish);
    _waiters.add(done);
    unawaited(until?.then((_) => finish()));
    final poll = store.poll;
    if (poll != null && _watch == null) {
      _seen = last;
      _watch = Timer.periodic(poll, _look);
    }
    return done.future.whenComplete(() {
      timer.cancel();
      _waiters.remove(done);
    });
  }

  /// Looks once for all those that wait, and no more once none does.
  void _look(Timer timer) {
    if (_waiters.isEmpty) {
      timer.cancel();
      _watch = null;
      return;
    }
    try {
      final last = store.seq;
      if (last == _seen) {
        return;
      }
      _seen = last;
    } on Object {
      // Those woken read it in their turn, and say what fails
    }
    wake();
  }

  /// The server stops: every stream gets `shutdown`, then ends (SPEC.md
  /// § 18.2, L-18.2-2).
  void shutdown(int retry) {
    _retry ??= retry;
    wake();
  }
}

/// One event as the stream writes it: its id, its type and its data on one
/// line.
String sseEvent(String id, String event, Object? data) =>
    'id: $id\nevent: $event\ndata: ${jsonEncode(data)}\n\n';
