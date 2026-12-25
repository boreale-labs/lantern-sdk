// A line for files in memory: what an application writes behind
// `ServerOptions.queue` (SPEC.md § 25), after the reference server's
// (spec/server/line.py).

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';

const int _hold = 60; // how long a turn waits for its device, in seconds
const Duration _lasts = Duration(minutes: 20); // a turn, when others wait
const Duration _idle = Duration(seconds: 15); // a turn nobody uses
const Duration _keep = Duration(minutes: 15); // a place whose device is silent

final class _Waiter {
  final String account;
  DateTime heard;
  bool priority = false;
  DateTime? held; // until when a turn waits for it
  _Waiter(this.account, this.heard);
}

final class _Turn {
  final DateTime began;
  final bool open; // somebody downloads, until they give it back
  DateTime used;
  _Turn(this.began, {this.open = false}) : used = began;
}

/// A line of [slots] turns, whose accounts have [passes] each.
final class DemoLine implements FileLine {
  final int slots;
  final int passes;
  final DateTime Function() _now;

  // Both in the order of arrival
  final Map<String, _Waiter> _places = {};
  final Map<String, _Turn> _turns = {};
  final Map<String, int> _spent = {};

  /// Tells a turn: `LanternServer.turnCame` once the server is made.
  void Function(String key, int hold)? tell;

  /// What the devices asked last.
  final List<(String, LineFile)> asked = [];

  DemoLine(this.slots, {this.passes = 0, DateTime Function()? now})
    : _now = now ?? DateTime.now;

  /// How many devices have a place.
  int get places => _places.length;

  /// Somebody else takes a turn.
  void take() => _turns['somebody'] = _Turn(_now(), open: true);

  /// They give it back.
  void free() {
    _turns.remove('somebody');
    _settle();
  }

  @override
  QueuePlace? place(LineCaller caller, LineFile file) {
    final (key, now) = (caller.key, _now());
    asked.add((key, file));
    if (asked.length > 1000) {
      asked.removeAt(0);
    }
    if (!_turns.containsKey(key)) {
      (_places[key] ??= _Waiter(caller.account ?? '', now)).heard = now;
    }
    _settle(key);
    if (_has(key)) {
      _places.remove(key);
      _turns[key] = _Turn(now); // a real one waits for the answer's end
    }
    final turn = _turns[key];
    if (turn == null) {
      return _said(caller);
    }
    turn.used = now;
    return null;
  }

  @override
  QueuePlace look(LineCaller caller) {
    _places[caller.key]?.heard = _now();
    _settle(caller.key);
    return _said(caller);
  }

  @override
  void leave(LineCaller caller) {
    _places.remove(caller.key);
    _turns.remove(caller.key);
    _settle();
  }

  @override
  QueuePlace? usePass(LineCaller caller) {
    final place = _places[caller.key];
    if (place == null || _has(caller.key)) {
      return null;
    }
    if (!place.priority) {
      final spent = _spent[place.account] ?? 0;
      if (spent >= passes) {
        return null;
      }
      _spent[place.account] = spent + 1;
      place.priority = true;
    }
    _settle(caller.key);
    return _said(caller);
  }

  /// Whether a turn waits for a device.
  bool _has(String key) {
    final held = _places[key]?.held;
    return held != null && !held.isBefore(_now());
  }

  /// Those that wait, the first to be served first.
  List<String> _order() => [
    for (final first in [true, false])
      for (final MapEntry(:key, value: place) in _places.entries)
        if (place.priority == first && !_has(key)) key,
  ];

  bool get _room => _turns.length + _places.keys.where(_has).length < slots;

  /// Ends the turns and the places that are over, and gives what is free to the
  /// next ones; [asking] is not told.
  void _settle([String? asking]) {
    final now = _now();
    final others = _places.isNotEmpty;
    _turns.removeWhere(
      (_, turn) =>
          (!turn.open && now.difference(turn.used) > _idle) ||
          (others && now.difference(turn.began) > _lasts),
    );
    _places.removeWhere((_, place) => now.difference(place.heard) > _keep);
    for (final key in _order()) {
      if (!_room) {
        break;
      }
      _places[key]!.held = now.add(const Duration(seconds: _hold));
      if (key != asking) {
        tell?.call(key, _hold);
      }
    }
  }

  QueuePlace _said(LineCaller caller) {
    final account = caller.account;
    final left = passes > 0 && account != null
        ? passes - (_spent[account] ?? 0)
        : null;
    if (_turns.containsKey(caller.key) || _has(caller.key)) {
      return QueuePlace(state: queueTurn, passes: left);
    }
    final waiting = _order();
    final place = _places[caller.key];
    if (place != null) {
      return QueuePlace(
        state: queueWaiting,
        position: waiting.indexOf(caller.key) + 1,
        retry: 10,
        keep: _keep.inSeconds,
        priority: place.priority,
        passes: left,
      );
    }
    return _room
        ? QueuePlace(state: queueFree, passes: left)
        : QueuePlace(
            state: queueFull,
            position: waiting.length + 1,
            passes: left,
          );
  }
}
