// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The maintenance of a server (SPEC.md § 4.4): what its owner plans, starts and
/// ends, and what the server remembers to let the files begun before it end.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math' show Random, max, min;

import '../error.dart' show DocumentException;
import '../generated/models.dart' show Maintenance;
import '../json.dart';
import '../limits.dart' as limits;
import '../maintenance.dart';
import '../vocabulary.dart' as vocabulary;
import 'about.dart' show languageOf;
import 'time.dart';

/// A maintenance as planned ([ServerMaintenance.plan]): by default one that
/// starts now, for a day at most, with the events open.
/// [ServerMaintenance.planned] gives the one to keep, whose [toJson] gives it
/// back.
final class PlannedMaintenance {
  /// When it begins; now by default.
  final DateTime? start;

  /// When the server expects to be back; `null` when nobody knows: it then ends
  /// [longest] after its start.
  final DateTime? end;

  /// A few words for the server's people, 512 bytes at most, in the server's
  /// language.
  final String? text;

  /// The words by language (`{'en': …, 'fr': …}`), instead of [text]: each
  /// caller gets those its `Accept-Language` asks for.
  final Map<String, String>? texts;

  /// The families that go on, `events` by default (`peers` leaves the grants,
  /// and so the mirrors).
  final List<String> open;

  /// How long after the start the files begun before it still go on: 15 minutes
  /// by default, [Duration.zero] for not at all.
  final Duration grace;

  /// The time over which the consoles come back, one minute (the default) to an
  /// hour, in whole seconds: a minute suits a few consoles, 15 minutes a
  /// thousand.
  final Duration spread;

  /// How long it lasts without an [end]; a day by default.
  final Duration longest;

  /// Whether everything goes on for the scope `admin`, so that the owner looks
  /// before the others come back; true by default.
  final bool admin;

  /// Whether the accounts can be read, true by default. When they cannot (they
  /// are being restored), a token is answered 503, never 401, on the handshake
  /// too, and nobody is known to be an administrator (L-4.4-5).
  final bool accounts;

  /// A maintenance to plan.
  const PlannedMaintenance({
    this.start,
    this.end,
    this.text,
    this.texts,
    this.open = const <String>['events'],
    this.grace = const Duration(minutes: 15),
    this.spread = const Duration(minutes: 1),
    this.longest = const Duration(days: 1),
    this.admin = true,
    this.accounts = true,
  });

  /// One read again from what [toJson] gave; what is absent has its default.
  ///
  /// Throws a [DocumentException] when it is not one.
  factory PlannedMaintenance.fromJson(
    Object? data, [
    String where = 'maintenance',
  ]) {
    try {
      return PlannedMaintenance._read(asObject(data, where), where);
    } on FormatException catch (error) {
      throw DocumentException(error.message, where);
    }
  }

  static PlannedMaintenance _read(JsonObject kept, String where) {
    const defaults = PlannedMaintenance();
    T read<T>(String name, T absent, T Function(Object value, String at) take) {
      final value = kept[name];
      return value == null ? absent : take(value, '$where.$name');
    }

    DateTime moment(Object value, String at) {
      final time = DateTime.tryParse(asString(value, at));
      // One without its offset is read as local
      return time != null && time.isUtc
          ? time
          : throw DocumentException('an RFC 3339 time', at);
    }

    Duration seconds(Object value, String at) =>
        value is num && value.abs() <= 1e10
        ? Duration(microseconds: (value * 1000000).round())
        : throw DocumentException('a number of seconds', at);
    final text = kept['text'];
    if (text is Map && text.isEmpty) {
      throw DocumentException('a text in one language at least', '$where.text');
    }
    return PlannedMaintenance(
      start: read<DateTime?>('start', null, moment),
      end: read<DateTime?>('end', null, moment),
      text: text is Map ? null : read<String?>('text', null, asString),
      texts: text is! Map
          ? null
          : {
              for (final t in text.entries)
                asString(t.key, '$where.text'): asString(
                  t.value,
                  '$where.text',
                ),
            },
      open: read(
        'open',
        defaults.open,
        (v, at) => asList<String>(v, at, asString),
      ),
      grace: read('grace', defaults.grace, seconds),
      spread: read('spread', defaults.spread, seconds),
      longest: read('longest', defaults.longest, seconds),
      admin: read('admin', defaults.admin, asBool),
      accounts: read('accounts', defaults.accounts, asBool),
    );
  }

  /// The document to keep, times in RFC 3339 and durations in seconds.
  Map<String, Object?> toJson() {
    num seconds(Duration d) {
      final whole = d.inSeconds;
      return Duration(seconds: whole) == d ? whole : d.inMicroseconds / 1000000;
    }

    return {
      'start': ?start?.toUtc().toIso8601String(),
      'end': ?end?.toUtc().toIso8601String(),
      'text': ?(texts ?? text),
      'open': open,
      'grace': seconds(grace),
      'spread': seconds(spread),
      'longest': seconds(longest),
      'admin': admin,
      'accounts': accounts,
    };
  }

  /// When one that was planned ends by itself.
  DateTime get _ends => end ?? start!.add(longest);

  /// This one as it is kept. Throws a [DocumentException] when SPEC.md § 4.4
  /// does not allow it.
  PlannedMaintenance _checked(DateTime now) {
    final from = (start ?? now).toUtc();
    final until = end?.toUtc();
    if (until != null && !until.isAfter(from)) {
      throw const DocumentException('after the start', 'maintenance.end');
    }
    // A date has an end too: ten years keep every sum of these within it
    const most = Duration(days: 3650);
    if (from.year > 9000) {
      throw const DocumentException('a date nearer', 'maintenance.start');
    }
    if (grace.isNegative || grace > most) {
      throw const DocumentException('zero or more', 'maintenance.grace');
    }
    if (longest <= Duration.zero || longest > most) {
      throw const DocumentException(
        'above zero, ten years at most',
        'maintenance.longest',
      );
    }
    if (spread < const Duration(minutes: 1) ||
        spread > const Duration(hours: 1) ||
        spread != Duration(seconds: spread.inSeconds)) {
      throw const DocumentException(
        'a minute to an hour, in whole seconds (SPEC.md § 4.4)',
        'maintenance.spread',
      );
    }
    for (final family in open) {
      if (!vocabulary.families.contains(family)) {
        throw DocumentException(
          'families of the handshake\'s features, not "$family"',
          'maintenance.open',
        );
      }
    }
    final said = texts;
    if ((text != null && said != null) || (said != null && said.isEmpty)) {
      throw const DocumentException(
        'give text or texts, not both nor an empty one',
        'maintenance.text',
      );
    }
    if ([?text, ...?said?.values].any(
      (t) => t.trim().isEmpty || limits.printable(t, maintenanceTextLimit) != t,
    )) {
      throw const DocumentException(
        '$maintenanceTextLimit bytes at most in each language, not blank, '
            'without control characters',
        'maintenance.text',
      );
    }
    return PlannedMaintenance(
      start: from,
      end: until,
      text: text,
      texts: said == null ? null : Map<String, String>.unmodifiable(said),
      open: List<String>.unmodifiable(open.toSet()),
      grace: grace,
      spread: spread,
      longest: longest,
      admin: admin,
      accounts: accounts,
    );
  }

  /// Its words for a caller who accepts [wanted], the best first, and their
  /// language; none without any.
  (String, String)? wordsFor(List<String> wanted, String fallback) {
    final said = texts;
    if (said != null) {
      final language = languageOf(said, wanted, fallback);
      return (said[language]!, language);
    }
    final alone = text;
    return alone == null ? null : (alone, fallback);
  }
}

enum _State { none, planned, active }

/// The maintenance of a server (SPEC.md § 4.4): none, planned, or under way.
///
/// ```dart
/// server.maintenance.plan(PlannedMaintenance(
///   end: DateTime.now().add(const Duration(hours: 1)),
///   text: 'The shelf moves to a larger disk.',
/// ));
/// …
/// server.maintenance.stop();
/// ```
///
/// [planned] gives what the application keeps, to give it back to [plan] when it
/// starts again: a restart neither ends a maintenance nor makes it longer
/// (L-4.4-11). Each process, and each isolate, that serves has one of its own:
/// plan it in every one, with the same [PlannedMaintenance.start].
final class ServerMaintenance {
  /// How many readings of files are remembered, to let those begun before a
  /// maintenance end.
  static const int _readingsMax = 20000;

  /// The bytes a second of the slowest reader that is still thought to be
  /// reading what it was sent.
  static const int _slowest = 1000000;

  /// How long after the last range was sent a file read in ranges is still being
  /// read.
  static const Duration _betweenRanges = Duration(minutes: 10);

  /// The longest delay of the timer: the clock may be set meanwhile.
  static const Duration _longestLook = Duration(seconds: 30);

  static final Random _random = Random();

  final DateTime Function() _clock;
  final List<void Function(bool active, Duration spread)> _listeners = [];
  // Until when each file is thought to be read, by caller and file, the oldest
  // first
  final Map<(String, String), DateTime> _readings = {};
  PlannedMaintenance? _planned;
  int _version = 0; // one more for each change
  (int, _State) _told = (0, _State.none);
  Duration _spread = const Duration(minutes: 1);
  Timer? _timer;

  /// None, by [clock] (the system's by default). A server makes its own without
  /// `ServerOptions.maintenance`.
  ServerMaintenance({DateTime Function()? clock})
    : _clock = clock ?? DateTime.now;

  /// The maintenance planned or under way, to keep; `null` without one.
  PlannedMaintenance? get planned => _at(_clock()).$1;

  /// Whether one is under way.
  bool get active => _at(_clock()).$2 == _State.active;

  /// Plans a maintenance, or changes it, and gives it as it is kept.
  ///
  /// Throws a [DocumentException] when SPEC.md § 4.4 does not allow it; nothing
  /// changes then.
  PlannedMaintenance plan([
    PlannedMaintenance maintenance = const PlannedMaintenance(),
  ]) {
    final planned = maintenance._checked(_clock());
    _change(planned);
    return planned;
  }

  /// It is over, or called off.
  void stop() => _change(null);

  /// Has [told] called when a maintenance is planned, changed, begun, ended or
  /// called off (L-4.4-13), before any answer says so, with whether one is under
  /// way and the time over which the consoles come back. It must not call
  /// [plan], [stop] nor [follow]; what it throws neither ends nor keeps a
  /// maintenance. What this returns ends it.
  void Function() listen(void Function(bool active, Duration spread) told) {
    void listener(bool active, Duration spread) => told(active, spread);
    _listeners.add(listener);
    _watch();
    return () {
      _listeners.remove(listener);
      _watch();
    };
  }

  /// Tells the listeners what began, ended or changed since they were last told.
  /// The server does it at each request, and a timer at the time planned.
  void follow() {
    final (planned, state) = _at(_clock());
    _planned = planned;
    // Over and called off are the same
    final now = state == _State.none ? (0, state) : (_version, state);
    if (now == _told) {
      return;
    }
    _told = now;
    for (final told in [..._listeners]) {
      try {
        told(state == _State.active, _spread);
      } on Object {
        // The others are told all the same
      }
    }
  }

  void _change(PlannedMaintenance? planned) {
    if (jsonEncode(planned?.toJson()) != jsonEncode(_planned?.toJson())) {
      _version++;
    }
    _planned = planned;
    _spread = planned?.spread ?? _spread;
    follow();
    _watch();
  }

  /// The maintenance at a time; none once it is over.
  (PlannedMaintenance?, _State) _at(DateTime now) {
    final planned = _planned;
    if (planned == null || !now.isBefore(planned._ends)) {
      return (null, _State.none);
    }
    return (
      planned,
      now.isBefore(planned.start!) ? _State.planned : _State.active,
    );
  }

  /// Tells the start and the end at their time, whoever asks something of the
  /// server.
  void _watch() {
    _timer?.cancel();
    _timer = null;
    final now = _clock();
    final (planned, state) = _at(now);
    final untold = state != _told.$2; // it came since the listeners were told
    if ((planned == null && !untold) || _listeners.isEmpty) {
      return;
    }
    final next = planned == null || untold
        ? now
        : state == _State.active
        ? planned._ends
        : planned.start!;
    final left = next.difference(now);
    const least = Duration(milliseconds: 10);
    _timer = Timer(
      left < least
          ? least
          : left > _longestLook
          ? _longestLook
          : left,
      () {
        follow();
        _watch();
      },
    );
  }

  /// What the handshake says of it, without its text and what is open, and as
  /// planned; its `retry` is drawn anew (L-4.4-9). `null` without one.
  ({PlannedMaintenance planned, Maintenance said})? document() {
    final now = _clock();
    final (planned, state) = _at(now);
    if (planned == null) {
      return null;
    }
    final start = _unix(planned.start!);
    final end = planned.end;
    final back = end == null ? null : _unix(end);
    int? retry;
    if (state == _State.active) {
      final left =
          (planned._ends.difference(now).inMicroseconds /
                  Duration.microsecondsPerSecond)
              .ceil();
      final spread = planned.spread.inSeconds;
      // Far from the end, often enough to find a server that is back early; near
      // it, after it
      retry = left > 900
          ? _draw(300, 300 + max(600, spread))
          : _draw(left + 1, left + spread);
    }
    return (
      planned: planned,
      said: Maintenance(
        active: state == _State.active,
        start: formatRfc3339(start),
        end:
            back != null &&
                back > start &&
                back * 1000000 > now.microsecondsSinceEpoch
            ? formatRfc3339(back)
            : null,
        retry: retry,
      ),
    );
  }

  static int _unix(DateTime at) =>
      (at.microsecondsSinceEpoch / 1000000).floor();

  // It spreads the clients: nothing depends on nobody guessing it
  static int _draw(int least, int most) =>
      least + _random.nextInt(min(most, maintenanceRetryLimit) - least + 1);

  /// Notes that [length] bytes of a file are sent to a caller: it had begun it,
  /// if a maintenance starts.
  void reads(String caller, String file, int length) {
    final until = _clock().add(
      _betweenRanges + Duration(seconds: length ~/ _slowest),
    );
    final key = (caller, file);
    final known = _readings.remove(key); // to be the latest again
    _readings[key] = known != null && known.isAfter(until) ? known : until;
    if (_readings.length > _readingsMax) {
      _readings.remove(_readings.keys.first);
    }
  }

  /// Whether the caller was reading a file when the maintenance under way
  /// started, and may go on: within its [PlannedMaintenance.grace] (L-4.4-10).
  bool begun(String caller, String file) {
    final now = _clock();
    final planned = _at(now).$1;
    return planned != null &&
        now.isBefore(planned.start!.add(planned.grace)) &&
        (_readings[(caller, file)]?.isAfter(planned.start!) ?? false);
  }
}
