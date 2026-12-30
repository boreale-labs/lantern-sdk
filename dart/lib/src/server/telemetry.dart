// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a server keeps of its accounts' telemetry (SPEC.md § 5.10), and the
/// rules it keeps it by.
///
/// A [TelemetryStore] holds it; [MemoryTelemetry] in memory. The
/// [TelemetrySettings] are what the server's owner decides: the sections it
/// wants, the uses it makes of them, none by default, and how long.
/// [TelemetryRecords] does the protocol's work on a store: what is in effect,
/// what was stopped, the history, and what goes by itself; the server makes
/// one, `LanternServer.telemetry`, whose methods its own pages read telemetry
/// with.
library;

import 'dart:async';
import 'dart:convert';

import '../canonical.dart' show canonicalJson;
import '../error.dart' show DocumentException;
import '../generated/models.dart'
    show
        Asks,
        HandshakeTelemetry,
        Telemetry,
        TelemetryAsks,
        TelemetryEntry,
        TelemetryEntryHistory;
import '../json.dart' show JsonObject;
import '../limits.dart' show ijsonInteger, utf8Length;
import '../telemetry.dart';
import 'problem.dart';
import 'rankings.dart';
import 'time.dart';

/// The largest `limits.telemetry_size`.
const int telemetrySizeLimit = 4 << 20;

/// The parts of a document whose changes a history holds; `play` it holds by
/// week.
const List<String> _parts = ['app', 'system', 'apps', 'homebrew'];

const int _daySeconds = 86400;

/// About two thousand years: a longer history is as good as one without a
/// limit, and a date holds it.
const int _daysMost = 730000;

/// The last second of the year 9999, the last a time (SPEC.md § 2.3) says.
const int _timeMost = 253402300799;

/// What a device has to send its first entry, once paired, before it may be
/// held, in seconds (L-5.10-77): a day.
const int telemetryGrace = _daySeconds;

/// `required` and `proposed` as `asks` gives them, in the specification's
/// order, from the owner's choices and the [sections] and [uses] that the
/// server offers.
///
/// Throws a [DocumentException] when they do not stand: one that the server
/// does not offer, one in both, or a `required` without one of
/// [telemetryMainUses] (L-5.10-68).
(List<String> required, List<String> proposed) telemetryAsked(
  Iterable<String> required,
  Iterable<String> proposed,
  Iterable<String> sections,
  Iterable<String> uses,
) {
  final problem = _askedProblem(required, proposed, sections, uses);
  if (problem != null) {
    throw DocumentException(problem.$2, problem.$1);
  }
  final offered = _offered(sections, uses);
  return (
    offered.where(required.contains).toList(),
    offered.where(proposed.contains).toList(),
  );
}

List<String> _offered(Iterable<String> sections, Iterable<String> uses) => [
  for (final c in telemetrySections)
    if (sections.contains(c)) c,
  for (final c in telemetryUses)
    if (uses.contains(c)) c,
];

(String, String)? _askedProblem(
  Iterable<String> required,
  Iterable<String> proposed,
  Iterable<String> sections,
  Iterable<String> uses,
) {
  final offered = _offered(sections, uses);
  for (final (name, some) in [('required', required), ('proposed', proposed)]) {
    if (!some.every(offered.contains)) {
      return (
        'telemetry_settings.$name',
        'among the sections and uses that the server offers',
      );
    }
  }
  if (required.any(proposed.contains)) {
    return (
      'telemetry_settings.proposed',
      'a choice is required or proposed, not both',
    );
  }
  if (required.isNotEmpty && !hasMainUse(required)) {
    return (
      'telemetry_settings.required',
      'one of ${telemetryMainUses.join(', ')}: a document needs one',
    );
  }
  return null;
}

/// The required uses that a pairing request's [agreed] lacks (L-5.10-73); a
/// section never is (L-5.10-74). [agreed] is the request's member as it came:
/// what is not a list lacks them all.
List<String> lackingUses(Iterable<String> required, Object? agreed) {
  final said = agreed is List<Object?> ? agreed : const <Object?>[];
  return [
    for (final u in telemetryUses)
      if (required.contains(u) && !said.contains(u)) u,
  ];
}

/// Whether a device meets what its server requires, by the [entries] that it
/// sent last, as kept: one at least, each with every required use in effect
/// and no required section refused or stopped (L-5.10-75).
bool meetsRequired(Iterable<String> required, List<StoredTelemetry> entries) {
  final uses = required.where(telemetryUses.contains).toList();
  final sections = required.where(telemetrySections.contains).toList();
  return entries.isNotEmpty &&
      entries.every(
        (e) =>
            uses.every(e.uses.contains) &&
            !sections.any((c) => e.refused.contains(c)) &&
            !sections.any((c) => e.stopped.contains(c)),
      );
}

/// Whether a server may hold a device (L-5.10-77, L-5.10-82, L-5.10-83), at
/// [now], paired at [paired] (Unix seconds both): never one that meets what is
/// required, one whose token has not the scope `account` ([account]), which
/// can send no entry, one paired by [heldFrom] before that time, nor one
/// without an entry within a day of its pairing.
bool heldToRequired(
  Iterable<String> required,
  List<StoredTelemetry> entries,
  int paired,
  int now, {
  int? heldFrom,
  bool account = true,
}) {
  if (required.isEmpty || !account || meetsRequired(required, entries)) {
    return false;
  }
  if (heldFrom != null && paired <= heldFrom && now < heldFrom) {
    return false;
  }
  return entries.isNotEmpty || now - paired >= telemetryGrace;
}

/// What the server's owner decides of telemetry (L-5.10-3).
///
/// What the server asks for (L-5.10-65 to L-5.10-83): [required], the
/// sections and uses without which no device uses the server, and [proposed],
/// those a client may show as already chosen, saying that the server proposes
/// them. Both are empty by default, and stay so until the owner sets them
/// (L-5.10-67): every choice is then optional, as before. An app that does not
/// know `asks` cannot pair with a server that requires something: its owner
/// chose so. In European law a box ticked in advance is no consent, nor is one
/// that access depends on: these are the owner's to decide, and to answer for.
final class TelemetrySettings {
  /// The sections the server wants: all of them by default.
  final List<String> sections;

  /// What the server does with them, each of which it must name and none that
  /// it does not make (L-5.10-2). None by default: telemetry is then off.
  final List<String> uses;

  /// `limits.telemetry_size`: 64 KiB to 4 MiB (1 MiB).
  final int size;

  /// `limits.telemetry_days`: 30 to 366 (180).
  final int days;

  /// `limits.telemetry_history_days`: 1 or more, `null` to keep a history
  /// without a limit (365).
  final int? historyDays;

  /// How many entries an account may have: 413 beyond, and none is dropped
  /// (64).
  final int entries;

  /// `limits.rankings_accounts`, for the use `rankings`: how many accounts a
  /// game needs to be in a list, any number from 1, which suits people who know
  /// each other (5; prefer 10 where they do not). Who agreed to a higher number
  /// is not counted until they agree again (L-5.10-49).
  final int rankingsAccounts;

  /// The lists that the use `rankings` gives, of [rankingKinds]: all of them by
  /// default. `most-downloaded` needs the use `downloads` too.
  final List<String> rankings;

  /// The games that no ranking shows.
  final List<RankedGame> unranked;

  /// The sections and uses without which no device uses the server: among
  /// those the server offers, none of [proposed], and one of
  /// [telemetryMainUses] at least (L-5.10-68). None by default.
  final List<String> required;

  /// The sections and uses that a client may show as already chosen, saying
  /// that the server proposes them: among those the server offers. None by
  /// default.
  final List<String> proposed;

  /// Unix seconds: the devices paired by then are held to what is required
  /// only from then. Give it where a choice becomes required on a server that
  /// already has devices (L-5.10-78).
  final int? heldFrom;

  /// Settings; without a use, telemetry is off.
  const TelemetrySettings({
    this.sections = telemetrySections,
    this.uses = const <String>[],
    this.size = 1 << 20,
    this.days = 180,
    this.historyDays = 365,
    this.entries = 64,
    this.rankingsAccounts = 5,
    this.rankings = rankingKinds,
    this.unranked = const <RankedGame>[],
    this.required = const <String>[],
    this.proposed = const <String>[],
    this.heldFrom,
  });

  /// What is wrong with them: the field, and why; `null` when nothing is.
  (String, String)? get problem {
    if (!sections.every(telemetrySections.contains)) {
      return (
        'telemetry_settings.sections',
        'of ${telemetrySections.join(', ')}',
      );
    }
    if (!uses.every(telemetryUses.contains)) {
      return ('telemetry_settings.uses', 'of ${telemetryUses.join(', ')}');
    }
    if (uses.isNotEmpty && !hasMainUse(uses)) {
      return (
        'telemetry_settings.uses',
        'one of ${telemetryMainUses.join(', ')}: the others only add to them',
      );
    }
    if (uses.contains('rankings') && !sections.any(rankedSections.contains)) {
      return (
        'telemetry_settings.sections',
        'one of ${rankedSections.join(', ')}: the use rankings reads no other',
      );
    }
    if (size < 1 << 16 || size > telemetrySizeLimit) {
      return ('telemetry_settings.size', '64 KiB to 4 MiB (SPEC.md § 5.10)');
    }
    if (days < 30 || days > 366) {
      return ('telemetry_settings.days', '30 to 366 days (SPEC.md § 5.10)');
    }
    final history = historyDays;
    if (history != null && (history < 1 || history > ijsonInteger)) {
      return (
        'telemetry_settings.history_days',
        'a positive integer, or null without a limit',
      );
    }
    if (entries < 1) {
      return ('telemetry_settings.entries', 'a positive integer');
    }
    if (rankingsAccounts < 1 || rankingsAccounts > ijsonInteger) {
      return ('telemetry_settings.rankings_accounts', 'a positive integer');
    }
    if (!rankings.every(rankingKinds.contains)) {
      return ('telemetry_settings.rankings', 'of ${rankingKinds.join(', ')}');
    }
    final held = heldFrom;
    if (held != null && (held < 0 || held > _timeMost)) {
      return ('telemetry_settings.held_from', 'a time, in Unix seconds');
    }
    return _askedProblem(required, proposed, sections, uses);
  }

  /// The same, each section, use and ranking once and in the specification's
  /// order.
  TelemetrySettings get _ordered => TelemetrySettings(
    sections: _of(telemetrySections, sections),
    uses: _of(telemetryUses, uses),
    size: size,
    days: days,
    historyDays: historyDays,
    entries: entries,
    rankingsAccounts: rankingsAccounts,
    rankings: _of(rankingKinds, rankings),
    unranked: List<RankedGame>.unmodifiable(unranked),
    required: _offered(sections, uses).where(required.contains).toList(),
    proposed: _offered(sections, uses).where(proposed.contains).toList(),
    heldFrom: heldFrom,
  );
}

/// What names an entry: one for each account, console and app.
final class TelemetryKey {
  /// The account.
  final String user;

  /// The console's id.
  final String console;

  /// The app's id.
  final String homebrew;

  /// A key.
  const TelemetryKey(this.user, this.console, this.homebrew);

  @override
  bool operator ==(Object other) =>
      other is TelemetryKey &&
      other.user == user &&
      other.console == console &&
      other.homebrew == homebrew;

  @override
  int get hashCode => Object.hash(user, console, homebrew);

  @override
  String toString() => 'TelemetryKey($user, $console, $homebrew)';
}

/// An entry, as a [TelemetryStore] keeps it, without its document.
final class StoredTelemetry {
  /// The account, the console and the app.
  final TelemetryKey key;

  /// The platform.
  final String platform;

  /// The word of the agreement it was sent under.
  final String consent;

  /// When it came, to the minute, Unix seconds.
  final int received;

  /// The name of the device that sent it.
  final String device;

  /// Its id.
  final String deviceId;

  /// The uses in effect.
  final List<String> uses;

  /// The sections kept.
  final List<String> sections;

  /// The sections its user refused.
  final List<String> refused;

  /// What its user stopped at the server since they agreed.
  final List<String> stopped;

  /// The document's size, in bytes.
  final int size;

  /// The first day of its history, `2026-12-01`; `null` when it has none.
  final String? since;

  /// The days of history its user agreed to, `null` without a limit.
  final int? historyDays;

  /// The history's size, in bytes.
  final int historySize;

  /// The number of accounts its user was told, `null` without the use
  /// `rankings`.
  final int? rankingsAccounts;

  /// The order it was received in, which the store gives.
  final int seq;

  /// An entry.
  const StoredTelemetry({
    required this.key,
    required this.platform,
    required this.consent,
    required this.received,
    required this.device,
    required this.deviceId,
    required this.uses,
    required this.sections,
    this.refused = const <String>[],
    this.stopped = const <String>[],
    required this.size,
    this.since,
    this.historyDays,
    this.historySize = 0,
    this.rankingsAccounts,
    this.seq = 0,
  });

  /// The same entry, at its place.
  StoredTelemetry at(int seq) => _with(since: since, seq: seq);

  /// The same entry with these changed; [since] is always said. Without the use
  /// `rankings`, the number of accounts goes with it.
  StoredTelemetry _with({
    required String? since,
    List<String>? uses,
    List<String>? sections,
    List<String>? stopped,
    int? size,
    int? historySize,
    int? seq,
  }) => StoredTelemetry(
    key: key,
    platform: platform,
    consent: consent,
    received: received,
    device: device,
    deviceId: deviceId,
    uses: uses ?? this.uses,
    sections: sections ?? this.sections,
    refused: refused,
    stopped: stopped ?? this.stopped,
    size: size ?? this.size,
    since: since,
    historyDays: historyDays,
    historySize: historySize ?? this.historySize,
    rankingsAccounts: (uses ?? this.uses).contains('rankings')
        ? rankingsAccounts
        : null,
    seq: seq ?? this.seq,
  );
}

/// What changed in a part of a document, by the day the server learned of it
/// (L-5.10-38).
final class TelemetryChange {
  /// The day, `2026-12-01`.
  final String day;

  /// `app`, `system`, `apps` or `homebrew`.
  final String part;

  /// What was there; `null` when it is new.
  final Object? before;

  /// What is there now; `null` when it is gone.
  final Object? after;

  /// False from when the part is not known any more, with neither of the
  /// others.
  final bool known;

  /// A change.
  const TelemetryChange({
    required this.day,
    required this.part,
    this.before,
    this.after,
    this.known = true,
  });

  /// The change as JSON.
  JsonObject toJson() => <String, Object?>{
    'day': day,
    'part': part,
    if (before != null) 'before': before,
    if (after != null) 'after': after,
    if (!known) 'known': false,
  };
}

/// The history of a console for an app.
final class TelemetryHistory {
  /// What changed, the oldest first.
  final List<TelemetryChange> changes;

  /// The minutes by game of each week that was over.
  final Map<String, Map<String, int>> play;

  /// A history, empty by default.
  const TelemetryHistory({
    this.changes = const <TelemetryChange>[],
    this.play = const <String, Map<String, int>>{},
  });

  /// What a store kept of one as JSON; what is not of its form is left out.
  factory TelemetryHistory.fromJson(Object? data) {
    final kept = data is Map<Object?, Object?>
        ? data
        : const <Object?, Object?>{};
    final changes = kept['changes'];
    final play = kept['play'];
    return TelemetryHistory(
      changes: [
        if (changes is List<Object?>)
          for (final change in changes)
            if (change case {
              'day': final String day,
              'part': final String part,
            })
              TelemetryChange(
                day: day,
                part: part,
                before: change['before'],
                after: change['after'],
                known: change['known'] != false,
              ),
      ],
      play: {
        if (play is Map<Object?, Object?>)
          for (final MapEntry(key: week, value: games) in play.entries)
            if (week is String && games is Map<Object?, Object?>)
              week: {
                for (final MapEntry(key: title, value: minutes)
                    in games.entries)
                  if (title is String && minutes is int) title: minutes,
              },
      },
    );
  }

  /// The history as JSON.
  JsonObject toJson() => <String, Object?>{
    'changes': [for (final change in changes) change.toJson()],
    'play': play,
  };

  /// The history without these [sections].
  TelemetryHistory _without(Iterable<String> sections) => TelemetryHistory(
    changes: [
      for (final change in changes)
        if (!sections.contains(change.part)) change,
    ],
    play: sections.contains('play') ? const {} : play,
  );
}

/// Where a server keeps telemetry: one entry for each account, console and app,
/// its document, its history, the agreements that ended, and the week's rankings.
/// [MemoryTelemetry]
/// holds it in memory. [TelemetryRecords] calls it for one thing after the
/// other. What a store throws makes the server answer 500.
abstract interface class TelemetryStore {
  /// The entries of [user], or everyone's, the first received first.
  FutureOr<List<StoredTelemetry>> entries([String? user]);

  /// An entry's document, as saved, the caller's to change; `null` without such
  /// an entry.
  FutureOr<JsonObject?> document(TelemetryKey key);

  /// An entry's history; `null` when it has none.
  FutureOr<TelemetryHistory?> history(TelemetryKey key);

  /// Keeps an entry whole, in place of the one of the same key, and forgets
  /// that an agreement had ended for it. A `seq` of 0 asks for the next one,
  /// which the store never gives twice; another is kept. Gives the entry kept.
  FutureOr<StoredTelemetry> save(
    StoredTelemetry entry,
    JsonObject document, [
    TelemetryHistory? history,
  ]);

  /// Erases an entry, its document and its history. With [ended], its
  /// `consent`, that alone is remembered (L-5.10-29).
  FutureOr<void> drop(TelemetryKey key, [String? ended]);

  /// The `consent` of the agreement that ended for this key; `null` when none
  /// did.
  FutureOr<String?> ended(TelemetryKey key);

  /// Erases all of an account, what it stopped included (SPEC.md § 5.7).
  FutureOr<void> forget(String user);

  /// The rankings last kept, `null` when there are none: kept with the rest, so
  /// that a server that starts again does not count twice in a week
  /// (L-5.10-54).
  FutureOr<JsonObject?> rankings();

  /// Keeps these [rankings] in place of the last; `null` erases them.
  FutureOr<void> keepRankings(JsonObject? rankings);
}

/// A [TelemetryStore] in memory, for tests, demos and small servers.
final class MemoryTelemetry implements TelemetryStore {
  // As texts, so that nobody changes what is kept through what was given
  final Map<TelemetryKey, (StoredTelemetry, String, String?)> _kept = {};
  final Map<TelemetryKey, String> _ended = {};
  int _seq = 0;
  String? _rankings;

  @override
  List<StoredTelemetry> entries([String? user]) => [
    for (final (entry, _, _) in _kept.values)
      if (user == null || entry.key.user == user) entry,
  ]..sort((a, b) => a.seq.compareTo(b.seq));

  @override
  JsonObject? document(TelemetryKey key) {
    final found = _kept[key];
    return found == null ? null : jsonDecode(found.$2) as JsonObject;
  }

  @override
  TelemetryHistory? history(TelemetryKey key) {
    final text = _kept[key]?.$3;
    return text == null ? null : TelemetryHistory.fromJson(jsonDecode(text));
  }

  @override
  StoredTelemetry save(
    StoredTelemetry entry,
    JsonObject document, [
    TelemetryHistory? history,
  ]) {
    final kept = entry.seq == 0 ? entry.at(++_seq) : entry;
    _kept[entry.key] = (
      kept,
      jsonEncode(document),
      history == null ? null : jsonEncode(history),
    );
    _ended.remove(entry.key);
    return kept;
  }

  @override
  void drop(TelemetryKey key, [String? ended]) {
    _kept.remove(key);
    if (ended != null) {
      _ended[key] = ended;
    }
  }

  @override
  String? ended(TelemetryKey key) => _ended[key];

  @override
  void forget(String user) {
    _kept.removeWhere((key, _) => key.user == user);
    _ended.removeWhere((key, _) => key.user == user);
  }

  @override
  JsonObject? rankings() {
    final text = _rankings;
    return text == null ? null : jsonDecode(text) as JsonObject;
  }

  @override
  void keepRankings(JsonObject? rankings) =>
      _rankings = rankings == null ? null : jsonEncode(rankings);
}

// The rules.

List<String> _of(List<String> every, List<String> some) => [
  for (final x in every)
    if (some.contains(x)) x,
];

/// The fewer of two durations in days, `null` being no limit.
int? _shorter(int? a, int? b) => a == null
    ? b
    : b == null || a < b
    ? a
    : b;

/// The uses that hold (L-5.10-22): none without one of view, statistics,
/// messages and rankings, and not `rankings` where its user was [told] more
/// accounts than the server asks for now (L-5.10-49).
List<String> _inEffect(
  List<String> uses,
  TelemetrySettings settings,
  int? told,
) {
  final ranked = told != null && told <= settings.rankingsAccounts;
  final kept = [
    for (final use in _of(_of(telemetryUses, uses), settings.uses))
      if (use != 'rankings' || ranked) use,
  ];
  return hasMainUse(kept) ? kept : const <String>[];
}

/// The sections that these uses do not read (L-5.10-44).
List<String> _unread(List<String> uses) {
  final read = sectionsRead(uses);
  return [
    for (final section in telemetrySections)
      if (!read.contains(section)) section,
  ];
}

/// A part of a document by what tells its items apart.
Map<String, Object?> _itemsOf(String part, Object? value) => switch (value) {
  Map<Object?, Object?>() => {part: value},
  List<Object?>() => {
    for (final item in value)
      if (item is Map<Object?, Object?>)
        part == 'apps'
                ? '${item['app_id']}'
                : '${item['id'] ?? 'name:${item['name']}'}':
            item,
  },
  _ => const {},
};

/// The minutes by game of the weeks a document covers whole: those of a week
/// that is not over would only grow.
Map<String, Map<String, int>> _weeksOver(Object? play) {
  if (play case {
    'first_week': final String first,
    'last_week': final String last,
    'titles': final List<Object?> titles,
  }) {
    final partial = play['partial'];
    return {
      for (final week in weeksBetween(first, last))
        if (partial is! List<Object?> || !partial.contains(week))
          week: {
            for (final title in titles)
              if (title case {
                'title_id': final String id,
                'weeks': final Map<Object?, Object?> weeks,
              })
                if (weeks[week] case final int minutes when minutes > 0)
                  id: minutes,
          },
    };
  }
  return const {};
}

/// The telemetry of a server's accounts, on a [store], by its owner's
/// [settings], which may be changed while the server runs. What a device sent
/// goes once it has no token any more (L-5.10-33).
///
/// Whoever is not the account itself reads with `use`, which gives only what
/// that use is in effect for (L-5.10-27); a server's own pages alone do.
/// Everything old goes when something is read or sent, and at [sweep], for a
/// server to call once a day.
final class TelemetryRecords {
  /// What holds it.
  final TelemetryStore store;

  /// The ids of the devices of an account, or of everyone's, that still have a
  /// token.
  final Future<Set<String>> Function([String? user]) _devices;

  /// Whether there is such an account.
  final Future<bool> Function(String user) _exists;

  /// Called when the use `messages` of an entry stops.
  final Future<void> Function(StoredTelemetry entry)? _unchosen;

  final int Function() _clock;
  TelemetrySettings _settings;
  Future<void> _work = Future<void>.value();
  int? _swept;

  /// Whether the histories may still hold a section the server no longer wants:
  /// until the next sweep.
  bool _changed = true;

  /// Whether something was kept when the store was last asked.
  bool _kept = false;

  /// The telemetry of the accounts that [devices] and [exists] know: the ids of
  /// the devices, of an account or of everyone's, that still have a token, and
  /// whether there is such an account. The [clock] is in Unix seconds.
  ///
  /// [unchosen] is called when the use `messages` of an entry stops, by whatever
  /// way, before anything of it is erased: the messages chosen by it name its
  /// console no more (L-5.9-51). It must not wait for a method of this class.
  ///
  /// Throws a [DocumentException] for settings outside of SPEC.md § 5.10.
  TelemetryRecords(
    this.store, {
    required Future<Set<String>> Function([String? user]) devices,
    required Future<bool> Function(String user) exists,
    required int Function() clock,
    Future<void> Function(StoredTelemetry entry)? unchosen,
    TelemetrySettings settings = const TelemetrySettings(),
  }) : _devices = devices,
       _exists = exists,
       _unchosen = unchosen,
       _clock = clock,
       _settings = _checked(settings);

  static TelemetrySettings _checked(TelemetrySettings settings) {
    final problem = settings.problem;
    if (problem != null) {
      throw DocumentException(problem.$2, problem.$1);
    }
    return settings._ordered;
  }

  /// Runs [work] once what came before is done: a store may be asynchronous,
  /// and what is read is then written.
  Future<T> _alone<T>(Future<T> Function() work) {
    final done = _work.then((_) => work());
    _work = done.then((_) {}, onError: (Object _) {});
    return done;
  }

  /// What the server's owner decided; [setSettings] changes it.
  TelemetrySettings get settings => _settings;

  /// Changes the settings: what is no longer offered is erased once the future
  /// completes (L-5.10-42). Without a use, no document is taken, and what is
  /// kept is still listed, given and erased by its user (L-5.10-5).
  ///
  /// Throws a [DocumentException] outside of SPEC.md § 5.10, and nothing
  /// changes.
  Future<void> setSettings(TelemetrySettings settings) {
    final checked = _checked(settings);
    return _alone(() async {
      _settings = checked;
      _changed = true;
      await _sweep();
    });
  }

  /// Whether the family is above 0: turned off, it stays there while something
  /// is kept (L-5.10-5), as of the last [refresh].
  bool get offered => _settings.uses.isNotEmpty || _kept;

  /// Asks the store whether something is kept, for [offered]: the server does
  /// before it answers.
  Future<void> refresh() async {
    if (_settings.uses.isNotEmpty) {
      return;
    }
    await _alone(() async {
      await _sweepWhenDue();
      _kept = (await store.entries()).isNotEmpty;
    });
  }

  /// The handshake's `telemetry` (L-5.10-1).
  HandshakeTelemetry get announced =>
      HandshakeTelemetry(sections: _settings.sections, uses: _settings.uses);

  // What the server asks for.

  /// The handshake's `asks`, the same for every caller (L-4.2-19, L-5.10-65);
  /// `null` while its owner proposes and requires nothing.
  Asks? get asks {
    final s = _settings;
    if (s.required.isEmpty && s.proposed.isEmpty) {
      return null;
    }
    final held = s.heldFrom;
    return Asks(
      telemetry: TelemetryAsks(
        sections: s.sections,
        uses: s.uses,
        required: s.required,
        proposed: s.proposed,
        // Absent as they are in `limits` (L-5.10-66)
        historyDays: s.uses.contains('history') ? s.historyDays : null,
        rankingsAccounts: s.uses.contains('rankings')
            ? s.rankingsAccounts
            : null,
        heldFrom: held == null ? null : formatRfc3339(held),
      ),
    );
  }

  /// The uses the server requires that a pairing request's [agreed] lacks:
  /// with any, no code (L-5.10-73).
  List<String> lacking(Object? agreed) =>
      lackingUses(_settings.required, agreed);

  /// Whether the device [deviceId] of [user] is held to what the server
  /// requires (L-5.10-75): [paired], when it was, Unix seconds; [account],
  /// whether its token has that scope. A held device is answered `403`
  /// `agreement_required` everywhere but on the handshake, the account's
  /// routes and telemetry, until it meets what is required again (L-5.10-76);
  /// holding erases nothing and revokes nothing.
  Future<bool> holds(
    String user,
    String deviceId,
    int paired, {
    bool account = true,
  }) async {
    if (_settings.required.isEmpty || !account) {
      return false;
    }
    return _alone(() async {
      final s = _settings;
      return heldToRequired(
        s.required,
        [
          for (final e in await _ofUser(user))
            if (e.deviceId == deviceId) e,
        ],
        paired,
        _clock(),
        heldFrom: s.heldFrom,
      );
    });
  }

  // What goes by itself.

  /// Erases what is too old, what a device that is gone sent, and what the
  /// owner no longer offers.
  Future<void> sweep() => _alone(_sweep);

  Future<void> _sweep() async {
    _swept = _clock();
    final known = await _devices();
    for (final entry in await store.entries()) {
      await _settle(entry, known);
    }
    if (!_settings.uses.contains('rankings') &&
        await store.rankings() != null) {
      await store.keepRankings(null); // at once (L-5.10-56)
    }
    _changed = false;
  }

  /// Once a minute at most: an entry read is settled in any case.
  Future<void> _sweepWhenDue() async {
    final swept = _swept;
    if (_changed || swept == null || (_clock() - swept).abs() >= 60) {
      await _sweep();
    }
  }

  /// Erases what is to go of the telemetry of [user], or, once a minute at most,
  /// of everyone's: for what depends on it.
  Future<void> settle([String? user]) => _alone(
    () async => user == null ? await _sweepWhenDue() : await _ofUser(user),
  );

  /// The account's entries as they stand now, the last received first.
  Future<List<StoredTelemetry>> _ofUser(String user) async {
    await _sweepWhenDue();
    final known = await _devices(user);
    final out = <StoredTelemetry>[];
    for (final entry in await store.entries(user)) {
      final kept = await _settle(entry, known);
      if (kept != null) {
        out.add(kept);
      }
    }
    return out.reversed.toList();
  }

  Future<StoredTelemetry?> _find(TelemetryKey key) async =>
      (await _ofUser(key.user)).where((e) => e.key == key).firstOrNull;

  /// An entry once what is to go is gone; `null` when all of it is.
  Future<StoredTelemetry?> _settle(StoredTelemetry e, Set<String> known) async {
    if (!known.contains(e.deviceId)) {
      // Signed out or revoked: as if all was stopped (L-5.10-33)
      if (await _exists(e.key.user)) {
        await _drop(e, e.consent);
      } else {
        await store.forget(e.key.user);
      }
      return null;
    }
    final s = _settings;
    final since = e.since;
    final uses = _inEffect(e.uses, s, e.rankingsAccounts);
    final days = _shorter(e.historyDays, s.historyDays);
    final endless = uses.contains('history') && since != null && days == null;
    if (e.received < _minute(s.days) && !endless) {
      await _drop(e); // L-5.10-34
      return null;
    }
    // A server that makes other uses of telemetry, none of which is this
    // entry's, keeps nothing of the document; the entry stays, for what was
    // stopped is left out as long as the agreement is the same (L-5.10-30).
    final wanted = uses.isNotEmpty || s.uses.isEmpty
        ? s.sections
        : const <String>[];
    final read = sectionsRead(uses);
    final unwanted = [
      for (final section in telemetrySections)
        if (!wanted.contains(section) || !read.contains(section)) section,
    ];
    final first = _firstDay(days);
    final aged =
        since != null &&
        (_changed || (first != null && since.compareTo(first) < 0));
    if (uses.length == e.uses.length &&
        !e.sections.any(unwanted.contains) &&
        !aged) {
      return e;
    }
    final document = await _documentOf(e.key);
    unwanted.forEach(document.remove);
    if (since == null || !uses.contains('history')) {
      return _save(e._with(since: null, uses: uses), document, null, was: e);
    }
    final held = await store.history(e.key) ?? const TelemetryHistory();
    final (history, from) = _trimmed(held._without(unwanted), since, days);
    return _save(
      e._with(since: from, uses: uses),
      document,
      history,
      was: e,
    );
  }

  Future<JsonObject> _documentOf(TelemetryKey key) async =>
      await store.document(key) ?? <String, Object?>{};

  /// A time, [days] ago, to the minute.
  int _minute([int days = 0]) {
    final now = _clock() - days * _daySeconds;
    return now - now % 60;
  }

  /// The first day a history of [days] holds; `null` without a limit.
  String? _firstDay(int? days) => days == null
      ? null
      : _dayOf(_minute(days < _daysMost ? days : _daysMost));

  static String _dayOf(int unix) => formatRfc3339(unix).substring(0, 10);

  /// The history and its first day, without what is older than [days]
  /// (L-5.10-36).
  (TelemetryHistory, String) _trimmed(
    TelemetryHistory history,
    String since,
    int? days,
  ) {
    final first = _firstDay(days);
    if (first == null) {
      return (history, since);
    }
    bool holds(String day) => day.compareTo(first) >= 0;
    bool holdsWeek(String week) {
      final monday = weekStart(week);
      return monday != null &&
          holds(_dayOf(monday.millisecondsSinceEpoch ~/ 1000));
    }

    return (
      TelemetryHistory(
        changes: [
          for (final change in history.changes)
            if (holds(change.day)) change,
        ],
        play: {
          for (final MapEntry(:key, :value) in history.play.entries)
            if (holdsWeek(key)) key: value,
        },
      ),
      holds(since) ? since : first,
    );
  }

  /// Erases an entry; with [ended], remembers that its agreement did.
  Future<void> _drop(StoredTelemetry e, [String? ended]) async {
    if (e.uses.contains('messages')) {
      await _unchosen?.call(e);
    }
    await store.drop(e.key, ended);
  }

  /// Keeps an entry, measured, in place of [was].
  Future<StoredTelemetry> _save(
    StoredTelemetry entry,
    JsonObject document,
    TelemetryHistory? history, {
    required StoredTelemetry? was,
  }) async {
    if (was != null &&
        was.uses.contains('messages') &&
        !entry.uses.contains('messages')) {
      await _unchosen?.call(was);
    }
    return store.save(
      entry._with(
        since: entry.since,
        sections: _of(telemetrySections, document.keys.toList()),
        size: utf8Length(jsonEncode(document)),
        historySize: history == null ? 0 : utf8Length(jsonEncode(history)),
      ),
      document,
      history,
    );
  }

  // Reading.

  /// The entries of [user], or everyone's, the last received first; with [use],
  /// those it is in effect for.
  Future<List<StoredTelemetry>> entries({String? user, String? use}) async {
    final found = await _alone(() async {
      if (user != null) {
        return _ofUser(user);
      }
      await _sweep();
      return (await store.entries()).reversed.toList();
    });
    return use == null
        ? found
        : [
            for (final e in found)
              if (e.uses.contains(use)) e,
          ];
  }

  /// The entry of this [key]; `null` when there is none.
  Future<StoredTelemetry?> entry(TelemetryKey key) => _alone(() => _find(key));

  /// The document kept, as it would be sent, its uses those in effect; `null`
  /// without such an entry, or, with [use], when it is not in effect; for
  /// `rankings`, only what that use reads (L-5.10-44). Without [use], it is for
  /// the account itself alone.
  Future<Telemetry?> document(TelemetryKey key, {String? use}) =>
      _alone(() async {
        final e = await _find(key);
        if (e == null || (use != null && !e.uses.contains(use))) {
          return null;
        }
        return Telemetry.fromJson(<String, Object?>{
          'consent': e.consent,
          'uses': e.uses,
          'refused': e.refused,
          if (e.since != null) 'history_days': e.historyDays,
          'rankings_accounts': ?e.rankingsAccounts,
          ...(await _documentOf(key))..removeWhere(
            (part, _) => use != null && _unread([use]).contains(part),
          ),
        });
      });

  /// The history of a console for an app; `null` when there is none, or, with
  /// [use] (`view`, `statistics` or `messages`), when that is not in effect; the
  /// rankings read none. Without [use], it is for the account itself alone (L-5.10-39).
  Future<TelemetryHistory?> history(TelemetryKey key, {String? use}) =>
      _alone(() async {
        final e = await _find(key);
        if (e == null ||
            e.since == null ||
            use == 'rankings' ||
            (use != null && !e.uses.contains(use))) {
          return null;
        }
        return store.history(key);
      });

  /// Gives to [write] those of the [entries] of [user] that a message may still
  /// be chosen by, as they stand now: the use `messages` is in effect, under the
  /// agreement they were read with. None stops until [write] is done, so that a
  /// message is written whole before, or not for it (L-5.9-51). [write] must not
  /// wait for another method of this class, which would wait for it.
  Future<T> chosen<T>(
    String user,
    Iterable<StoredTelemetry> entries,
    Future<T> Function(List<StoredTelemetry> chosen) write,
  ) {
    final asked = {for (final e in entries) (e.key, e.consent)};
    return _alone(
      () async => write([
        for (final e in await _ofUser(user))
          if (e.uses.contains('messages') && asked.contains((e.key, e.consent)))
            e,
      ]),
    );
  }

  /// An entry as its account reads it.
  TelemetryEntry entryDocument(StoredTelemetry e, {int? schema}) {
    final since = e.since;
    return TelemetryEntry(
      schema: schema,
      platform: e.platform,
      console: e.key.console,
      homebrew: e.key.homebrew,
      received: formatRfc3339(e.received),
      size: e.size,
      device: e.device,
      deviceId: e.deviceId,
      uses: e.uses,
      sections: e.sections,
      refused: e.refused,
      stopped: e.stopped,
      history: since == null
          ? null
          : TelemetryEntryHistory(
              since: since,
              days: _shorter(e.historyDays, _settings.historyDays),
            ),
    );
  }

  // The rankings.

  /// The rankings of the week, as the settings show them; `null` without the use
  /// `rankings`. They are counted the first time they are asked for in a week,
  /// and kept until the next (L-5.10-54), but counted again when the owner raised
  /// the number of accounts; a lower one waits for the next week, and people
  /// agree to it first.
  ///
  /// [names] are the library's games, the only ones ranked. [downloads] gives
  /// what these accounts downloaded since that day, and is asked only of those
  /// who agreed to it (L-5.10-41); `null` when the activity does not go back that
  /// far. It must not wait for a method of this class. `LanternServer.rankings`
  /// gives both.
  Future<Rankings?> rankings(
    Map<RankedGame, String> names, [
    Future<List<RankedDownload>?> Function(DateTime first, Set<String> users)?
    downloads,
  ]) => _alone(() async {
    final s = _settings;
    if (!s.uses.contains('rankings')) {
      await _sweepWhenDue();
      return null;
    }
    final today = DateTime.fromMillisecondsSinceEpoch(
      _clock() * 1000,
      isUtc: true,
    );
    final weeks = rankingPeriod(today);
    var kept = Rankings.fromJson(await store.rankings());
    if (kept == null ||
        kept.firstWeek != weeks.first ||
        kept.lastWeek != weeks.last ||
        kept.accounts < s.rankingsAccounts) {
      await _sweep();
      kept = await _count(today, names, downloads);
      await store.keepRankings(kept.toJson());
    }
    bool shows(String kind) =>
        s.rankings.contains(kind) &&
        switch (kind) {
          'most-installed' => s.sections.contains('apps'),
          'most-downloaded' => s.uses.contains('downloads'),
          _ => s.sections.contains('play'),
        };
    return kept.withKinds({
      for (final MapEntry(key: kind, value: games) in kept.kinds.entries)
        if (shows(kind))
          kind: [
            for (final game in games)
              if (!s.unranked.contains(game)) game,
          ],
    });
  });

  Future<Rankings> _count(
    DateTime today,
    Map<RankedGame, String> names,
    Future<List<RankedDownload>?> Function(DateTime first, Set<String> users)?
    downloads,
  ) async {
    final sources = <RankingSource>[];
    for (final e in await store.entries()) {
      if (e.uses.contains('rankings')) {
        final document = await _documentOf(e.key);
        sources.add(
          RankingSource(
            account: e.key.user,
            platform: e.platform,
            console: e.key.console,
            deviceId: e.deviceId,
            uses: e.uses,
            rankingsAccounts: e.rankingsAccounts,
            play: document['play'],
            apps: document['apps'],
          ),
        );
      }
    }
    return countRankings(
      sources,
      accounts: _settings.rankingsAccounts,
      day: today,
      names: names,
      downloads: await downloads?.call(rankingStart(today), {
        for (final source in sources)
          if (source.uses.contains('downloads')) source.account,
      }),
    );
  }

  // Writing.

  /// Keeps a [document] that [readTelemetry] gave, sent by the device
  /// [deviceId], named [device], in place of the one before: its entry, and
  /// whether it is the first.
  ///
  /// Throws a [ServerProblem] for one that is not taken, and what was kept
  /// stays.
  Future<(StoredTelemetry, bool)> put(
    TelemetryKey key,
    Telemetry document, {
    required String platform,
    required String device,
    required String deviceId,
  }) => _alone(() async {
    // Gone since its request came
    if (!(await _devices(key.user)).contains(deviceId)) {
      throw ServerProblem.unauthorized(
        'Unknown, revoked or expired token.',
        invalidToken: true,
      );
    }
    final s = _settings;
    final mine = await _ofUser(key.user);
    final old = mine.where((e) => e.key == key).firstOrNull;
    // L-5.10-31
    if (await store.ended(key) == document.consent) {
      throw ServerProblem.gone(
        'Its user stopped this telemetry: nothing more is taken until they '
        'agree again.',
      );
    }
    final stopped = old != null && old.consent == document.consent
        ? old.stopped
        : const <String>[];
    final uses = _inEffect(
      [
        for (final use in document.uses)
          if (!stopped.contains(use)) use,
      ],
      s,
      document.rankingsAccounts,
    );
    // L-5.10-23
    if (uses.isEmpty) {
      throw ServerProblem(
        403,
        'forbidden',
        'This server makes none of these uses of telemetry.',
      );
    }
    if (old == null && mine.length >= s.entries) {
      throw ServerProblem(
        413,
        'too_large',
        'This account has ${s.entries} entries of telemetry here: stop one '
            'first.',
      );
    }
    final given = document.toJson();
    final read = sectionsRead(uses);
    final kept = <String, Object?>{
      'app': given['app'],
      for (final section in s.sections)
        if (given.containsKey(section) &&
            !stopped.contains(section) &&
            read.contains(section))
          section: given[section],
    };
    final hasHistory = uses.contains('history');
    final entry = StoredTelemetry(
      key: key,
      platform: platform,
      consent: document.consent,
      received: _minute(),
      device: device,
      deviceId: deviceId,
      uses: uses,
      sections: const <String>[],
      refused: _of(s.sections, document.refused ?? const <String>[]),
      stopped: stopped,
      size: 0,
      historyDays: hasHistory ? document.historyDays : null,
      rankingsAccounts: document.rankingsAccounts,
    );
    if (!hasHistory) {
      return (await _save(entry, kept, null, was: old), old == null);
    }
    final (history, since) = await _historyWith(old, entry, kept);
    return (
      await _save(entry._with(since: since), kept, history, was: old),
      old == null,
    );
  });

  /// The history with what changed since the last document, dated by the day
  /// this one came (L-5.10-38), and its first day. It starts from nothing after
  /// a document without it (L-5.10-37).
  Future<(TelemetryHistory, String)> _historyWith(
    StoredTelemetry? old,
    StoredTelemetry entry,
    JsonObject document,
  ) async {
    final day = _dayOf(_minute());
    final since = old?.since;
    final kept = since == null ? null : await store.history(entry.key);
    final before = kept == null
        ? const <String, Object?>{}
        : await _documentOf(entry.key);
    // Refused or read no more, a section goes from the history too
    final gone = {...entry.refused, ..._unread(entry.uses)};
    final had = (kept ?? const TelemetryHistory())._without(gone);
    final changes = [...had.changes];
    for (final part in _parts) {
      if (gone.contains(part)) {
        continue;
      }
      if (!document.containsKey(part)) {
        if (before.containsKey(part)) {
          // Not known is no change (L-5.10-16)
          changes.add(TelemetryChange(day: day, part: part, known: false));
        }
        continue;
      }
      final was = _itemsOf(part, before[part]);
      final now = _itemsOf(part, document[part]);
      for (final item in {...was.keys, ...now.keys}.toList()..sort()) {
        final a = was[item];
        final b = now[item];
        if (a != null && b != null && canonicalJson(a) == canonicalJson(b)) {
          continue;
        }
        changes.add(TelemetryChange(day: day, part: part, before: a, after: b));
      }
    }
    final weeks = {...had.play, ..._weeksOver(document['play'])};
    return _trimmed(
      TelemetryHistory(
        changes: changes,
        play: {
          for (final week in weeks.keys.toList()..sort()) week: weeks[week]!,
        },
      ),
      kept == null || since == null ? day : since,
      _shorter(entry.historyDays, _settings.historyDays),
    );
  }

  // Stopping.

  /// Stops the entry of [key]: erased, and only the agreement that ended is
  /// remembered, so that a console asleep does not put it back (L-5.10-29).
  Future<void> stop(TelemetryKey key) => _alone(() async {
    final e = await _find(key);
    if (e != null) {
      await _drop(e, e.consent);
    }
  });

  /// Stops every entry of [user], as [stop] does.
  Future<void> stopAll(String user) => _alone(() async {
    for (final e in await _ofUser(user)) {
      await _drop(e, e.consent);
    }
  });

  /// Stops a use or a section, and erases what was kept for it alone
  /// (L-5.10-28); false without such an entry.
  Future<bool> stopChoice(TelemetryKey key, String choice) => _alone(() async {
    final e = await _find(key);
    if (e == null) {
      return false;
    }
    final uses = _inEffect(
      [
        for (final use in e.uses)
          if (use != choice) use,
      ],
      _settings,
      e.rankingsAccounts,
    );
    if (e.uses.contains(choice) && uses.isEmpty) {
      await _drop(e, e.consent);
      return true;
    }
    final document = await _documentOf(key);
    var history = uses.contains('history') ? await store.history(key) : null;
    final over = [
      ..._unread(uses),
      if (telemetrySections.contains(choice)) choice,
    ];
    over.forEach(document.remove);
    if (over.isNotEmpty) {
      history = history?._without(over);
    }
    await _save(
      e._with(
        since: history == null ? null : e.since,
        uses: uses,
        stopped: e.stopped.contains(choice)
            ? e.stopped
            : [...e.stopped, choice],
      ),
      document,
      history,
      was: e,
    );
    return true;
  });

  /// A device signed out or was revoked: what it sent last goes, as if all was
  /// stopped (L-5.10-33).
  Future<void> deviceGone(String user, String deviceId) => _alone(() async {
    for (final e in await store.entries(user)) {
      if (e.deviceId == deviceId) {
        await _drop(e, e.consent);
      }
    }
  });

  /// An account deleted (SPEC.md § 5.7): all goes, even what it stopped.
  Future<void> forget(String user) => _alone(() async => store.forget(user));
}
