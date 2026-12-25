// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The rankings of a server's games (SPEC.md § 5.10, § 6.5): what its accounts
/// play, have and download the most, counted from those who agreed to it, once
/// a week.
///
/// [countRankings] is the rule, on plain values; `TelemetryRecords.rankings`
/// keeps the week's, and `LanternServer` gives them as sections. Accounts are
/// counted, never their minutes nor their consoles (L-5.10-51), and what is kept
/// is the order alone: neither who, nor how many, nor how much (L-5.10-53).
library;

import '../homebrew.dart' show caselessKey;
import '../json.dart' show JsonObject;
import '../telemetry.dart';

/// A game: its platform and its title id.
typedef RankedGame = (String platform, String titleId);

/// The weeks of a ranking's period, all of them over.
const int rankingWeeks = 4;

/// The minutes over the period from which an account counts for a game.
const int rankedMinutes = 30;

/// The fewest apps of a ranking, as a caller gets it: with fewer, it is not
/// given.
const int fewestRanked = 3;

/// The most apps of a ranking, as a caller gets it.
const int mostRanked = 20;

/// What a server's rankings are called until it says otherwise, by kind, then
/// by language.
const Map<String, Map<String, String>> defaultRankingTitles = {
  'most-played': {'en': 'Most played'},
  'rising': {'en': 'Rising'},
  'most-installed': {'en': 'Most installed'},
  'most-downloaded': {'en': 'Most downloaded'},
};

/// What a console sent, for the rankings.
final class RankingSource {
  /// The account.
  final String account;

  /// The platform.
  final String platform;

  /// The console's id.
  final String console;

  /// The id of the device that sent it.
  final String deviceId;

  /// The uses in effect.
  final List<String> uses;

  /// The number of accounts its user was told.
  final int? rankingsAccounts;

  /// The section `play` of its document; `null` when it is not known.
  final Object? play;

  /// The section `apps` of its document; `null` when it is not known.
  final Object? apps;

  /// What a console sent.
  const RankingSource({
    required this.account,
    required this.platform,
    required this.console,
    required this.deviceId,
    required this.uses,
    required this.rankingsAccounts,
    this.play,
    this.apps,
  });
}

/// A game that a device of an account downloaded, from its activity (SPEC.md
/// § 5.8).
final class RankedDownload {
  /// The account.
  final String account;

  /// The device's id.
  final String deviceId;

  /// The day, in UTC, `2026-12-01`.
  final String day;

  /// The game.
  final RankedGame game;

  /// A download.
  const RankedDownload({
    required this.account,
    required this.deviceId,
    required this.day,
    required this.game,
  });
}

/// The rankings of a week.
final class Rankings {
  /// The day they were counted, `2026-12-21`.
  final String calculated;

  /// The first week of the period.
  final String firstWeek;

  /// Its last.
  final String lastWeek;

  /// How many accounts each game had at least.
  final int accounts;

  /// By kind (`rankingKinds`), the games in order.
  final Map<String, List<RankedGame>> kinds;

  /// Rankings.
  const Rankings({
    required this.calculated,
    required this.firstWeek,
    required this.lastWeek,
    required this.accounts,
    this.kinds = const <String, List<RankedGame>>{},
  });

  /// The same, of these [kinds].
  Rankings withKinds(Map<String, List<RankedGame>> kinds) => Rankings(
    calculated: calculated,
    firstWeek: firstWeek,
    lastWeek: lastWeek,
    accounts: accounts,
    kinds: kinds,
  );

  /// For a store to keep.
  JsonObject toJson() => <String, Object?>{
    'calculated': calculated,
    'period': [firstWeek, lastWeek],
    'accounts': accounts,
    'kinds': {
      for (final MapEntry(:key, value: games) in kinds.entries)
        key: [
          for (final (platform, titleId) in games) [platform, titleId],
        ],
    },
  };

  /// What a store kept of [toJson]; `null` for anything else, which is counted
  /// again.
  static Rankings? fromJson(Object? data) {
    if (data case {
      'calculated': final String calculated,
      'period': [final String first, final String last],
      'accounts': final int accounts,
      'kinds': final Map<Object?, Object?> kinds,
    }) {
      return Rankings(
        calculated: calculated,
        firstWeek: first,
        lastWeek: last,
        accounts: accounts,
        kinds: {
          for (final MapEntry(:key, value: games) in kinds.entries)
            if (key is String && games is List<Object?>)
              key: [
                for (final game in games)
                  if (game case [final String platform, final String titleId])
                    (platform, titleId),
              ],
        },
      );
    }
    return null;
  }
}

/// The Monday of the week of [day], midnight in UTC.
DateTime _monday(DateTime day) =>
    DateTime.utc(day.year, day.month, day.day + DateTime.monday - day.weekday);

/// The first day of the period of what is counted on [day], midnight in UTC.
DateTime rankingStart(DateTime day) =>
    _monday(day).subtract(const Duration(days: 7 * rankingWeeks));

/// The weeks of the period of what is counted on [day], all over by then; with
/// [back], of the one so many periods before.
List<String> rankingPeriod(DateTime day, [int back = 0]) {
  final start = _monday(
    day,
  ).subtract(Duration(days: 7 * rankingWeeks * (back + 1)));
  return [
    for (var n = 0; n < rankingWeeks; n++)
      weekOf(start.add(Duration(days: 7 * n))),
  ];
}

typedef _Console = (String account, String platform, String console);

/// The minutes that the consoles sent, by game and week.
final class _Play {
  final Map<(_Console, String, String), int> _minutes = {};

  /// The weeks that each document of a console covers whole.
  final Map<_Console, List<Set<String>>> _covered = {};

  _Play(Iterable<RankingSource> sources) {
    for (final source in sources) {
      final play = source.play;
      if (play is! Map<Object?, Object?>) {
        continue;
      }
      final console = (source.account, source.platform, source.console);
      if (play case {
        'first_week': final String first,
        'last_week': final String last,
      }) {
        (_covered[console] ??= []).add(
          weeksBetween(first, last).toSet()..removeAll(_list(play['partial'])),
        );
      }
      for (final title in _list(play['titles'])) {
        if (title case {
          'title_id': final String titleId,
          'weeks': final Map<Object?, Object?> weeks,
        }) {
          for (final MapEntry(key: week, value: minutes) in weeks.entries) {
            if (week is String && minutes is int) {
              // Two apps of one console tell the same minutes: the greater
              _minutes.update(
                (console, titleId, week),
                (known) => known > minutes ? known : minutes,
                ifAbsent: () => minutes,
              );
            }
          }
        }
      }
    }
  }

  /// The consoles that cover all of these [weeks]: of two apps of one console,
  /// one that does is enough.
  Set<_Console> whole(List<String> weeks) => {
    for (final MapEntry(key: console, value: sent) in _covered.entries)
      if (sent.any((covered) => covered.containsAll(weeks))) console,
  };

  /// By game, the accounts that played it for [rankedMinutes] or more in these
  /// [weeks], all their consoles added up; with [consoles], on those alone.
  Map<RankedGame, Set<String>> players(
    List<String> weeks, [
    Set<_Console>? consoles,
  ]) {
    final sums = <(String, RankedGame), int>{};
    for (final MapEntry(key: (console, titleId, week), value: minutes)
        in _minutes.entries) {
      if (weeks.contains(week) &&
          (consoles == null || consoles.contains(console))) {
        final (account, platform, _) = console;
        sums.update(
          (account, (platform, titleId)),
          (sum) => sum + minutes,
          ifAbsent: () => minutes,
        );
      }
    }
    final out = <RankedGame, Set<String>>{};
    for (final MapEntry(key: (account, game), value: minutes) in sums.entries) {
      if (minutes >= rankedMinutes) {
        (out[game] ??= {}).add(account);
      }
    }
    return out;
  }
}

List<Object?> _list(Object? value) =>
    value is List<Object?> ? value : const <Object?>[];

/// The rankings counted on [day], of the games that [accounts] accounts or more
/// count for (L-5.10-52).
///
/// Of [sources], only what has the use `rankings` in effect is read, from a user
/// who was told [accounts] or fewer (L-5.10-49). [names] are the library's
/// games, the only ones ranked: those that are equal come in the order of their
/// names. [downloads] count for the devices with the use `downloads` too; `null`
/// says that the activity does not go back to the first day of the period, and
/// there is then no `most-downloaded`.
Rankings countRankings(
  Iterable<RankingSource> sources, {
  required int accounts,
  required DateTime day,
  required Map<RankedGame, String> names,
  required Iterable<RankedDownload>? downloads,
}) {
  final agreed = [
    for (final source in sources)
      if (source.rankingsAccounts case final told?
          when told <= accounts && source.uses.contains('rankings'))
        source,
  ];
  final now = rankingPeriod(day);
  final before = rankingPeriod(day, 1);

  /// Those with enough accounts, by [worth], of which only what is above 0.
  List<RankedGame> ordered(
    Map<RankedGame, Set<String>> counted, [
    int Function(RankedGame game, int accounts)? worth,
  ]) {
    final kept = <(RankedGame, int, String)>[
      for (final MapEntry(key: game, value: who) in counted.entries)
        if (names[game] case final name? when who.length >= accounts)
          (
            game,
            worth?.call(game, who.length) ?? who.length,
            caselessKey(name),
          ),
    ]..removeWhere((ranked) => ranked.$2 <= 0);
    kept.sort((a, b) {
      final ((platformA, titleA), worthA, nameA) = a;
      final ((platformB, titleB), worthB, nameB) = b;
      return [
        worthB.compareTo(worthA),
        nameA.compareTo(nameB),
        platformA.compareTo(platformB),
        titleA.compareTo(titleB),
      ].firstWhere((order) => order != 0, orElse: () => 0);
    });
    return [for (final (game, _, _) in kept) game];
  }

  final play = _Play(agreed);
  // Whoever's document does not say all of both periods would rise, or fall,
  // for that alone
  final whole = play.whole([...before, ...now]);
  final past = play.players(before, whole);
  final installed = <RankedGame, Set<String>>{};
  for (final source in agreed) {
    for (final app in _list(source.apps)) {
      if (app case {'type': 'base', 'title_id': final String titleId}) {
        (installed[(source.platform, titleId)] ??= {}).add(source.account);
      }
    }
  }
  final got = <RankedGame, Set<String>>{};
  final devices = {
    for (final source in agreed)
      if (source.uses.contains('downloads')) (source.account, source.deviceId),
  };
  for (final download in downloads ?? const <RankedDownload>[]) {
    if (devices.contains((download.account, download.deviceId)) &&
        now.contains(weekOf(DateTime.parse(download.day)))) {
      (got[download.game] ??= {}).add(download.account);
    }
  }
  return Rankings(
    calculated: _dayOf(day),
    firstWeek: now.first,
    lastWeek: now.last,
    accounts: accounts,
    kinds: {
      'most-played': ordered(play.players(now)),
      'rising': ordered(
        play.players(now, whole),
        (game, players) => players - (past[game]?.length ?? 0),
      ),
      'most-installed': ordered(installed),
      if (downloads != null) 'most-downloaded': ordered(got),
    },
  );
}

String _dayOf(DateTime day) => DateTime.utc(
  day.year,
  day.month,
  day.day,
).toIso8601String().substring(0, 10);
