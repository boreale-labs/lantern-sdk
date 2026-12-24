// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Telemetry (SPEC.md § 5.10): what a console tells a server about itself, once
/// its user agreed to it.
///
/// For an app, before it sends anything: a [TelemetryPlan] says what to ask its
/// user and what may leave, from what the server announces and from the
/// [TelemetryAgreement] the app keeps, and makes the document that is sent, of
/// what was agreed to and of nothing else. For whoever reads a document,
/// [minutesPlayed] tells what is not known from 0, and [readTelemetry] checks
/// one as a server must. Nothing here does input or output: the client's calls
/// are `planTelemetry`, `sendTelemetry` and their neighbours.
library;

import 'dart:typed_data';

import 'client.dart' show Entropy, secureEntropy;
import 'documents.dart' show schema;
import 'error.dart';
import 'generated/models.dart';
import 'json.dart' show JsonObject, asObject;
import 'limits.dart' show ijsonInteger, utf8Length;
import 'signatures.dart' show toBase64Url;
import 'transfers.dart'
    show SlowCause, TransferLink, TransferStorage, transferWeeks;
import 'vocabulary.dart' show coreId, isHomebrewId, word;

/// The sections this library knows, in the specification's order: a client
/// neither sends nor agrees to another (L-5.10-4).
const List<String> telemetrySections = <String>[
  'system',
  'apps',
  'homebrew',
  'play',
  'transfers',
];

/// The uses this library knows, in the specification's order.
const List<String> telemetryUses = <String>[
  'view',
  'statistics',
  'messages',
  'rankings',
  'downloads',
  'history',
];

/// One of these at least: `downloads` and `history` only add to them.
const List<String> telemetryMainUses = <String>[
  'view',
  'statistics',
  'messages',
  'rankings',
];

/// All that the use `rankings` reads of a document: accepted alone, nothing else
/// leaves nor is kept (L-5.10-44, L-5.10-45).
const List<String> rankedSections = <String>['apps', 'play'];

/// The `kind` of a section that is a ranking (SPEC.md § 6.5), in the
/// specification's order.
const List<String> rankingKinds = <String>[
  'most-played',
  'rising',
  'most-installed',
  'most-downloaded',
];

/// The weeks a document covers at most.
const int telemetryWeeks = 12;

/// The minutes of a week.
const int weekMinutes = 7 * 24 * 60;

final RegExp _consent = RegExp(r'^[A-Za-z0-9_-]{16,64}$');
final RegExp _consoleId = RegExp(r'^[A-Za-z0-9_-]{22,64}$');
final RegExp _token = RegExp(r'^[a-z0-9][a-z0-9-]{0,31}$');
final RegExp _week = RegExp(r'^([0-9]{4})-W([0-9]{2})$');

/// Whether [id] has the form of a console's id (SPEC.md § 5.10): 22 to 64
/// letters, digits, `_` and `-`.
bool isConsoleId(String id) => _consoleId.hasMatch(id);

/// Whether one of view, statistics, messages and rankings is among [uses]:
/// without one, nothing may be sent nor kept.
bool hasMainUse(Iterable<String> uses) => uses.any(telemetryMainUses.contains);

/// The sections that these [uses] read: two of them for `rankings` without
/// view, statistics nor messages.
List<String> sectionsRead(Iterable<String> uses) {
  final main = uses.where(telemetryMainUses.contains);
  return main.isNotEmpty && main.every((use) => use == 'rankings')
      ? rankedSections
      : telemetrySections;
}

/// Which of [rankingKinds] a [section] is, for an app that shows it under its
/// own words, its first app being the first of the list; `null` for any other,
/// a kind of a later version included: a shelf like another, with its title
/// (L-6.5-2). Keep the order of its `apps` in both cases (L-6.5-1).
String? rankingOf(Section section) =>
    rankingKinds.contains(section.kind) ? section.kind : null;

// Weeks.

/// The ISO 8601 week of a day, `2026-W52`, by the date [day] shows: of
/// `DateTime.now()`, the current week in this device's own time zone.
String weekOf(DateTime day) {
  // The week is that of its Thursday, and so is its year.
  final thursday = DateTime.utc(
    day.year,
    day.month,
    day.day + DateTime.thursday - day.weekday,
  );
  final first = DateTime.utc(thursday.year);
  final week = thursday.difference(first).inDays ~/ 7 + 1;
  return '${'${thursday.year}'.padLeft(4, '0')}-W${'$week'.padLeft(2, '0')}';
}

/// The Monday of a week such as `2026-W52`, midnight in UTC; `null` when there
/// is no such week.
DateTime? weekStart(String week) {
  final m = _week.firstMatch(week);
  final year = m == null ? 0 : int.parse(m[1]!);
  if (m == null || year < 1) {
    return null;
  }
  final inFirst = DateTime.utc(year, 1, 4); // always in the first week
  final monday = DateTime.utc(
    year,
    1,
    4 + DateTime.monday - inFirst.weekday + 7 * (int.parse(m[2]!) - 1),
  );
  return weekOf(monday) == week ? monday : null;
}

/// The weeks from [first] to [last], both included, in order; none when either
/// is not a week.
List<String> weeksBetween(String first, String last) {
  final start = weekStart(first);
  final end = weekStart(last);
  if (start == null || end == null) {
    return const <String>[];
  }
  return [
    for (
      var day = start;
      !day.isAfter(end);
      day = day.add(const Duration(days: 7))
    )
      weekOf(day),
  ];
}

/// What a document says of a game in a week ([minutesPlayed]).
final class Played {
  /// The minutes; `null` when they are not known.
  final int? minutes;

  /// False when the week is covered in part only.
  final bool whole;

  /// Minutes, or that they are not known.
  const Played(this.minutes, {required this.whole});
}

/// What [document] says of the game [titleId] in a [week]. A week it does not
/// cover is not known: never show it nor count it as 0 (L-5.10-17).
Played minutesPlayed(Telemetry document, String titleId, String week) {
  final play = document.play;
  final day = weekStart(week);
  final first = play == null ? null : weekStart(play.firstWeek);
  final last = play == null ? null : weekStart(play.lastWeek);
  if (play == null ||
      day == null ||
      first == null ||
      last == null ||
      day.isBefore(first) ||
      day.isAfter(last)) {
    return const Played(null, whole: false);
  }
  final whole = !(play.partial ?? const <String>[]).contains(week);
  for (final title in play.titles) {
    if (title.titleId == titleId) {
      return Played(title.weeks[week] ?? 0, whole: whole);
    }
  }
  return Played(0, whole: whole);
}

// A document, checked.

typedef _Good = bool Function(Object? value);

_Good _upTo(int top) =>
    (v) => v is num && v >= 0 && v <= top && v == v.truncateToDouble();

final _Good _integer = _upTo(ijsonInteger);

_Good _text(int limit) =>
    (v) =>
        v is String &&
        v.trim().isNotEmpty &&
        utf8Length(v) <= limit &&
        !v.codeUnits.any((c) => c < 0x20 || (c >= 0x7f && c <= 0x9f));

_Good _matches(RegExp form) =>
    (v) => v is String && form.hasMatch(v);

final _Good _version = _text(64);
final _Good _name = _text(512);
final _Good _core = _matches(coreId);
final _Good _word = _matches(word);
final _Good _agreed = _matches(_consent);
final _Good _slug = _matches(_token);

bool _homebrewId(Object? v) => v is String && isHomebrewId(v);
bool _isList(Object? v) => v is List<Object?>;
bool _isObject(Object? v) => v is Map<Object?, Object?>;
bool _isWeek(Object? v) => v is String && weekStart(v) != null;

/// Days a history is kept, `null` without a limit.
bool _isDays(Object? v) => v == null || _integer(v);

bool _positive(Object? v) => _integer(v) && v != 0;

/// The members of [value] the specification defines, checked; the others are
/// dropped (L-5.10-21).
JsonObject _fields(
  Object? value,
  String where,
  Map<String, _Good> required, [
  Map<String, _Good> optional = const <String, _Good>{},
]) {
  if (value is! Map<Object?, Object?>) {
    throw DocumentException('not an object', where);
  }
  final out = <String, Object?>{};
  for (final (members, needed) in [(required, true), (optional, false)]) {
    for (final MapEntry(:key, value: good) in members.entries) {
      if (!value.containsKey(key)) {
        if (needed) {
          throw DocumentException('no $key', where);
        }
      } else if (!good(value[key])) {
        throw DocumentException(
          'not of the form of SPEC.md § 5.10',
          '$where.$key',
        );
      } else {
        out[key] = value[key];
      }
    }
  }
  return out;
}

List<Object?> _list(Object? value, String where, [int? limit]) {
  if (value is! List<Object?> || (limit != null && value.length > limit)) {
    throw DocumentException(
      'not a list${limit == null ? '' : ' of $limit at most'}',
      where,
    );
  }
  return value;
}

List<String> _words(Object? value, String where) {
  final out = _list(value, where, 32);
  if (!out.every(_word) || out.toSet().length != out.length) {
    throw DocumentException('not lower-case words, each once', where);
  }
  return out.cast<String>().toList();
}

void _once(Iterable<Object?> ids, String where, String what) {
  if (ids.toSet().length != ids.length) {
    throw DocumentException('$what twice', where);
  }
}

JsonObject _readSystem(Object? value, String where) {
  final out = _fields(value, where, const {}, {
    'model': _slug,
    'version': _version,
    'custom': _isObject,
    'modules': _isList,
  });
  if (out.containsKey('custom')) {
    out['custom'] = _fields(
      out['custom'],
      '$where.custom',
      {'name': _slug},
      {'version': _version},
    );
  }
  if (out.containsKey('modules')) {
    final modules = _list(out['modules'], '$where.modules', 64);
    out['modules'] = [
      for (final (i, m) in modules.indexed)
        _fields(
          m,
          '$where.modules[$i]',
          {'name': _name},
          {'id': _homebrewId, 'version': _version},
        ),
    ];
  }
  return out;
}

List<JsonObject> _readApps(Object? value, String where) {
  final out = [
    for (final (i, a) in _list(value, where).indexed)
      _fields(
        a,
        '$where[$i]',
        {
          'title_id': _core,
          'app_id': _core,
          'type': _word,
          'version_code': _integer,
        },
        {'version_name': _version},
      ),
  ];
  _once(out.map((a) => a['app_id']), where, 'an app_id');
  return out;
}

List<JsonObject> _readHomebrew(Object? value, String where) {
  final out = [
    for (final (i, h) in _list(value, where).indexed)
      _fields(h, '$where[$i]', const {}, {
        'id': _homebrewId,
        'name': _name,
        'version': _version,
        'build': _integer,
        'source': (v) => v == 'server' || v == 'manual',
      }),
  ];
  if (out.any((h) => !h.containsKey('id') && !h.containsKey('name'))) {
    throw DocumentException(
      'a homebrew has its id or, without one, its name',
      where,
    );
  }
  return out;
}

JsonObject _readPlay(Object? value, String where) {
  final out = _fields(
    value,
    where,
    {'first_week': _isWeek, 'last_week': _isWeek, 'titles': _isList},
    {'partial': _isList},
  );
  final first = weekStart(out['first_week']! as String)!;
  final last = weekStart(out['last_week']! as String)!;
  final days = last.difference(first).inDays;
  if (days < 0 || days >= telemetryWeeks * 7) {
    throw DocumentException(
      'covers 1 to $telemetryWeeks weeks, first_week to last_week',
      where,
    );
  }
  bool covered(Object? week) {
    final day = week is String ? weekStart(week) : null;
    return day != null && !day.isBefore(first) && !day.isAfter(last);
  }

  final partial = _list(out['partial'] ?? const <Object?>[], '$where.partial');
  if (!partial.every(covered)) {
    throw DocumentException(
      'a week that play does not cover',
      '$where.partial',
    );
  }
  _once(partial, '$where.partial', 'a week');
  final minutes = _upTo(weekMinutes);
  final titles = <JsonObject>[];
  for (final (i, t) in _list(out['titles'], '$where.titles').indexed) {
    final at = '$where.titles[$i]';
    final title = _fields(t, at, {'title_id': _core, 'weeks': _isObject});
    final weeks = title['weeks']! as Map<Object?, Object?>;
    if (!weeks.entries.every((e) => covered(e.key) && minutes(e.value))) {
      throw DocumentException(
        'minutes, $weekMinutes at most, by week that play covers',
        '$at.weeks',
      );
    }
    titles.add(title);
  }
  _once(titles.map((t) => t['title_id']), '$where.titles', 'a title_id');
  return {...out, 'titles': titles};
}

/// A cause this library does not know is left out, with a group of a link or a
/// storage it does not know, and the rest is taken (L-5.10-63).
JsonObject _readTransfers(Object? value, String where) {
  final out = _fields(value, where, {
    'first_week': _isWeek,
    'last_week': _isWeek,
    'groups': _isList,
  });
  final first = weekStart(out['first_week']! as String)!;
  final last = weekStart(out['last_week']! as String)!;
  final days = last.difference(first).inDays;
  if (days < 0 || days >= transferWeeks * 7) {
    throw DocumentException(
      'covers 1 to $transferWeeks weeks, first_week to last_week',
      where,
    );
  }
  bool known(List<Enum> words, Object? word) =>
      word == null || words.any((w) => w.name == word);
  final groups = <JsonObject>[];
  for (final (i, g) in _list(out['groups'], '$where.groups').indexed) {
    final at = '$where.groups[$i]';
    final group = _fields(
      g,
      at,
      {'downloads': _positive, 'rate': _positive, 'slowed_by': _isObject},
      {'link': _word, 'storage': _word, 'bars': _upTo(3)},
    );
    if (!known(TransferLink.values, group['link']) ||
        !known(TransferStorage.values, group['storage'])) {
      continue;
    }
    if (group.containsKey('bars') && group['link'] != TransferLink.wifi.name) {
      throw DocumentException('bars goes with the link wifi alone', at);
    }
    final slowed = group['slowed_by']! as Map<Object?, Object?>;
    if (!slowed.entries.every((e) => _word(e.key) && _positive(e.value))) {
      throw DocumentException(
        'a number of downloads, 1 or more, by cause',
        '$at.slowed_by',
      );
    }
    final causes = {
      for (final MapEntry(key: cause, value: n) in slowed.entries)
        if (cause is String && n is num && known(SlowCause.values, cause))
          cause: n,
    };
    if (causes.values.fold<num>(0, (sum, n) => sum + n) >
        (group['downloads']! as num)) {
      throw DocumentException(
        'more downloads than the group has',
        '$at.slowed_by',
      );
    }
    groups.add({...group, 'slowed_by': causes});
  }
  _once(
    groups.map((g) => (g['link'], g['storage'])),
    '$where.groups',
    'a link and storage',
  );
  return {...out, 'groups': groups};
}

/// What a telemetry document says, checked as a server must (L-5.10-20) and
/// without what SPEC.md § 5.10 does not define (L-5.10-21), its `schema` with
/// it. Its `refused` is always there.
///
/// Throws a [DocumentException] otherwise, which names the field and says
/// nothing of what it held.
Telemetry readTelemetry(Object? document) {
  const where = 'telemetry';
  final out = _fields(
    document,
    where,
    {'consent': _agreed, 'uses': _isList, 'app': _isObject},
    {'refused': _isList},
  );
  final given = asObject(document, where);
  final uses = _words(out['uses'], '$where.uses');
  if (!hasMainUse(uses)) {
    throw const DocumentException(
      'one of view, statistics, messages and rankings at least',
      '$where.uses',
    );
  }
  out['uses'] = uses;
  if (uses.contains('rankings')) {
    final accounts = given['rankings_accounts'];
    if (!_positive(accounts)) {
      throw const DocumentException(
        'rankings needs the number of accounts its user was told',
        '$where.rankings_accounts',
      );
    }
    out['rankings_accounts'] = accounts;
  }
  if (uses.contains('history')) {
    final days = given['history_days'];
    if (!given.containsKey('history_days') || !_isDays(days) || days == 0) {
      throw const DocumentException(
        'history needs the days its user was told, or null without a limit',
        '$where.history_days',
      );
    }
    out['history_days'] = days;
  }
  final refused = _words(out['refused'] ?? const <Object?>[], '$where.refused');
  out['refused'] = refused;
  out['app'] = _fields(out['app'], '$where.app', {
    'name': _name,
    'version': _name,
  });
  for (final section in telemetrySections) {
    if (!given.containsKey(section)) {
      continue;
    }
    final at = '$where.$section';
    if (refused.contains(section)) {
      throw DocumentException('both sent and refused', at);
    }
    final value = given[section];
    out[section] = switch (section) {
      'system' => _readSystem(value, at),
      'apps' => _readApps(value, at),
      'homebrew' => _readHomebrew(value, at),
      'play' => _readPlay(value, at),
      _ => _readTransfers(value, at),
    };
  }
  return Telemetry.fromJson(out, where);
}

// The agreement.

/// 128 random bits, in base64url.
String _drawn(Entropy entropy) {
  final random = Uint8List(16);
  entropy(random);
  return toBase64Url(random);
}

/// A console's id (L-5.10-19), of 128 random bits. Draw one for each server and
/// each account of it, never from the hardware nor from the account, and keep
/// it; the apps of one author may share it on one console.
String newConsoleId([Entropy entropy = secureEntropy]) => _drawn(entropy);

/// Whether a history of [a] days is longer than one of [b], `null` being no
/// limit.
bool longerHistory(int? a, int? b) => b != null && (a == null || a > b);

/// Sections and uses of telemetry.
final class TelemetryChoice {
  /// The sections.
  final List<String> sections;

  /// The uses.
  final List<String> uses;

  /// The days a history is kept, which count only with the use `history`: 0
  /// without it, `null` for no limit, which the screen says so (L-5.10-35).
  final int? historyDays;

  /// With the use `rankings`, how many accounts a game needs to be in a list
  /// that every user of the server sees; `null` without it. The screen says
  /// both, and at 1 or 2 that others may guess who plays (L-5.10-58).
  final int? rankingsAccounts;

  /// Sections and uses.
  const TelemetryChoice({
    this.sections = const <String>[],
    this.uses = const <String>[],
    this.historyDays = 0,
    this.rankingsAccounts,
  });

  /// The days of a history count for nothing without one, nor do the accounts
  /// of the rankings.
  TelemetryChoice get _kept => TelemetryChoice(
    sections: sections,
    uses: uses,
    historyDays: uses.contains('history') ? historyDays : 0,
    rankingsAccounts: uses.contains('rankings') ? rankingsAccounts : null,
  );
}

/// What a user agreed to, for one server, one account and one app: what the app
/// keeps, and nobody else's (L-5.10-13).
///
/// Made by [TelemetryPlan.answered], and changed by [without], [taking] and
/// [ended]: an agreement never grows otherwise. Forget it when the user signs
/// out (SPEC.md § 5.10): pairing again asks again.
final class TelemetryAgreement {
  /// The word drawn when they agreed; `null` while they agreed to nothing.
  final String? consent;

  /// What the screen named.
  final TelemetryChoice told;

  /// What they accepted of it.
  final TelemetryChoice accepted;

  /// An agreement read back from what an app kept in a form of its own;
  /// without anything, that of a user who was never asked.
  const TelemetryAgreement({
    this.consent,
    this.told = const TelemetryChoice(),
    this.accepted = const TelemetryChoice(),
  });

  /// The sections agreed to.
  List<String> get sections => accepted.sections;

  /// The uses agreed to.
  List<String> get uses => accepted.uses;

  /// The days of history agreed to: 0 when there is none, `null` without a
  /// limit.
  int? get historyDays => accepted.historyDays;

  /// How many accounts a game needs to be ranked, as its user was told when
  /// they agreed to it; `null` without the use `rankings`.
  int? get rankingsAccounts => accepted.rankingsAccounts;

  /// Its user stopped these uses or sections: they are not asked again. Tell
  /// the server too, before anything else is sent: `stopTelemetry`
  /// (L-5.10-11, L-5.10-12).
  TelemetryAgreement without(Iterable<String> choices) {
    final gone = choices.toSet();
    return TelemetryAgreement(
      consent: consent,
      told: told,
      accepted: TelemetryChoice(
        sections: [
          for (final s in sections)
            if (!gone.contains(s)) s,
        ],
        uses: [
          for (final u in uses)
            if (!gone.contains(u)) u,
        ],
        historyDays: historyDays,
        rankingsAccounts: rankingsAccounts,
      )._kept,
    );
  }

  /// Its user stopped it all, here or elsewhere: the server's `410` says so
  /// (`ProblemKind.gone`, L-5.10-32).
  TelemetryAgreement ended() => without([...sections, ...uses]);

  /// With what its user stopped at the server, as [entry] says: their own
  /// choice too (L-5.10-32).
  TelemetryAgreement taking(TelemetryEntry entry) => without(entry.stopped);

  /// To keep it, on the device; [TelemetryAgreement.fromJson] reads it back.
  JsonObject toJson() => <String, Object?>{
    'schema': schema,
    'told': <String, Object?>{
      'sections': [...told.sections],
      'uses': [...told.uses],
      if (told.historyDays != 0) 'history_days': told.historyDays,
      'rankings_accounts': ?told.rankingsAccounts,
    },
    'sections': [...sections],
    'uses': [...uses],
    if (consent != null) 'consent': consent,
    if (uses.contains('history')) 'history_days': historyDays,
    if (uses.contains('rankings')) 'rankings_accounts': ?rankingsAccounts,
  };

  /// What [toJson] gave.
  ///
  /// Throws a [DocumentException] otherwise, and a [NewerSchemaException] for
  /// what a newer version wrote: nothing is agreed then, and it is not to be
  /// written over.
  factory TelemetryAgreement.fromJson(Object? data) {
    const where = 'agreement';
    final found = data is Map<Object?, Object?> ? data['schema'] : null;
    if (found is int && found > schema) {
      throw NewerSchemaException('telemetry agreement', found);
    }
    final doc = _fields(
      data,
      where,
      {'told': _isObject, 'sections': _isList, 'uses': _isList},
      {
        'schema': _integer,
        'consent': _agreed,
        'history_days': _isDays,
        'rankings_accounts': _positive,
      },
    );
    final told = _fields(
      doc['told'],
      '$where.told',
      {'sections': _isList, 'uses': _isList},
      {'history_days': _isDays, 'rankings_accounts': _positive},
    );
    int? days(JsonObject of, int? absent) => of.containsKey('history_days')
        ? (of['history_days'] as num?)?.toInt()
        : absent;
    int? accounts(JsonObject of) => (of['rankings_accounts'] as num?)?.toInt();
    final kept = days(doc, 0);
    final ranked = accounts(doc);
    return TelemetryAgreement(
      consent: doc['consent'] as String?,
      told: TelemetryChoice(
        sections: _words(told['sections'], '$where.told.sections'),
        uses: _words(told['uses'], '$where.told.uses'),
        historyDays: days(told, kept),
        rankingsAccounts: accounts(told) ?? ranked,
      ),
      accepted: TelemetryChoice(
        sections: _words(doc['sections'], '$where.sections'),
        uses: _words(doc['uses'], '$where.uses'),
        historyDays: kept,
        rankingsAccounts: ranked,
      ),
    );
  }
}

List<String> _ordered(
  List<String> every,
  List<String> some, [
  List<String> more = const <String>[],
]) => [
  for (final x in every)
    if (some.contains(x) || more.contains(x)) x,
];

/// What an app asks its user, and what it may send (L-5.10-4, L-5.10-6,
/// L-5.10-10).
///
/// Rankings of fewer accounts than its user was told are asked again, alone, and
/// left out of what is sent until they answer (L-5.10-50).
final class TelemetryPlan {
  /// What to ask the user; `null` when there is nothing to.
  final TelemetryChoice? ask;

  /// What may leave; `null` when nothing may.
  final TelemetryChoice? send;

  /// The sections the server wants that they were asked for and refused.
  final List<String> refused;

  /// The agreement it was made from.
  final TelemetryAgreement agreed;

  const TelemetryPlan._(this.ask, this.send, this.refused, this.agreed);

  /// The plan for what a server announces: the handshake's `telemetry`, `null`
  /// without the family, and `limits.telemetry_history_days`, `null` when it is
  /// absent (no limit). [agreed] is what the app kept, nothing before the
  /// first time. [rankingsAccounts] is `limits.rankings_accounts`: absent, it is
  /// read as 1, never as a safer number (L-5.10-47). [TelemetryPlan.of] takes
  /// the handshake itself.
  factory TelemetryPlan(
    HandshakeTelemetry? telemetry,
    int? historyDays, [
    TelemetryAgreement? agreed,
    int? rankingsAccounts,
  ]) {
    final old = agreed ?? const TelemetryAgreement();
    final accounts = rankingsAccounts ?? 1;
    final told = old.told;
    final wanted = _ordered(
      telemetrySections,
      telemetry?.sections ?? const <String>[],
    );
    final offered = _ordered(
      telemetryUses,
      telemetry?.uses ?? const <String>[],
    );
    final refused = [
      for (final s in wanted)
        if (told.sections.contains(s) && !old.sections.contains(s)) s,
    ];
    if (!hasMainUse(offered)) {
      return TelemetryPlan._(null, null, refused, old);
    }
    final extended =
        old.uses.contains('history') &&
        longerHistory(historyDays, old.historyDays) &&
        longerHistory(historyDays, told.historyDays); // not what they refused
    bool below(int? number) => number == null || accounts < number;
    final fewer = old.uses.contains('rankings') && below(old.rankingsAccounts);
    final again = fewer && below(told.rankingsAccounts); // nor this
    final ask = TelemetryChoice(
      sections: [
        for (final s in wanted)
          if (!told.sections.contains(s)) s,
      ],
      uses: [
        for (final u in offered)
          if (!told.uses.contains(u) ||
              (u == 'history' && extended) ||
              (u == 'rankings' && again))
            u,
      ],
      historyDays: historyDays,
      rankingsAccounts: accounts,
    )._kept;
    final uses = [
      for (final u in _ordered(offered, old.uses))
        if (u != 'rankings' || !fewer) u,
    ];
    final send = TelemetryChoice(
      sections: _ordered(_ordered(wanted, old.sections), sectionsRead(uses)),
      uses: uses,
      historyDays: old.historyDays,
      rankingsAccounts: old.rankingsAccounts,
    )._kept;
    return TelemetryPlan._(
      ask.sections.isEmpty && ask.uses.isEmpty ? null : ask,
      old.consent != null && hasMainUse(send.uses) ? send : null,
      refused,
      old,
    );
  }

  /// The plan for the handshake a client read: nothing is asked nor sent where
  /// the family is at 0.
  factory TelemetryPlan.of(Handshake hello, [TelemetryAgreement? agreed]) =>
      TelemetryPlan(
        hello.features['telemetry'] == schema ? hello.telemetry : null,
        hello.limits?.telemetryHistoryDays,
        agreed,
        hello.limits?.rankingsAccounts,
      );

  /// The agreement once the user answered what [ask] named: with [sections] and
  /// [uses], what they accepted of it; with neither, they refused, and are not
  /// asked again (L-5.10-9). What they agreed to before stands.
  ///
  /// The screen names the server, each section, each use, how long a history is
  /// kept, who reads it, and for the rankings that every user sees them and how
  /// many accounts a game needs (L-5.10-58); no choice is shown as already made;
  /// and refusing is on it too, in one act, with the same weight (L-5.10-6 to
  /// L-5.10-8).
  ///
  /// Throws a [DocumentException] when nothing was to be asked, or for what was
  /// not.
  TelemetryAgreement answered({
    List<String> sections = const <String>[],
    List<String> uses = const <String>[],
    Entropy entropy = secureEntropy,
  }) {
    final asked = ask;
    if (asked == null) {
      throw const DocumentException('there was nothing to ask', 'ask');
    }
    if (!sections.every(asked.sections.contains)) {
      throw const DocumentException(
        'only what the user was asked can be agreed to',
        'sections',
      );
    }
    if (!uses.every(asked.uses.contains)) {
      throw const DocumentException(
        'only what the user was asked can be agreed to',
        'uses',
      );
    }
    final told = agreed.told;
    return TelemetryAgreement(
      // Drawn each time they agree to something, and only then (L-5.10-14).
      consent: sections.isEmpty && uses.isEmpty
          ? agreed.consent
          : _drawn(entropy),
      told: TelemetryChoice(
        sections: _ordered(telemetrySections, told.sections, asked.sections),
        uses: _ordered(telemetryUses, told.uses, asked.uses),
        historyDays: asked.uses.contains('history')
            ? asked.historyDays
            : told.historyDays,
        rankingsAccounts: asked.rankingsAccounts ?? told.rankingsAccounts,
      ),
      accepted: TelemetryChoice(
        sections: _ordered(telemetrySections, agreed.sections, sections),
        uses: _ordered(telemetryUses, agreed.uses, uses),
        historyDays: uses.contains('history')
            ? asked.historyDays
            : agreed.historyDays,
        rankingsAccounts: uses.contains('rankings')
            ? asked.rankingsAccounts
            : agreed.rankingsAccounts,
      ),
    );
  }

  /// The document to send, of what [send] lets leave and of nothing else: a
  /// section given that its user did not agree to, or that the server does not
  /// want, is left out. `null` when nothing may be sent. A section that the app
  /// could not read stays `null`, which says that it is not known; one with
  /// nothing in it is an empty list (L-5.10-16). [transfers] is made by
  /// `transfersSection`.
  ///
  /// Throws a [DocumentException] for what a server would refuse. Never put in
  /// it a day or an hour, a user's name or which user played, a serial number,
  /// an address, a region, a language or the space left (L-5.10-18).
  Telemetry? document(
    ClientApp app, {
    TelemetrySystem? system,
    List<TelemetryApp>? apps,
    List<TelemetryHomebrew>? homebrew,
    TelemetryPlay? play,
    TelemetryTransfers? transfers,
  }) {
    final may = send;
    final consent = agreed.consent;
    if (may == null || consent == null) {
      return null;
    }
    final read = <String, Object?>{
      'system': system?.toJson(),
      'apps': apps?.map((a) => a.toJson()).toList(),
      'homebrew': homebrew?.map((h) => h.toJson()).toList(),
      'play': play?.toJson(),
      'transfers': transfers?.toJson(),
    };
    return Telemetry.fromJson(<String, Object?>{
      'schema': schema,
      ...readTelemetry(<String, Object?>{
        'consent': consent,
        'uses': may.uses,
        if (may.uses.contains('history')) 'history_days': may.historyDays,
        'rankings_accounts': ?may.rankingsAccounts,
        'refused': refused,
        'app': app.toJson(),
        for (final section in may.sections)
          if (read[section] != null) section: read[section],
      }).toJson(),
    });
  }
}
