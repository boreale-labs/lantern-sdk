// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a server asks for (SPEC.md § 5.10), and where a pairing stands
/// (§ 5.2), on the client's side.
///
/// A server's owner may **propose** a choice of telemetry, a section or a use,
/// or **require** it: the handshake says so to every caller in `asks`, before
/// any token. A client then asks its user before it asks for a code:
///
/// ```dart
/// const reads = ['system', 'play'];
/// var plan = pairingPlanOf(await client.handshake(), reads);
/// if (plan.why == 'older') {
///   // this server requires what this version does not know: update the app
/// } else if (plan.screen case final screen?) {
///   // the server requires something: the screen first
///   final accepted = await show(screen); // empty when they refused
///   plan = pairingPlanOf(await client.handshake(), reads, accepted);
/// }
/// if (plan.pair) {
///   final pairing = await client.pair("Lea's Switch", ['library'],
///       agreed: plan.agreed);
/// }
/// ```
///
/// A server may also require a **service** (§ 5.12), `app_backups` or `saves`
/// (it may propose `groups`, never require it):
/// [servicesPlan] says what to ask first, of the services the app offers, and
/// `agreedServices` is what goes with the pairing:
///
/// ```dart
/// final services = servicesPlanOf(hello, ['saves'], accepted);
/// if (plan.pair && services.pair) {
///   await client.pair("Lea's Switch", scopes,
///       agreed: plan.agreed, agreedServices: services.agreedServices);
/// }
/// ```
///
/// While the code is shown, `Pairing.progress` says the state in words and the
/// seconds left ([pairingState] is the rule behind it).
library;

import 'generated/models.dart' show Asks, Handshake;
import 'json.dart' show JsonObject;
import 'telemetry.dart' show telemetrySections, telemetryUses;

/// The services of SPEC.md § 5.12 that this version knows.
const List<String> lanternServices = <String>[
  'app_backups',
  'saves',
  'telemetry',
  'messages',
  'groups',
];

/// Those that may be required: telemetry says its own in `asks.telemetry`,
/// messages admit no level, and `groups` may only be proposed.
const List<String> requirableServices = <String>['app_backups', 'saves'];

/// The longest life of a code, in seconds (SPEC.md § 5.2): an `expires` beyond
/// it is not read.
const int pairingCodeLife = 600;

/// The states a client shows while a device pairs: the first two while it
/// waits, the others once it is over.
const List<String> pairingStates = <String>[
  'waiting',
  'seen',
  'paired',
  'refused',
  'expired',
  'ended',
];

/// What a client reads of `asks`: the choices of telemetry that the server
/// requires and those it proposes, among the ones this version knows, and
/// [older]: whether it requires one that this version does not know, in
/// telemetry or in a member that came later (L-5.10-71).
final class AsksRead {
  /// The choices the server requires, in the specification's order.
  final List<String> required;

  /// The choices the server proposes, in the specification's order.
  final List<String> proposed;

  /// Whether the server requires a choice that this version does not know.
  final bool older;

  /// What a client reads of `asks`.
  const AsksRead({
    this.required = const <String>[],
    this.proposed = const <String>[],
    this.older = false,
  });
}

const List<String> _known = <String>[...telemetrySections, ...telemetryUses];

List<String> _strings(Object? value) => value is List<Object?>
    ? value.whereType<String>().toList()
    : const <String>[];

/// `asks` as JSON: of an [Asks], of the JSON object itself, or nothing.
Map<String, Object?> _document(Object? asks) => switch (asks) {
  final Asks said => said.toJson(),
  final Map<Object?, Object?> said => <String, Object?>{
    for (final MapEntry(:key, :value) in said.entries)
      if (key is String) key: value,
  },
  _ => const <String, Object?>{},
};

Map<String, Object?>? _object(Object? value) => value is Map<Object?, Object?>
    ? <String, Object?>{
        for (final MapEntry(:key, :value) in value.entries)
          if (key is String) key: value,
      }
    : null;

/// [asks] as a client reads it, from the handshake's (`Handshake.asks`) or
/// from a problem's (`ProblemException.asks`), as an [Asks] or as its JSON;
/// nothing is asked where it is `null`. What is not known and not required is
/// skipped.
AsksRead readAsks(Object? asks) {
  var required = const <String>[];
  var proposed = const <String>[];
  var older = false;
  for (final MapEntry(key: member, value: said) in _document(asks).entries) {
    if (member == 'services') {
      continue; // read by servicesPlan() (§ 5.12)
    }
    final object = _object(said);
    final wanted = object?['required'];
    if (member != 'telemetry' || object == null) {
      older = older || (wanted is List<Object?> && wanted.isNotEmpty);
      continue;
    }
    final needed = _strings(wanted);
    final offeredToo = _strings(object['proposed']);
    final named = [
      ..._strings(object['sections']),
      ..._strings(object['uses']),
    ];
    final offered = _known.where(named.contains).toList();
    older = older || needed.any((c) => !_known.contains(c));
    required = offered.where(needed.contains).toList();
    proposed = [
      for (final c in offered)
        if (offeredToo.contains(c) && !needed.contains(c)) c,
    ];
  }
  return AsksRead(required: required, proposed: proposed, older: older);
}

/// What a client asks before the code, where the server requires something
/// (L-5.10-69): [required], the lines it marks and locks, saying that to
/// refuse one is not to use this server; [unread], the required sections that
/// this app does not read, which are not asked and are no refusal; [proposed],
/// the lines that may start at "Yes", saying that the server proposes them;
/// [optional], the others, which start at "No" as before.
final class AsksScreen {
  /// The required choices that this app asks for.
  final List<String> required;

  /// The required sections that this app does not read.
  final List<String> unread;

  /// The choices that the server proposes.
  final List<String> proposed;

  /// The other choices.
  final List<String> optional;

  /// With the choice `history` on the screen: the days it is kept, `null`
  /// without a limit, which the screen says. 0 where history is not on it.
  final int? historyDays;

  /// With the choice `rankings` on the screen: how many accounts a game needs
  /// to be in a list (absent in `asks`, 1: L-5.10-47). `null` otherwise.
  final int? rankingsAccounts;

  /// A screen.
  const AsksScreen({
    required this.required,
    required this.unread,
    required this.proposed,
    required this.optional,
    this.historyDays = 0,
    this.rankingsAccounts,
  });

  /// As the specification's vectors write it (`vectors/asks.json`).
  JsonObject toJson() => <String, Object?>{
    'required': required,
    'unread': unread,
    'proposed': proposed,
    'optional': optional,
    if (historyDays != 0) 'history_days': historyDays,
    'rankings_accounts': ?rankingsAccounts,
  };
}

/// What a client does before it asks for a code (L-5.10-69 to L-5.10-72).
final class PairingPlan {
  /// What to ask first; `null` where the server requires nothing and the
  /// client asks once paired, as before.
  final AsksScreen? screen;

  /// Whether it asks for a code now.
  final bool pair;

  /// What it sends with the request (`Client.pair`'s `agreed`); `null` for
  /// nothing.
  final List<String>? agreed;

  /// Why it never will: `older` (the server requires a choice that this
  /// version does not know: say that the app is older than what this server
  /// asks) or `refused` (its user refused a required choice: no code is asked
  /// for, and nothing is sent, L-5.10-70). `null` otherwise.
  final String? why;

  /// A plan.
  const PairingPlan({this.screen, required this.pair, this.agreed, this.why});
}

/// The plan, from the handshake's [asks] (an [Asks] or its JSON; `null`:
/// absent), the sections its app [reads], and its user's [answer] on the
/// screen: the choices they accepted, an empty list when they refused, `null`
/// while they have not answered.
///
/// Nothing is agreed to before the act that closes the screen (L-5.10-7), and
/// `agreed` is sent only after it, to a server that requires something
/// (L-5.10-72).
PairingPlan pairingPlan(
  Object? asks,
  Iterable<String> reads, [
  Iterable<String>? answer,
]) {
  final said = readAsks(asks);
  if (said.older) {
    return const PairingPlan(pair: false, why: 'older');
  }
  if (said.required.isEmpty) {
    return const PairingPlan(pair: true);
  }
  final telemetry =
      _object(_document(asks)['telemetry']) ?? const <String, Object?>{};
  final sections = _strings(telemetry['sections']);
  final uses = _strings(telemetry['uses']);
  final read = reads.toSet();
  final mine = [
    for (final c in _known)
      if ((sections.contains(c) && read.contains(c)) || uses.contains(c)) c,
  ];
  final needed = said.required.where(mine.contains).toList();
  final days = telemetry['history_days'];
  final accounts = telemetry['rankings_accounts'];
  final screen = AsksScreen(
    required: needed,
    unread: [
      for (final c in said.required)
        if (!mine.contains(c)) c,
    ],
    proposed: said.proposed.where(mine.contains).toList(),
    optional: [
      for (final c in mine)
        if (!said.required.contains(c) && !said.proposed.contains(c)) c,
    ],
    // null: without a limit, which the screen says
    historyDays: mine.contains('history') ? (days is int ? days : null) : 0,
    rankingsAccounts: mine.contains('rankings')
        ? (accounts is int && accounts >= 1 ? accounts : 1)
        : null,
  );
  if (answer == null) {
    return PairingPlan(screen: screen, pair: false);
  }
  final accepted = answer.toSet();
  if (!needed.every(accepted.contains)) {
    return PairingPlan(screen: screen, pair: false, why: 'refused');
  }
  return PairingPlan(screen: screen, pair: true, agreed: needed);
}

/// [pairingPlan] for the handshake a client read, with or without a token.
PairingPlan pairingPlanOf(
  Handshake hello,
  Iterable<String> reads, [
  Iterable<String>? answer,
]) => pairingPlan(hello.asks, reads, answer);

/// What a client asks before the code, where a service that its app offers is
/// required (L-5.12-6): [required], the lines it marks, saying that to refuse
/// one is not to use this server; [proposed], those that may be shown as made,
/// saying that the server proposes them; [optional], the others.
final class ServicesScreen {
  /// The required services that the app offers.
  final List<String> required;

  /// Those the server proposes.
  final List<String> proposed;

  /// The others.
  final List<String> optional;

  /// A screen.
  const ServicesScreen({
    required this.required,
    required this.proposed,
    required this.optional,
  });

  /// As the specification's vectors write it (`vectors/asks.json`).
  JsonObject toJson() => <String, Object?>{
    'required': required,
    'proposed': proposed,
    'optional': optional,
  };
}

/// What a client does of `asks.services` before it asks for a code (L-5.12-6
/// to L-5.12-8). A client asks for a code when this plan and [pairingPlan]
/// both say so.
final class ServicesPlan {
  /// What to ask first; `null` where nothing that the app offers is required.
  final ServicesScreen? screen;

  /// Whether it asks for a code now.
  final bool pair;

  /// What it sends with the request (`Client.pair`'s `agreedServices`); `null`
  /// for nothing.
  final List<String>? agreedServices;

  /// Why it never will: `older` (the server requires a service that this
  /// version does not know) or `refused` (its user refused a required one).
  /// `null` otherwise.
  final String? why;

  /// A plan.
  const ServicesPlan({
    this.screen,
    required this.pair,
    this.agreedServices,
    this.why,
  });
}

/// The plan, from the handshake's [asks] (an [Asks] or its JSON; `null`:
/// absent), the services its app [offers] (those it has and asks the scope of),
/// and its user's [answer] on the screen: the services they accepted, an empty
/// list when they refused, `null` while they have not answered. A service in
/// `proposed` that this version does not know is skipped; one in `required`, or
/// that admits no requirement, means an app older than the server (L-5.12-7).
///
/// Nothing is sent for `saves`, `app_backups` or `groups` before an act of its user for
/// this server, proposed or required (L-5.12-3): that is the app's to hold,
/// each service on its own (L-5.12-5).
ServicesPlan servicesPlan(
  Object? asks,
  Iterable<String> offers, [
  Iterable<String>? answer,
]) {
  final said =
      _object(_document(asks)['services']) ?? const <String, Object?>{};
  final required = _strings(said['required']);
  final proposed = _strings(said['proposed']);
  if (required.any((s) => !requirableServices.contains(s))) {
    return const ServicesPlan(pair: false, why: 'older');
  }
  final offered = offers.toSet();
  final mine = requirableServices.where(offered.contains).toList();
  final needed = mine.where(required.contains).toList();
  if (needed.isEmpty) {
    return const ServicesPlan(pair: true);
  }
  final screen = ServicesScreen(
    required: needed,
    proposed: [
      for (final s in mine)
        if (proposed.contains(s) && !needed.contains(s)) s,
    ],
    optional: [
      for (final s in mine)
        if (!needed.contains(s) && !proposed.contains(s)) s,
    ],
  );
  if (answer == null) {
    return ServicesPlan(screen: screen, pair: false);
  }
  final accepted = answer.toSet();
  if (!needed.every(accepted.contains)) {
    return ServicesPlan(screen: screen, pair: false, why: 'refused');
  }
  return ServicesPlan(screen: screen, pair: true, agreedServices: needed);
}

/// [servicesPlan] for the handshake a client read, with or without a token.
ServicesPlan servicesPlanOf(
  Handshake hello,
  Iterable<String> offers, [
  Iterable<String>? answer,
]) => servicesPlan(hello.asks, offers, answer);

/// What a client shows while a device pairs (L-5.2-21).
final class PairingProgress {
  /// One of [pairingStates], to say in words.
  final String state;

  /// The seconds left to the code; `null` once it is over.
  final int? left;

  /// What a client shows.
  const PairingProgress(this.state, [this.left]);

  /// Whether the client stops polling: it says which end it was, and offers a
  /// new code.
  bool get over => state != 'waiting' && state != 'seen';

  @override
  bool operator ==(Object other) =>
      other is PairingProgress && other.state == state && other.left == left;

  @override
  int get hashCode => Object.hash(state, left);

  @override
  String toString() => left == null ? state : '$state, $left s left';
}

/// What a client shows from a poll's [status] and its body ([doc], `null`
/// without one), and [left], the seconds it counts itself since the last
/// `expires` it read (L-5.2-19 to L-5.2-21). A `202` without a body, or with a
/// state that this version does not know, is `waiting`; an `expires` that
/// cannot be (not 0 to 600) is not read, and the client keeps its own count. A
/// `410` says `refused` or `expired` when the server told, `ended` otherwise.
PairingProgress pairingState(int status, [Object? doc, int? left]) {
  final said = _object(doc) ?? const <String, Object?>{};
  if (status == 200) {
    return const PairingProgress('paired');
  }
  if (status == 410) {
    return PairingProgress(switch (said['pairing']) {
      'refused' => 'refused',
      'expired' => 'expired',
      _ => 'ended',
    });
  }
  final seconds = said['expires'];
  if (seconds is int && seconds >= 0 && seconds <= pairingCodeLife) {
    left = seconds;
  }
  if (left != null && left <= 0) {
    return const PairingProgress('expired');
  }
  return PairingProgress(said['state'] == 'seen' ? 'seen' : 'waiting', left);
}
