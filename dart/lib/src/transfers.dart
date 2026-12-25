// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What slows a download (SPEC.md § 5.10, § 6.7): the server, the network, the
/// console's own work, or its storage.
///
/// [Pace] is what a server says of itself with the bytes of a file, in the
/// header [paceHeader]: `ServerOptions.pace` sends it, and
/// `ClientOptions.onPace` hears it. [Download] is what an app measured of one
/// download, [Download.slowedBy] its cause, and [transfersSection] makes of
/// several the section `transfers` of telemetry, which leaves only for a user
/// who agreed to it (`TelemetryPlan.document`). Nothing here does input or
/// output.
library;

import 'generated/models.dart' show TelemetryTransferGroup, TelemetryTransfers;
import 'limits.dart' show utf8Length;
import 'telemetry.dart' show weekOf;

/// The header by which a server says what slows a file.
const String paceHeader = 'Lantern-Pace';

/// A longer value of [paceHeader] is read as absent, in bytes.
const int paceLimit = 256;

/// A limit ends within a week.
const Duration paceLongest = Duration(days: 7);

/// The weeks a section covers at most.
const int transferWeeks = 4;

/// What a download gave at least, in bytes, to count in a section (L-5.10-60).
const int countedBytes = 200000000;

/// How long it lasted at least, to count in a section (L-5.10-60).
const Duration countedTime = Duration(seconds: 60);

/// The words of [paceHeader].
enum PaceWord {
  /// The server holds the bytes back.
  limited,

  /// Others download too.
  busy,

  /// The file comes from a slower place.
  cold,
}

/// Whose limit it is.
enum PaceOn {
  /// The account's.
  account,

  /// The device's.
  device,
}

/// What a server says of the bytes it sends (SPEC.md § 6.7).
final class Pace {
  /// What slows them.
  final PaceWord word;

  /// Whose limit it is; `null` for the server's, and with another word than
  /// `limited`.
  final PaceOn? on;

  /// When the limit ends, in whole seconds; `null` when it does not say, and
  /// with another word than `limited`.
  final Duration? endsIn;

  /// The server holds the bytes back.
  const Pace.limited({this.on, this.endsIn}) : word = PaceWord.limited;

  /// Others download too.
  const Pace.busy() : word = PaceWord.busy, on = null, endsIn = null;

  /// The file comes from a slower place.
  const Pace.cold() : word = PaceWord.cold, on = null, endsIn = null;

  /// What a value of [paceHeader] says; `null` for no header, one that cannot
  /// be read, one too long, and a word this library does not know. A parameter
  /// it does not know, or not of its form, is left out (L-6.7-7).
  static Pace? parse(String? value) {
    if (value == null ||
        value.length > paceLimit ||
        utf8Length(value) > paceLimit) {
      return null;
    }
    final item = _item.firstMatch(value);
    switch (item?[1]) {
      case 'busy':
        return const Pace.busy();
      case 'cold':
        return const Pace.cold();
      case 'limited':
        break;
      default:
        return null;
    }
    // The last of two with one name counts (RFC 9651 § 4.2.3.2)
    final given = <String, String>{
      for (final m in _parameters.allMatches(item![2]!)) m[1]!: m[2] ?? '',
    };
    final ends = given['for'] ?? '';
    final seconds = _digits.hasMatch(ends) ? int.parse(ends) : 0;
    return Pace.limited(
      on: PaceOn.values.asNameMap()[given['on']],
      endsIn: seconds >= 1 && seconds <= paceLongest.inSeconds
          ? Duration(seconds: seconds)
          : null,
    );
  }

  /// The value of [paceHeader].
  ///
  /// Throws a [RangeError] for a limit that ends in less than a second, or in
  /// more than a week.
  String get value {
    final ends = endsIn?.inSeconds;
    if (ends != null) {
      RangeError.checkValueInInterval(ends, 1, paceLongest.inSeconds, 'endsIn');
    }
    return [
      word.name,
      if (on != null) 'on=${on!.name}',
      if (ends != null) 'for=$ends',
    ].join(';');
  }

  /// This, without whose limit it is: for a caller who has no account
  /// (L-6.7-3), and from a mirror or a peer, which know none (L-6.7-6).
  Pace get toldToAnyone => on == null ? this : Pace.limited(endsIn: endsIn);

  @override
  bool operator ==(Object other) =>
      other is Pace &&
      other.word == word &&
      other.on == on &&
      other.endsIn == endsIn;

  @override
  int get hashCode => Object.hash(word, on, endsIn);

  @override
  String toString() =>
      'Pace(${[word.name, ?on?.name, if (endsIn != null) '$endsIn'].join(', ')})';
}

final RegExp _digits = RegExp(r'^[0-9]{1,15}$');

// An Item of RFC 9651, a token and its parameters; groups 1 and 2.
const String _key = '[a-z*][a-z0-9_.*-]*';
const String _token = r"[A-Za-z*][A-Za-z0-9!#$%&'*+.^_`|~:/-]*";
const String _bare =
    r'-?[0-9]{1,12}\.[0-9]{1,3}'
    r'|-?[0-9]{1,15}'
    '|$_token'
    r'|"(?:[ !#-\[\]-~]|\\["\\])*"'
    r'|:[A-Za-z0-9+/=]*:'
    r'|\?[01]'
    r'|@-?[0-9]{1,15}'
    r'|%"(?:[ !#$&-~]|%[0-9a-f]{2})*"';
const String _parameter = ';[ ]*($_key)(?:=($_bare))?';
final RegExp _item = RegExp('^[ ]*($_token)((?:$_parameter)*)[ ]*\$');
final RegExp _parameters = RegExp(_parameter);

/// What a download may be slowed by, in the specification's order.
enum SlowCause {
  /// The network: bytes waited for while the server said no word.
  network,

  /// Bytes waited for while the server said `limited`.
  limited,

  /// Bytes waited for while the server said `busy`.
  busy,

  /// Bytes waited for while the server said `cold`.
  cold,

  /// The console's own work on the bytes.
  processing,

  /// Writing them.
  storage;

  /// What the time spent waiting for bytes counts as, by what the server said
  /// then.
  factory SlowCause.of(Pace? pace) => switch (pace?.word) {
    PaceWord.limited => limited,
    PaceWord.busy => busy,
    PaceWord.cold => cold,
    null => network,
  };
}

/// How a console is connected.
enum TransferLink {
  /// Over Wi-Fi.
  wifi,

  /// By a cable.
  wired,
}

/// Where a console writes.
enum TransferStorage {
  /// Its internal memory.
  internal,

  /// A memory card.
  card,
}

/// A download that ended, as its app measured it.
final class Download {
  /// The bytes that this server and the mirrors it names gave, never a peer.
  final int bytes;

  /// How long it lasted, without the pauses, the console's sleep and the waits
  /// a server asked for (`Retry-After`).
  final Duration lasted;

  /// The time of it spent on each cause ([SlowCause.of] for the bytes waited
  /// for).
  final Map<SlowCause, Duration> spent;

  /// The week it ended, by [weekOf].
  final String week;

  /// How the console was connected; `null` when that is not known or changed on
  /// the way.
  final TransferLink? link;

  /// The bars of the Wi-Fi, 0 to 3; `null` when they are not known.
  final int? bars;

  /// Where it was written; `null` when that is not known or changed on the way.
  final TransferStorage? storage;

  /// A download.
  const Download({
    required this.bytes,
    required this.lasted,
    required this.spent,
    required this.week,
    this.link,
    this.bars,
    this.storage,
  });

  /// Whether it is long enough to say something (L-5.10-60).
  bool get counts => bytes >= countedBytes && lasted >= countedTime;

  /// What took 70 % of the time or more; `null` when nothing did (L-5.10-62).
  SlowCause? get slowedBy {
    if (lasted <= Duration.zero) {
      return null;
    }
    for (final cause in SlowCause.values) {
      if ((spent[cause] ?? Duration.zero) * 10 >= lasted * 7) {
        return cause;
      }
    }
    return null;
  }

  int get _rate =>
      (bytes / (lasted.inMicroseconds / Duration.microsecondsPerSecond))
          .floor();
}

/// A whole number to two significant digits, a half up (L-5.10-61).
int _twoDigits(int n) {
  var unit = 1;
  while (n ~/ unit >= 100) {
    unit *= 10;
  }
  return (n + unit ~/ 2) ~/ unit * unit;
}

/// The lower of the two in the middle when they are even.
int _median(List<int> values) =>
    ([...values]..sort())[(values.length - 1) ~/ 2];

TelemetryTransferGroup _group(List<Download> of) {
  final Download(:link, :storage) = of.first;
  final bars = [
    if (link == TransferLink.wifi)
      for (final d in of) ?d.bars,
  ];
  final causes = [for (final d in of) d.slowedBy];
  final slowed = {
    for (final cause in SlowCause.values)
      cause.name: causes.where((c) => c == cause).length,
  }..removeWhere((_, n) => n == 0);
  return TelemetryTransferGroup(
    link: link?.name,
    bars: bars.isEmpty ? null : _median(bars),
    storage: storage?.name,
    downloads: of.length,
    rate: _twoDigits(_median([for (final d in of) d._rate])),
    slowedBy: slowed,
  );
}

/// The section `transfers` of the week of [today], by the date it shows
/// (`DateTime.now()`), and of the three before: give it to
/// `TelemetryPlan.document`, which leaves it out unless the user agreed to it.
///
/// An app may forget the downloads of earlier weeks, and those that do not
/// count ([Download.counts]). Give only what came from this server and from the
/// mirrors it names (L-5.10-59).
TelemetryTransfers transfersSection(
  Iterable<Download> downloads,
  DateTime today,
) {
  final weeks = [
    for (var ago = transferWeeks - 1; ago >= 0; ago--)
      weekOf(DateTime.utc(today.year, today.month, today.day - 7 * ago)),
  ];
  final groups = <(TransferLink?, TransferStorage?), List<Download>>{};
  for (final d in downloads) {
    if (d.counts && weeks.contains(d.week)) {
      (groups[(d.link, d.storage)] ??= []).add(d);
    }
  }
  return TelemetryTransfers(
    firstWeek: weeks.first,
    lastWeek: weeks.last,
    groups: [for (final of in groups.values) _group(of)],
  );
}
