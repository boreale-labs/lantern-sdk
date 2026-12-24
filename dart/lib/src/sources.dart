// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The sources of a grant (SPEC.md § 19.7): mirrors that serve a file to the
/// holder of a grant, which a server names in the grant's answer, in the order
/// to try them.
///
/// A source is trusted for nothing: the size, the SHA-256 and the chunk index
/// are the server's, and the server is always the last source. What a client
/// decides of them is here, without any input or output: which it may try
/// ([usableSources]), over which connection it sends the grant
/// ([sourceTrusted]), what it does of an answer ([afterSource]), which it takes
/// when it measures several ([chooseSource]), and what it remembers of them for
/// an hour ([MirrorMemory]). `Client.downloadVia` does all of it with
/// `Sources.sourceTransport`; a server names them with `PeersOptions.sources`.
library;

import 'error.dart';
import 'generated/models.dart' show GrantSource;
import 'http.dart' show originOf;
import 'peers.dart' show lowerHex, mirrorAllowed, mirrorsLimit;

/// The sources of a grant, at most (SPEC.md § 13).
const int sourcesLimit = mirrorsLimit;

/// The sources a client measures, at most (SPEC.md § 19.7, L-19.7-20).
const int measuredLimit = 3;

/// How busy a mirror is, as its server says it.
const List<String> loads = <String>['low', 'medium', 'high'];

/// A source that lied is not tried for another file before this many seconds
/// (L-19.7-10).
const int liarSeconds = 3600;

/// A client leaves a source for its slowness at most once in this many seconds
/// (L-19.7-22).
const int changeSeconds = 60;

/// The mirrors a [MirrorMemory] keeps, at most.
const int _memoryLimit = 256;

bool _https(String url) => url.toLowerCase().startsWith('https:');

/// Whether a client may try [source] (L-19.7-5): an address of a mirror's form
/// (§ 19.2) and, when it has an `spki`, 64 digits of lower-case hex and HTTPS.
bool sourceUsable(GrantSource source) {
  final spki = source.spki;
  return mirrorAllowed(source.url) &&
      (spki == null || (_https(source.url) && lowerHex(spki)));
}

/// Of a grant answer's `sources`, those a client may try, in their order
/// (L-19.7-5, [sourceUsable]). The others are skipped, one with a wrong `spki`
/// (`null` included) never read as one without; none for anything that is not
/// a list. A `load` this library does not know is dropped, and its source kept.
List<GrantSource> usableSources(Object? value) => [
  if (value is List<Object?>)
    for (final item in value.take(sourcesLimit)) ?_usable(item),
];

GrantSource? _usable(Object? item) {
  if (item is! Map<Object?, Object?>) {
    return null;
  }
  final fields = <Object?, Object?>{...item};
  if (fields.containsKey('spki') && fields['spki'] is! String) {
    return null;
  }
  if (!loads.contains(fields['load'])) {
    fields.remove('load');
  }
  try {
    final source = GrantSource.fromJson(fields);
    return sourceUsable(source) ? source : null;
  } on FormatException {
    return null;
  }
}

/// The reader of a grant's `sources`: source by source, so that one a client
/// cannot use costs neither the others nor the grant.
List<GrantSource>? readGrantSources(Object? value, String where) =>
    value is List<Object?> ? usableSources(value) : null;

/// Whether the grant may go to [source] over this connection (L-19.7-6):
/// [presented] is the fingerprint of the certificate it shows (`null` over
/// plain HTTP), [vouched] whether the CA store accepts it for that name. An
/// `spki` stands in for the CA store; without one the store alone decides, and
/// nobody is asked (L-19.7-18).
bool sourceTrusted(
  GrantSource source,
  String? presented, {
  required bool vouched,
}) {
  if (!_https(source.url)) {
    return true;
  }
  final spki = source.spki;
  return spki == null ? vouched : presented == spki;
}

/// What a client does of a source's answer.
enum AfterSource {
  /// The bytes match: keep them.
  keep,

  /// They do not: drop them, and this source for this file (L-19.7-9).
  drop,

  /// The grant may have expired: ask the server for another, once.
  grant,

  /// Go on with the next source, the server last (L-19.7-11).
  next,
}

/// What a client does of a source's answer: [status] is `null` when it did not
/// answer or stopped, [intact] whether what it sent matched its SHA-256.
AfterSource afterSource(int? status, {required bool intact}) =>
    switch (status) {
      200 || 206 => intact ? AfterSource.keep : AfterSource.drop,
      403 => AfterSource.grant,
      _ => AfterSource.next,
    };

/// The place of the source a client that measures reads from (L-19.7-21):
/// [rates] are the bytes per second of the first ones (three at most), `null`
/// for one that failed, [loads] what the server says of each. The first that
/// answers, unless others are at least twice as fast and not under a high load:
/// then the fastest. `null` when all failed.
int? chooseSource(List<String?> loads, List<num?> rates) {
  int? first;
  int? best;
  for (var i = 0; i < rates.length && i < measuredLimit; i++) {
    final rate = rates[i];
    if (rate == null) {
      continue;
    }
    if (first == null) {
      first = i;
      continue;
    }
    final busy = i < loads.length && loads[i] == 'high';
    if (!busy &&
        rate >= 2 * rates[first]! &&
        (best == null || rate > rates[best]!)) {
      best = i;
    }
  }
  return best ?? first;
}

final class _Known {
  double? lied;
  double? rate;
  double measured = 0;
}

/// What a client learnt of its server's mirrors, for an hour, told to nobody:
/// which one lied (L-19.7-10) and how fast each was from here. Keep one per
/// server for as long as the application runs: the clients of that server may
/// share it.
final class MirrorMemory {
  final double Function() _clock;
  // In the order of their last use: the oldest is forgotten first
  final Map<String, _Known> _mirrors = <String, _Known>{};

  /// An empty memory. [clock] counts its hour, and the sources' speed: seconds
  /// that only go up.
  MirrorMemory({double Function()? clock}) : _clock = clock ?? _stopwatch();

  static double Function() _stopwatch() {
    final watch = Stopwatch()..start();
    return () => watch.elapsedMicroseconds / 1e6;
  }

  /// Its clock's time, in seconds.
  double get now => _clock();

  /// The mirror an address is on: its scheme, host and port.
  static String _originOf(String url) {
    try {
      return originOf(url).toString();
    } on DocumentException {
      return url;
    }
  }

  _Known _note(String url) {
    final origin = _originOf(url);
    final known = _mirrors.remove(origin) ?? _Known();
    _mirrors[origin] = known;
    if (_mirrors.length > _memoryLimit) {
      _mirrors.remove(_mirrors.keys.first);
    }
    return known;
  }

  /// The mirror at [url] gave other bytes than its server's.
  void lied(String url) => _note(url).lied = now;

  /// Whether the mirror at [url] lied within the hour.
  bool banned(String url) {
    final lied = _mirrors[_originOf(url)]?.lied;
    return lied != null && now - lied < liarSeconds;
  }

  /// The mirror at [url] gave [rate] bytes per second.
  void measured(String url, double rate) => _note(url)
    ..rate = rate
    ..measured = now;

  /// The bytes per second the mirror at [url] gave within the hour; `null` when
  /// it is not known.
  double? rate(String url) {
    final known = _mirrors[_originOf(url)];
    return known != null && now - known.measured < liarSeconds
        ? known.rate
        : null;
  }
}
