// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A server's maintenance, as a client reads it (SPEC.md § 4.4).
///
/// A maintenance is no failure: the app shows the library it keeps, says until
/// when (`end`, no promise) in the server's own words (`text`, as plain text),
/// and forgets nothing: no token, no pinned key, no queue (L-4.4-15). `Client`
/// does the rest: it calls no family that waits before the server said so, reads
/// the handshake again first, once for all that waits, and takes files up where
/// they stopped.
library;

import 'generated/models.dart' show Maintenance;
import 'limits.dart' show utf8Length;

/// The `retry` of a maintenance under way that gives none a client reads, in
/// seconds.
const int maintenanceRetry = 600;

/// The longest `retry`, in seconds.
const int maintenanceRetryLimit = 3600;

/// The most its `text` holds, in bytes.
const int maintenanceTextLimit = 512;

/// The most families its `open` names.
const int maintenanceOpenLimit = 32;

/// The `spread` of an event that gives none a client reads, in seconds.
const int _defaultSpread = 60;

final RegExp _time = RegExp(
  r'^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d{1,9})?Z$',
);

/// The family of a route's first segment below `<base>/v1/`.
const Map<String, String> _families = <String, String>{
  'apps': 'library',
  'files': 'library',
  'grants': 'peers',
  'chunks': 'deltas',
  'media': 'titles',
  'uploads': 'saves',
  'app-backups': 'app_backups',
  'changes': 'changes',
  'events': 'events',
  'sync': 'sync',
  'titles': 'titles',
  'homebrew': 'homebrew',
  'sections': 'sections',
  'cheats': 'cheats',
  'saves': 'saves',
  'telemetry': 'telemetry',
  'requests': 'requests',
  'account': 'account',
  'messages': 'messages',
  'pickups': 'pickups',
  'queue': 'queue',
  'offline': 'offline',
  'groups': 'groups',
  'pairing': 'pairing',
  'admin': 'admin',
};

/// The time of [text] in Unix seconds; `null` when it is not one of the
/// protocol's, or of no day.
double? _moment(String? text) {
  final parts = text == null ? null : _time.firstMatch(text);
  if (parts == null) {
    return null;
  }
  final [year, month, day, hour, minute, second] = [
    for (var i = 1; i <= 6; i++) int.parse(parts[i]!),
  ];
  final at = DateTime.utc(year, month, day, hour, minute, second);
  // DateTime reads 30 February as 2 March, and 25:00 as 01:00 the next day
  if (at.month != month ||
      at.day != day ||
      at.hour != hour ||
      at.minute != minute ||
      at.second != second) {
    return null;
  }
  return at.millisecondsSinceEpoch / 1000 + double.parse('0${parts[7] ?? ''}');
}

/// What a client reads of a document's `maintenance`, [now] by the server's
/// clock (Unix seconds): `null` when it is absent or cannot be read, and without
/// the fields that are not of their form, an `end` that is past included
/// (L-4.4-14). One under way always has its `open` and its `retry`.
Maintenance? readMaintenance(Maintenance? said, double now) {
  final start = _moment(said?.start);
  if (said == null || (start == null && !said.active)) {
    return null;
  }
  final end = _moment(said.end);
  final text = said.text;
  final open = said.open;
  final retry = said.retry;
  return Maintenance(
    active: said.active,
    start: start == null ? null : said.start,
    end: end != null && end > now && (start == null || end > start)
        ? said.end
        : null,
    text:
        text != null &&
            text.isNotEmpty &&
            utf8Length(text) <= maintenanceTextLimit
        ? text
        : null,
    open: !said.active
        ? null
        : open != null && open.length <= maintenanceOpenLimit
        ? List<String>.unmodifiable(open)
        : const <String>[],
    retry: !said.active
        ? null
        : retry != null && retry >= 1 && retry <= maintenanceRetryLimit
        ? retry
        : maintenanceRetry,
  );
}

/// Whether a client may call a route of [family], [waited] seconds after it read
/// [maintenance] (as [readMaintenance] gave it, `null` included), without its
/// user asking (L-4.4-16).
bool maintenanceAllows(
  Maintenance? maintenance,
  String family, [
  double waited = 0,
]) =>
    maintenance == null ||
    !maintenance.active ||
    (maintenance.open?.contains(family) ?? false) ||
    waited >= (maintenance.retry ?? maintenanceRetry);

/// How long to wait, once the event `maintenance` came, before the handshake is
/// read again: [random] (0 to 1) of its [spread] (SPEC.md § 18.2), so that a
/// server's consoles do not all come at once.
Duration maintenanceWait(Object? spread, double random) {
  final seconds =
      spread is int && spread >= 0 && spread <= maintenanceRetryLimit
      ? spread
      : _defaultSpread;
  return Duration(milliseconds: (seconds * 1000 * random).round());
}

/// The family of a [route], by its path below `<base>/v1/`; `null` for one that
/// no maintenance closes (the handshake, the server's icon) or that this library
/// does not know. [waits]: `changes` asked with `wait`, a long poll.
String? familyOfRoute(String route, {bool waits = false}) {
  final first = route
      .split('/')
      .firstWhere((s) => s.isNotEmpty, orElse: () => '');
  return first == 'changes' && waits ? 'events' : _families[first];
}
