// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The system version a package asks of the device (SPEC.md § 6.1
/// `min_system`, Annex A.1): what a client says before it downloads a package
/// the device's system is too old for, and when it may refuse it. Test
/// vectors: `vectors/min-system.json`.
library;

import 'error.dart';
import 'generated/models.dart' show MinSystem;

/// What a client does about an app's `min_system` on a device (L-6.1-8,
/// L-6.1-9).
enum SystemDecision {
  /// Nothing to say.
  ok,

  /// Say so before the download: a floor the server worked out, never a reason
  /// to refuse.
  warn,

  /// Say so: the package states this version itself (`exact`), so the client
  /// may refuse it.
  refusable,
}

/// What [checkMinSystem] found.
final class SystemCheck {
  /// What to do.
  final SystemDecision decision;

  /// What to tell the user, with both versions: `system 18.1.0 or later; this
  /// device has 17.0.2`. Empty for [SystemDecision.ok].
  final String says;

  const SystemCheck._(this.decision, this.says);

  @override
  String toString() => 'SystemCheck($decision)';
}

const SystemCheck _ok = SystemCheck._(SystemDecision.ok, '');

final RegExp _dotted = RegExp(r'^[0-9]+(\.[0-9]+){0,3}$');

int _compare(String a, String b) {
  final pa = [for (final p in a.split('.')) BigInt.parse(p)];
  final pb = [for (final p in b.split('.')) BigInt.parse(p)];
  for (var i = 0; i < pa.length || i < pb.length; i++) {
    final c = (i < pa.length ? pa[i] : BigInt.zero).compareTo(
      i < pb.length ? pb[i] : BigInt.zero,
    );
    if (c != 0) {
      return c;
    }
  }
  return 0;
}

/// Compares an app's [want] (`min_system`) with the device's system version
/// [device], dotted (`18.1.0`), in the profile's own numbering. A client that
/// cannot read the device's version (`null`), or an app with no `min_system` or
/// one whose version is not dotted, says nothing and installs as it would
/// without the field (SPEC.md § 6.1).
SystemCheck checkMinSystem(MinSystem? want, String? device) {
  if (want == null ||
      device == null ||
      !_dotted.hasMatch(want.version) ||
      !_dotted.hasMatch(device) ||
      _compare(device, want.version) >= 0) {
    return _ok;
  }
  return SystemCheck._(
    want.exact ? SystemDecision.refusable : SystemDecision.warn,
    'system ${want.version} or later; this device has $device',
  );
}

/// The dotted version a Switch `RequiredSystemVersion` reads as (SPEC.md
/// Annex A.1): the major version in bits 26 to 31, the minor in bits 20 to 25,
/// the micro in bits 16 to 19; the release step of the low 16 bits is no part
/// of it. `null` for a value below 65536 (it asks nothing) or not a 32-bit
/// integer.
String? systemVersionFromPacked(int value) {
  if (value < 0x10000 || value > 0xffffffff) {
    return null;
  }
  return '${value ~/ 0x4000000}.${(value ~/ 0x100000) % 64}.'
      '${(value ~/ 0x10000) % 16}';
}

/// Told, before a download, that the device's system is below an app's
/// `min_system`, with the words to show (both versions). Answers `false` to
/// stop ([SystemTooOldException]); anything else goes on.
typedef SystemAsk = Future<bool?> Function(SystemCheck check);

/// Checks [want] against [system] before anything is downloaded (L-6.1-8): says
/// so through [onSystem], and throws a [SystemTooOldException] when it answers
/// `false`, or when there is none to ask and the version is exact (L-6.1-9:
/// never for `exact: false` alone).
Future<void> checkSystemBeforeDownload(
  MinSystem? want,
  String? system,
  SystemAsk? onSystem,
) async {
  final check = checkMinSystem(want, system);
  if (check.decision == SystemDecision.ok) {
    return;
  }
  final go = onSystem == null ? null : await onSystem(check);
  if (go == false ||
      (onSystem == null && check.decision == SystemDecision.refusable)) {
    throw SystemTooOldException(check.says);
  }
}
