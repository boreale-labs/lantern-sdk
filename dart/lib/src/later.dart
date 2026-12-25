// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The waits a server or a mirror asks for while a file is read (Annex B.2):
/// a `429`, or a `503` with `Retry-After`, is a wait and not a failure.
library;

import 'dart:math';

import 'problem.dart';
import 'transfers.dart';

/// Waits in place of `Future.delayed`, in the tests: nobody waits there.
Future<void> Function(Duration time)? sleepForTests;

/// The seconds a maintenance is waited for by, in the tests.
double Function()? elapsedForTests;

/// Whether [error] is an answer that asks to come back later. The end of a
/// maintenance is waited for as the app says, however long (SPEC.md § 4.4).
bool isLater(Object error) =>
    error is ProblemException &&
    error.kind != ProblemKind.inMaintenance &&
    (error.status == 429 || (error.status == 503 && error.retryAfter != null));

final class _Wait {
  /// When it ends, by the clock.
  final double until;

  /// How many were asked for in a row, and their seconds in all.
  final int times;
  final double asked;
  final Pace? pace;
  const _Wait(this.until, this.times, this.asked, this.pace);
}

/// Who asked to come back later, and when. The wait is what `Retry-After` says,
/// or longer: it doubles each time, from a second to a minute, with some jitter.
final class Later {
  /// How long the server is waited for, without a byte.
  final Duration patience;

  /// Seconds that only go up.
  final double Function() _clock;
  final Map<String, _Wait> _waits = <String, _Wait>{};
  final Random _random = Random();

  /// Nobody asked for anything yet.
  Later(this.patience, this._clock);

  /// The seconds to leave [url] alone; `null` when [error] asks for no wait,
  /// and for the [server]'s own, or any when [patient], once it asked for more
  /// than [patience]: when to come back is then the caller's to say.
  double? holds(
    String url,
    Object error, {
    required bool server,
    bool patient = false,
  }) {
    if (error is! ProblemException || !isLater(error)) {
      return null;
    }
    final before = _waits[url];
    final times = before?.times ?? 0;
    final wait = max(
      min(60, 1 << times) * (1 + _random.nextDouble() / 4),
      (error.retryAfter ?? 0).toDouble(),
    );
    final asked = (before?.asked ?? 0) + wait;
    if ((server || patient) && asked * 1e6 > patience.inMicroseconds) {
      return null;
    }
    // A mirror and a peer know no account (L-6.7-6)
    final pace = server ? error.pace : error.pace?.toldToAnyone;
    _waits[url] = _Wait(_clock() + wait, min(times + 1, 6), asked, pace);
    return wait;
  }

  /// The seconds before [url] may be asked again.
  double left(String url) {
    final wait = _waits[url];
    return wait == null ? 0 : max(0, wait.until - _clock());
  }

  /// What [url] said of itself when it asked for its last wait.
  Pace? pace(String url) => _waits[url]?.pace;

  /// Bytes came from [url].
  void came(String url) => _waits.remove(url);
}
