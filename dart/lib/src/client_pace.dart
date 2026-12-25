// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// What slows a file while it is read (SPEC.md § 6.7, Annex B.2): what its
// server or its mirror says of itself, and the waits they ask for.

/// What [ClientOptions.onPace] is given of a file: what its source says of
/// itself with the bytes it begins to send, or that it asked to come back later.
///
/// A hint for people: show it once the app saw for itself that it waits for the
/// network (SPEC.md § 6.7).
final class Heard {
  /// The file's SHA-256.
  final String sha256;

  /// Who said it. What a peer gave is not told in telemetry (L-5.10-59).
  final Source source;

  /// What it says; `null` when it says nothing.
  final Pace? pace;

  /// How long until it is asked again; zero when its bytes begin.
  final Duration wait;

  /// What was heard.
  const Heard(this.sha256, this.source, this.pace, [this.wait = Duration.zero]);
}

/// What [ClientOptions.onPace] threw: no other source is asked. It never leaves
/// the client, which throws what it holds ([_told]).
final class _Stopped implements Exception {
  final Object error;
  final StackTrace stack;
  const _Stopped(this.error, this.stack);
}

/// Runs [read], and throws what [ClientOptions.onPace] threw as it threw it.
Future<T> _told<T>(Future<T> Function() read) async {
  try {
    return await read();
  } on _Stopped catch (stopped) {
    Error.throwWithStackTrace(stopped.error, stopped.stack);
  }
}

extension on Client {
  /// How long a server is waited for: not at all without an `onPace`, as nobody
  /// could stop the wait.
  Duration get _patience =>
      _options.onPace == null ? Duration.zero : _options.patience;

  void _hear(Heard heard) {
    try {
      _options.onPace?.call(heard);
    } on Object catch (error, stack) {
      throw _Stopped(error, stack);
    }
  }

  /// Tells the app what [source] says with the bytes of [response], whose body
  /// is dropped when the app stops the download.
  void _begins(String sha256, Source source, Response response) {
    final pace = Pace.parse(response.headers[paceHeader]);
    try {
      _hear(
        Heard(
          sha256,
          source,
          source == Source.server ? pace : pace?.toldToAnyone,
        ),
      );
    } on _Stopped {
      _drop(response);
      rethrow;
    }
  }

  /// Waits [seconds], as [source] asked, the app told of it every second.
  Future<void> _pause(
    String sha256,
    Source source,
    Pace? pace,
    double seconds,
  ) async {
    Duration time(double seconds) =>
        Duration(microseconds: (seconds * 1e6).ceil());
    final sleep = sleepForTests ?? Future<void>.delayed;
    for (var left = seconds; left > 0; left -= 1) {
      _hear(Heard(sha256, source, pace, time(left)));
      await sleep(time(min(left, 1)));
    }
  }
}
