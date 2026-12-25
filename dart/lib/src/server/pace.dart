// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// Who is about to get which file.
final class PaceQuery {
  /// The file's SHA-256, lower-case hex.
  final String sha256;

  /// Its size.
  final int size;

  /// The caller's network address, as the listener gives it
  /// ([ServerRequest.remote]).
  final String? address;

  /// The caller's account; `null` for an anonymous one.
  final String? account;

  /// The caller's device; `null` for an anonymous one.
  final String? deviceId;

  /// Who asks, and for which file.
  const PaceQuery({
    required this.sha256,
    required this.size,
    this.address,
    this.account,
    this.deviceId,
  });
}

/// Says what slows the file a caller is about to get, `null` for nothing: what
/// is true at this time, and nothing in place of a guess (L-6.7-2). Whose limit
/// it is is told only to a caller with a token (L-6.7-3).
///
/// It says, and slows nothing: holding the bytes back is the application's, in
/// what its library streams. One that would rather have the client come back
/// later throws a [ServerProblem] 429 with a `Retry-After`: a client waits, and
/// does not count it as a failure (Annex B.2). Slowing the bytes and keeping
/// some coming is better (L-6.7-5).
typedef Pacer = FutureOr<Pace?> Function(PaceQuery query);

mixin _PacePart on _Core {
  Pacer? get _pacer;

  /// The [paceHeader] of a file's answer, `null` for none. A pace is a hint: one
  /// that fails is told to `onError`, and the file goes without; a
  /// [ServerProblem] is the answer.
  Future<String?> _saidPace(
    ServerRequest request,
    Caller caller,
    LibraryFile file,
  ) async {
    final pacer = _pacer;
    if (pacer == null) {
      return null;
    }
    try {
      final pace = await pacer(
        PaceQuery(
          sha256: file.sha256,
          size: file.size,
          address: request.remote,
          account: caller.name,
          deviceId: caller.deviceId,
        ),
      );
      return caller.state == CallerState.anonymous
          ? pace?.toldToAnyone.value
          : pace?.value;
    } on ServerProblem {
      rethrow;
    } on Object catch (error) {
      _failed(request, error);
      return null;
    }
  }
}
