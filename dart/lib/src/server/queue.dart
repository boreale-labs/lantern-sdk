// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The line for a server's files (SPEC.md § 25): what `ServerOptions.queue`
/// asks.
library;

import 'dart:async';

import '../generated/models.dart' show QueuePlace;

/// Who asks.
final class LineCaller {
  /// Names its device, and holds no address nor token: it can be kept, and given
  /// to `LanternServer.turnCame`.
  final String key;

  /// The account, whose places are served in turn (L-25.3-3); `null` for a
  /// caller without a token.
  final String? account;

  /// The paired device's id; `null` for a caller without a token.
  final String? deviceId;

  /// The caller's network address, as `PaceQuery`'s.
  final String? address;

  /// Who asks.
  const LineCaller({
    required this.key,
    this.account,
    this.deviceId,
    this.address,
  });
}

/// What a caller asks for.
final class LineFile {
  /// The file's SHA-256, lower-case hex.
  final String sha256;

  /// Its size.
  final int size;

  /// How many bytes of it are to be sent.
  final int length;

  /// Whether its client can wait.
  final bool canWait;

  /// A file asked for.
  const LineFile({
    required this.sha256,
    required this.size,
    required this.length,
    required this.canWait,
  });
}

/// An application's line. A server whose bytes are too few for all who want them
/// serves some at a good speed, while the others wait and are told where they
/// stand. Who waits, for how long and who goes first are the application's: the
/// server decides nothing. It asks before it sends the bytes of an app or of a
/// homebrew, says what it was told, and is told by `LanternServer.turnCame` that
/// a turn has come.
///
/// What the application sees to:
///
/// - A device has one place, whatever it opens: [LineCaller.key] names it
///   (L-25.3-1).
/// - [LineFile.canWait] is false for a client older than the line. It takes its
///   place like another, but is never told: the bytes are sent, and holding them
///   back until its turn is the application's, in what its library streams, as
///   for the pace (L-25.1-5, `Pacer`). So is knowing when an answer ended.
/// - An answer that began goes on to its end (L-25.1-6). `keep` holds a place
///   whose device is silent, and a maintenance does not count in it (L-25.3-4,
///   L-25.3-6): `LanternServer.maintenance` says when there is one.
/// - Nothing of the others is told but `position` and `wait` (L-25.1-9,
///   L-25.4-5). `passes` is the account's own.
///
/// A `ServerProblem` it throws is the answer. When [place] fails otherwise, the
/// failure goes to `ServerOptions.onError` and the file is sent.
abstract interface class FileLine {
  /// Asked when a device wants the bytes of a file, which takes a place when it
  /// has to wait: `null` when they are sent now.
  FutureOr<QueuePlace?> place(LineCaller caller, LineFile file);

  /// Where a device stands. It takes no place, and keeps the one it has
  /// (L-25.2-2).
  FutureOr<QueuePlace> look(LineCaller caller);

  /// Gives its place or its turn back, if it has one.
  FutureOr<void> leave(LineCaller caller);

  /// Has its place go before the others, for one of its account's passes, and
  /// none when it does already (L-25.4-1). `null` when it has no place, when its
  /// turn has come, or when no pass is left.
  FutureOr<QueuePlace?> usePass(LineCaller caller);
}
