// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The line for a server's files, as a client reads it (SPEC.md § 25,
/// vectors/queue.json).
///
/// A server that cannot send its files to everyone at a good speed has some
/// devices wait, and tells each its place. It is no failure: the download begins
/// by itself when its turn comes. `ClientOptions.onQueue` has a client wait, and
/// the server's side is `FileLine`.
library;

import 'generated/models.dart' show QueuePlace;

/// The header by which a client says that it can wait its turn.
const String queueHeader = 'Lantern-Queue';

/// Its value.
const String queueCanWait = '?1';

/// The seconds before a client asks again, when an answer does not say.
const int queueRetry = 60;

/// The least a turn waits for its device, in seconds (the event `turn`, SPEC.md
/// § 18.2).
const int queueHoldLeast = 10;

/// The most it waits for it.
const int queueHoldMost = 600;

/// The state of a [QueuePlace]: a file asked now is sent.
const String queueFree = 'free';

/// A file asked now would wait.
const String queueFull = 'full';

/// This device waits.
const String queueWaiting = 'waiting';

/// Its turn has come.
const String queueTurn = 'turn';

/// An Item of RFC 9651 that is a true boolean; its parameters, of which none is
/// known, are passed over.
final RegExp _yes = RegExp(r'^\?1 *(?:;[\x20-\x7e]*)?$');

/// Whether a request's [header] `Lantern-Queue` says that its client can wait.
bool canWaitInQueue(String? header) =>
    header != null && _yes.hasMatch(header.trim());

/// What a client reads of its place (L-25.5-5): `null` when it is absent or of a
/// state this library does not know, and without the fields that are not of their
/// form or do not go with its state. A place that waits always has its `retry`,
/// its `keep` and its `priority`.
QueuePlace? readQueuePlace(QueuePlace? said) =>
    said != null &&
        const {
          queueFree,
          queueFull,
          queueWaiting,
          queueTurn,
        }.contains(said.state)
    ? _kept(said, queueRetry)
    : null;

/// What a client reads of the `queue` of a 503 `queued`, whose `Retry-After` is
/// [retryAfter]: it always waits.
QueuePlace readQueued(QueuePlace? said, int? retryAfter) => _kept(
  said != null && said.state == queueWaiting
      ? said
      : const QueuePlace(state: queueWaiting),
  retryAfter == null || retryAfter < 1 ? queueRetry : retryAfter,
);

int? _within(int? n, int least, int most) =>
    n != null && n >= least && n <= most ? n : null;

QueuePlace _kept(QueuePlace said, int otherwise) {
  final waits = said.state == queueWaiting;
  final stands = waits || said.state == queueFull;
  final retry = waits ? _within(said.retry, 1, 300) ?? otherwise : null;
  return QueuePlace(
    state: said.state,
    position: stands ? _within(said.position, 1, 1000000) : null,
    wait: stands ? _within(said.wait, 0, 604800) : null,
    retry: retry,
    keep: retry == null ? null : _within(said.keep, 60, 86400) ?? 2 * retry,
    priority: waits ? said.priority ?? false : null,
    passes: _within(said.passes, 0, 1000),
  );
}

/// Whether a client may ask for a file's bytes, [waited] seconds after it read
/// [place] (as [readQueuePlace] gave it, `null` included). [told]: the event
/// `turn` came since (L-25.5-2).
bool queueAllows(QueuePlace? place, double waited, {bool told = false}) =>
    place == null ||
    place.state != queueWaiting ||
    told ||
    waited >= (place.retry ?? queueRetry);
