// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// The line for the server's files (SPEC.md § 25): where this device stands in
// it, when it may ask for a file again, and which of the downloads that wait
// does it for all.

/// How long a download that waits sleeps before it looks again: the event `turn`
/// may come meanwhile, or another download have asked for all.
const Duration _lineLook = Duration(seconds: 1);

/// A download that may wait in the line.
final class _Taker {
  /// What it throws when the application does not wait.
  ProblemException? gaveUp;
}

/// What a download that waits sees of the line at one time: [left] is in how
/// many seconds the server is asked again, zero for the one that asks now, for
/// all that wait (L-25.5-3).
typedef _Standing = ({QueuePlace? place, int reads, bool told, double left});

final class _Line {
  /// Seconds that only go up.
  final double Function() _now;

  _Line(this._now);

  /// As the server last said; `null` when nothing makes this device wait.
  QueuePlace? place;

  /// How many times it was read: a download sees that another one read it since.
  int _reads = 0;

  /// How many downloads wait.
  int waiting = 0;

  /// The event `turn` came: a file may be asked for now.
  bool _told = false;
  double _again = 0;

  /// The download that asks for all.
  _Taker? _asker;

  /// What the server just said.
  void said(QueuePlace? found) {
    place = found;
    _told = false;
    _reads++;
    if (found != null && found.state == queueWaiting) {
      _again = _now() + (found.retry ?? queueRetry);
    }
    // When all would wait again, one asks first
    if (found == null || found.state != queueFull) {
      _asker = null;
    }
  }

  void turnCame() => _told = true;

  /// Before [who] asks for a file: `null` when it may. Who gets a time of zero
  /// asks for all, until [said], [served] or [release].
  _Standing? look(_Taker who) {
    _Standing now(double left) =>
        (place: place, reads: _reads, told: _told, left: left);
    if (_asker != null && _asker != who) {
      return now(1);
    }
    if (place?.state != queueWaiting) {
      if (place?.state == queueFull) {
        _asker = who;
      }
      return null;
    }
    final left = _again - _now();
    if (!_told && left > 0) {
      return now(left);
    }
    _asker = who;
    return now(0);
  }

  /// The server sends [who] a file: nobody waits any more.
  void served(_Taker who) {
    final last = place;
    if (_asker == who || (last != null && last.state != queueWaiting)) {
      place = null;
      _told = false;
      _asker = null;
      _reads++;
    }
  }

  /// The server did not answer who asked for all: later, another time.
  void putOff(int seconds) {
    _again = _now() + seconds;
    _told = false;
    _asker = null;
  }

  /// [who] has done asking, whatever came of it.
  void release(_Taker who) {
    if (_asker == who) {
      _asker = null;
    }
  }
}

bool _isQueued(Object error) =>
    error is ProblemException && error.kind == ProblemKind.queued;

/// The line for the server's files (SPEC.md § 25).
extension ClientQueue on Client {
  /// Where this device stands in the line for the server's files, as the server
  /// last said; `null` when nothing makes it wait. Show its `position` and its
  /// `wait`, a hint in seconds, when they are there (Annex B.24).
  QueuePlace? get place => _line.place;

  /// Where this device stands now, on a server that offers `queue` (SPEC.md
  /// § 25.2): [queueFree], [queueFull] (a file asked now would wait),
  /// [queueWaiting] or [queueTurn]. It takes no place. `null` for a state this
  /// library does not know.
  Future<QueuePlace?> queuePlace() => _askLine(_Call('queue', '/queue'));

  /// Has this device's place go before the others, for one of the account's
  /// `passes`: only when its user just asked for it, for this wait (L-25.5-8).
  /// Nothing is used when it has priority already; throws a
  /// [ProblemKind.conflict] without a place, or without a pass left.
  Future<QueuePlace?> useQueuePass() =>
      _askLine(_Call('queue', '/queue/pass')..method = 'PUT');

  /// Gives this device's place, or its turn, back: a download was cancelled, or
  /// came from elsewhere (L-25.5-6).
  Future<void> leaveQueue() async {
    await _send(
      _Call('queue', '/queue')
        ..method = 'DELETE'
        ..statuses = const <int>[]
        ..emptyStatuses = const <int>[204],
    );
    _line.said(null);
  }

  Future<QueuePlace?> _askLine(_Call call) async {
    final said = _document(
      (await _send(call)).body,
      call.what,
      QueuePlace.fromJson,
    );
    final found = readQueuePlace(said);
    _line.said(found);
    return found;
  }

  /// Whether the file at [target] is the server's, and waits in its line as
  /// [ClientOptions.onQueue] says.
  bool _queues(String target) =>
      _options.onQueue != null && _fileFamily(target) != null;

  /// Before the bytes of the file at [target] are asked of the server: waits
  /// until this device may ask (L-25.5-2), however long, the app told of each
  /// place it is given. One download asks for all (L-25.5-3): [who], until the
  /// answer came or [_Line.release]. [others] may give the file too: a server
  /// that is away is then not waited for.
  Future<void> _waitTurn(
    _Taker who,
    String sha256,
    String target, {
    bool others = false,
  }) async {
    if (!_queues(target)) {
      return;
    }
    final sleep = sleepForTests ?? Future<void>.delayed;
    int? seen;
    _line.waiting++;
    try {
      while (true) {
        final now = _line.look(who);
        if (now == null) {
          return;
        }
        final place = now.place;
        if (place != null && place.state == queueWaiting && now.reads != seen) {
          seen = now.reads;
          if (!await _waitsInLine(place)) {
            throw await _giveUp(who, place);
          }
          continue; // the app may have taken its time
        }
        if (now.left > 0) {
          final left = Duration(microseconds: (now.left * 1e6).ceil());
          _hear(Heard(sha256, Source.server, null, left));
          await sleep(left < _lineLook ? left : _lineLook);
        } else if (now.told || !await _askAgain(others)) {
          return;
        }
      }
    } finally {
      _line.waiting--;
    }
  }

  Future<bool> _waitsInLine(QueuePlace place) async {
    try {
      return await _options.onQueue!(place);
    } on Object catch (error, stack) {
      throw _Stopped(error, stack);
    }
  }

  /// Asks where this device stands, for all that wait; `false` when the file's
  /// own answer will say.
  Future<bool> _askAgain(bool others) async {
    var after = queueRetry;
    try {
      await queuePlace();
      return true;
    } on ProblemException catch (error) {
      if (_inMaintenance(error) || (others && error.status >= 500)) {
        rethrow;
      }
      if (error.status != 429 && error.status < 500) {
        return false;
      }
      after = (error.retryAfter ?? 0).clamp(after, maintenanceRetryLimit);
    } on TransportException {
      if (others) {
        rethrow;
      }
      // It did not answer
    } on PinMismatchException {
      rethrow;
    } on LanternException {
      return false;
    }
    _line.putOff(after);
    return true;
  }

  /// The error of a file whose app does not wait. The place goes back, unless
  /// another download waits with it.
  Future<ProblemException> _giveUp(_Taker who, QueuePlace place) async {
    if (_line.waiting <= 1) {
      try {
        await leaveQueue();
      } on LanternException {
        // The server forgets a silent device's place by itself
      }
    }
    return who.gaveUp = queuedError(
      Problem(
        schema: schema,
        type: 'https://lantern.boreale.dev/errors/queued',
        title: 'Waiting for its turn',
        status: 503,
        code: 'queued',
        queue: place,
      ),
      place,
    );
  }
}
