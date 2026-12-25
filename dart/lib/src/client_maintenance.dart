// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// What a client knows of its server's maintenance (SPEC.md § 4.4), and what
// waits for its end: which families are asked nothing (L-4.4-16), and when the
// handshake is read again (L-4.4-17, L-18.2-4).

final class _Waiting {
  final Stopwatch _watch = Stopwatch()..start();

  /// Planned or under way, as the server last said; `null` without one.
  Maintenance? said;

  /// How many times it was read: who waited for the end of one sees that another
  /// call read it since.
  int reads = 0;

  double _at = 0;
  double? _again;

  /// Seconds that only go up.
  double get _now =>
      elapsedForTests?.call() ?? _watch.elapsedMicroseconds / 1e6;

  /// What the server just said of its maintenance.
  void keep(Maintenance? found) {
    said = found;
    _at = _now;
    _again = null;
    reads++;
  }

  /// The event `maintenance` came: the handshake is read again, after a [wait]
  /// of its own.
  void announced(Duration wait) {
    final due = _now + wait.inMicroseconds / 1e6;
    _again = min(due, _again ?? due);
  }

  /// In how many seconds the handshake is to be read again, 0 when it is time;
  /// `null` when nothing asks for it.
  double? get due {
    final now = said;
    final asked = now != null && now.active
        ? _at + (now.retry ?? maintenanceRetry)
        : null;
    final again = _again;
    final first = asked == null || (again != null && again < asked)
        ? again
        : asked;
    return first == null ? null : max(0, first - _now);
  }

  /// The seconds a call of [family] waits, 0 when the handshake is read first;
  /// `null` when it does not wait.
  double? holds(String? family) {
    if (family == null) {
      return null;
    }
    final again = _again;
    if (again != null && _now >= again) {
      return 0;
    }
    return maintenanceAllows(said, family, -1) ? null : due;
  }
}

bool _inMaintenance(Object error) =>
    error is ProblemException && error.kind == ProblemKind.inMaintenance;

/// The server's maintenance (SPEC.md § 4.4).
extension ClientMaintenance on Client {
  /// The maintenance, planned or under way, as the server last said; `null`
  /// without one. Its fields are the ones it may give: show `end` as a hope and
  /// `text` as plain text (L-4.4-14).
  Maintenance? get maintenance => _waiting.said;

  /// How long before [Client.handshake] is to be called again because of a
  /// maintenance, by an app that shows it: zero when it is time, `null` when
  /// nothing asks for it. Calls that wait do it by themselves.
  Duration? get handshakeDue {
    final due = _waiting.due;
    return due == null ? null : Duration(microseconds: (due * 1e6).ceil());
  }

  /// What the event `maintenance` or `turn` asks for, if [event] is one.
  void _announced(ServerEvent event) {
    if (event.event == 'maintenance') {
      final random = Uint8List(4);
      _options.entropy(random);
      final drawn = random.fold(0.0, (sum, byte) => (sum + byte) / 256);
      _waiting.announced(maintenanceWait(event.data['spread'], drawn));
    }
    if (event.event == 'turn') {
      _line.turnCame(); // the files that wait are asked for now (L-25.5-2)
    }
  }

  /// Before a call of [family]: throws the error of the maintenance when it
  /// waits (L-4.4-16); the handshake first when it is time, once for all that
  /// waits (L-4.4-17). [seen]: the call waited since that reading.
  Future<void> _enter(String? family, [int? seen]) async {
    if (seen == null && _waiting.holds(family) == null) {
      return;
    }
    final before = _asking;
    final done = Completer<void>();
    _asking = done.future; // one after the other
    await before;
    try {
      if (_waiting.reads == seen || _waiting.holds(family) == 0) {
        await handshake();
      }
      if (_waiting.holds(family) != null) {
        throw _heldBack();
      }
    } finally {
      done.complete();
    }
  }

  /// The error of a call that waits for the end of a maintenance, without asking
  /// the server.
  ProblemException _heldBack() {
    final said = _waiting.said;
    final now = Maintenance(
      active: true,
      start: said?.start,
      end: said?.end,
      text: said?.text,
      open: said?.open ?? const <String>[],
      retry: (_waiting.due ?? 0).ceil().clamp(1, maintenanceRetryLimit),
    );
    return maintenanceError(
      Problem(
        schema: schema,
        type: 'https://lantern.boreale.dev/errors/maintenance',
        title: 'Maintenance',
        status: 503,
        code: 'maintenance',
        detail: now.text,
        maintenance: now,
      ),
      now,
    );
  }

  /// The error of an answer of the server's own; its maintenance, or this
  /// device's place, is kept when it says one. A mirror's or a peer's is never the server's.
  LanternException _refusal(
    String what,
    int status,
    Headers headers,
    List<int> body,
  ) {
    final error = Client._error(what, status, headers, body);
    if (error is ProblemException && error.kind == ProblemKind.inMaintenance) {
      _waiting.keep(error.maintenance);
    }
    if (error is ProblemException && error.kind == ProblemKind.queued) {
      _line.said(error.queue);
    }
    return error;
  }

  /// [_refusal] for a file at [target], which is the server's or not: another
  /// host's says nothing of the server's maintenance.
  LanternException _fileRefusal(
    String target,
    String what,
    int status,
    Headers headers,
    List<int> body,
  ) => onOrigin(target, _server)
      ? _refusal(what, status, headers, body)
      : Client._error(
          what,
          status,
          headers,
          status == 503 ? const <int>[] : body,
        );

  /// Waits for the end of the maintenance that stopped the file at [target], as
  /// [ClientOptions.onMaintenance] says; throws [error] otherwise. A server that
  /// is off meanwhile is waited for too.
  Future<void> _waitOver(
    String sha256,
    String target,
    ProblemException error,
  ) async {
    final family = _fileFamily(target);
    final sleep = sleepForTests ?? Future<void>.delayed;
    const second = Duration(seconds: 1);
    var said = error;
    while (await _waitsFor(said)) {
      final seen = _waiting.reads;
      // It did not answer: a whole wait again
      final late = _waiting.holds(family) == 0;
      // An event may say meanwhile that it is over
      bool over() =>
          _waiting.reads != seen || (!late && _waiting.holds(family) == 0);
      var left = Duration(seconds: said.retryAfter ?? maintenanceRetry);
      for (; left > Duration.zero && !over(); left -= second) {
        _hear(Heard(sha256, Source.server, null, left));
        await sleep(second);
      }
      try {
        return await _enter(family, seen);
      } on ProblemException catch (again) {
        if (_inMaintenance(again)) {
          said = again;
        } else if (again.status != 429 && again.status < 500) {
          rethrow;
        }
      } on TransportException {
        // The same maintenance, until the server says otherwise
      } on UnexpectedResponseException {
        // The same
      }
    }
    throw said;
  }

  Future<bool> _waitsFor(ProblemException said) async {
    final ask = _options.onMaintenance;
    try {
      return ask != null && await ask(said.maintenance!);
    } on Object catch (error, stack) {
      throw _Stopped(error, stack);
    }
  }

  /// The family of a call; `null` for one that no maintenance closes.
  String? _familyOf(_Call call) {
    final url = call.url;
    if (call.wellKnown) {
      return null;
    }
    if (url == null) {
      return familyOfRoute(
        call.path,
        waits: call.query.any((q) => q.$1 == 'wait'),
      );
    }
    return call.file ? _fileFamily(url) : _familyAt(url);
  }

  /// The family of an address of the server's; `null` for one that no
  /// maintenance closes, or of another host.
  String? _familyAt(String address) {
    final base = _base;
    if (base == null || !onOrigin(address, _server)) {
      return null;
    }
    final Uri(:path, :query) = Uri.parse(address);
    final prefix = '$base/v1/';
    return path.startsWith(prefix)
        ? familyOfRoute(
            path.substring(prefix.length),
            waits: query.split('&').any((q) => q.split('=').first == 'wait'),
          )
        : null;
  }

  /// The family of the address a document gives for a file: `library` for one of
  /// the server's that is not below the base.
  String? _fileFamily(String address) =>
      onOrigin(address, _server) ? _familyAt(address) ?? 'library' : null;
}
