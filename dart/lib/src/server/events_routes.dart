// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The scopes of which a caller must hold one to read events (SPEC.md § 18.2).
/// The most a stream keeps for a caller that does not read it (SPEC.md § 18.4).
const int _streamQueueMax = 1 << 20;

final Set<String> _eventScopeSet = <String>{...eventScopes.values};

/// Events (SPEC.md § 18): the journal the server writes, the stream
/// (`GET <base>/v1/events`) and the long poll (`GET <base>/v1/changes?wait=`).
extension _EventRoutes on LanternServer {
  /// What changed in the library (the event `library`); an open request whose
  /// title now has apps is done (SPEC.md § 11).
  Future<void> _libraryChanged(List<LibraryChange> changes) async {
    if (changes.isEmpty) {
      return;
    }
    _hub?.emit('library', const {}, _token, changes: changes);
    final store = _requests;
    if (store != null) {
      await _requestsLock.run(() => _settleRequests(store));
    }
  }

  /// A token of `changes` and of events: the journal's position now and the
  /// event's place.
  String _token(int seq) => _forms.seal('s', {
    'e': _lib.journal?.epoch ?? '',
    'n': _lib.journal?.position ?? 0,
    'h': _hub?.epoch ?? '',
    'v': seq,
  });

  /// The event a stream or a long poll starts after: [since]'s, or now's; 400
  /// for one never given, 410 for one too old.
  int _eventStart(String? since) {
    final hub = _hub!;
    if (since == null) {
      return hub.seq;
    }
    final raw = _forms.open('s', since);
    if (raw is! Map<String, Object?>) {
      throw ServerProblem.badRequest(
        'Unknown event id: one this server never gave.',
      );
    }
    final seq = raw['v'];
    if (seq is! int) {
      throw ServerProblem.badRequest('Unknown event id.');
    }
    if (raw['h'] != hub.epoch || seq < hub.floor) {
      throw ServerProblem.gone(
        'This id is too old: read again, then connect without it.',
      );
    }
    if (seq > hub.seq) {
      throw ServerProblem.badRequest('Unknown event id.');
    }
    return seq;
  }

  /// The events after [after] that [caller] may see (SPEC.md § 18.2), each
  /// with its data for them.
  Future<List<(HubEvent, Map<String, Object?>)>> _visible(
    ServerRequest request,
    Caller caller,
    String? platform,
    int after,
  ) async {
    final out = <(HubEvent, Map<String, Object?>)>[];
    _Hider? hider;
    for (final e in _hub!.after(after)) {
      if (e.event == 'shutdown' || e.event == 'ready') {
        continue;
      }
      if (e.event == 'maintenance') {
        out.add((e, e.data)); // whatever the caller's scopes
        continue;
      }
      if (e.event == 'message') {
        // To the account, with its own count, and to the administration
        final data = caller.state == CallerState.frozen
            ? null
            : _visibleMessage(caller, e);
        if (data != null) {
          out.add((e, data));
        }
        continue;
      }
      final scope = e.audience.scope ?? eventScopes[e.event];
      // The event `request` also goes to the scope admin, whoever's request it
      // is (SPEC.md § 11, L-11-6)
      final adminSees = e.event == 'request' && caller.scopes.contains('admin');
      if (scope == null ||
          !(caller.scopes.contains(scope) || adminSees) ||
          caller.state == CallerState.frozen) {
        continue;
      }
      if (e.event == 'turn') {
        final mine = _turnFor(_lineKey(request, caller), e);
        if (mine != null) {
          out.add((e, mine));
        }
        continue;
      }
      final user = e.audience.user;
      if (user != null && user != caller.name && !adminSees) {
        continue;
      }
      final eventPlatform = e.audience.platform;
      if (platform != null &&
          eventPlatform != null &&
          eventPlatform != platform) {
        continue;
      }
      final titleId = e.audience.titleId;
      if (caller.ratingCap != null &&
          titleId != null &&
          eventPlatform != null) {
        hider ??= await _hider(caller);
        if (hider.hides(eventPlatform, titleId)) {
          continue;
        }
      }
      if (e.event == 'library') {
        final families = <String>{};
        final platforms = <String>{};
        for (final c in e.changes) {
          if (platform != null && c.platform != platform) {
            continue;
          }
          if (caller.ratingCap != null) {
            hider ??= await _hider(caller);
            if (c.titleId != null && hider.hides(c.platform, c.titleId!)) {
              continue;
            }
            if (c.ratings != null && hider.hidesRated(c.ratings)) {
              continue;
            }
          }
          families.add(c.family);
          platforms.add(c.platform);
        }
        if (families.isEmpty) {
          continue;
        }
        out.add((
          e,
          {
            'schema': docs.schema,
            'families': families.toList()..sort(),
            'platforms': platforms.toList()..sort(),
          },
        ));
        continue;
      }
      out.add((
        e,
        adminSees && user != null ? {...e.data, 'user': user} : e.data,
      ));
    }
    return out;
  }

  /// Whether a stream's caller may still read events (SPEC.md § 18.1,
  /// L-18.1-8): its token not revoked, its account not frozen nor gone. The
  /// signature was checked when the stream opened: it is not checked again.
  Future<Caller?> _stillAllowed(ServerRequest request, Caller known) async {
    try {
      final caller = await _caller(request, signed: false);
      _allow(caller, 'events');
      return caller;
    } on ServerProblem catch (problem) {
      // Accounts that cannot be read refuse nobody
      return problem.maintenance == null ? null : known;
    }
  }

  /// What a caller's event slots are counted against: its token (a hash of
  /// the header) or its address.
  String _slotKey(ServerRequest request) {
    final authorization = request.headers['Authorization'];
    return authorization != null && authorization.isNotEmpty
        ? 't:${sha256Hex(utf8.encode(authorization))}'
        : 'a:${_unmap(request.remote)}';
  }

  /// A slot of `key`, for a stream or a waiting long poll (SPEC.md § 18.4):
  /// 429 beyond `limits.event_streams`. Returns what frees it, which frees it
  /// once whatever the number of calls.
  void Function() _takeSlot(String key, EventOptions options) {
    final held = _openStreams[key] ?? 0;
    if (held >= options.streams) {
      throw ServerProblem.slowDown(
        options.heartbeat < 5 ? options.heartbeat : 5,
        'At most ${options.streams} event streams at once for a token '
        '(SPEC.md § 18.4).',
      );
    }
    _openStreams[key] = held + 1;
    var released = false;
    return () {
      if (released) {
        return;
      }
      released = true;
      final n = (_openStreams[key] ?? 1) - 1;
      if (n <= 0) {
        _openStreams.remove(key);
      } else {
        _openStreams[key] = n;
      }
    };
  }

  /// `GET <base>/v1/events` (SPEC.md § 18.1): the stream.
  Future<ServerReply> _events(ServerRequest request, Caller caller) async {
    final hub = _hub!;
    final options = _eventOptions!;
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final lastId = request.headers['Last-Event-ID']?.trim();
    final since =
        q['since'] ?? (lastId == null || lastId.isEmpty ? null : lastId);
    var last = _eventStart(since);
    final release = _takeSlot(_slotKey(request), options);
    final ready = since ?? _token(last);
    final stop = Completer<void>();
    final controller = StreamController<List<int>>(
      onCancel: () {
        if (!stop.isCompleted) {
          stop.complete();
        }
        release();
      },
    );
    // What was written and not yet sent: a caller that does not read lets it
    // grow, so past the cap the stream ends and gives its slot back
    var queued = 0;
    void write(String text) {
      if (controller.isClosed) {
        return;
      }
      final bytes = utf8.encode(text);
      if (queued + bytes.length > _streamQueueMax) {
        if (!stop.isCompleted) {
          stop.complete();
        }
        release();
        unawaited(controller.close());
        return;
      }
      queued += bytes.length;
      controller.add(bytes);
    }

    Future<void> run() async {
      var current = caller;
      try {
        write('retry: ${options.retry * 1000}\n\n');
        write(sseEvent(ready, 'ready', {'schema': docs.schema}));
        final ends = DateTime.now().add(Duration(seconds: options.lifetime));
        // The heartbeat option is the longest silence promised (L-18.1-6): the
        // line leaves a fifth sooner, which leaves a slow machine and the
        // network the time to carry it
        final beating = Duration(seconds: options.heartbeat) * 0.8;
        var beat = DateTime.now();
        while (!stop.isCompleted) {
          // Asked first: what announces it is then told, and is among the events
          // read next
          final over = _closes(current, 'events');
          maintenance.follow();
          final top = hub.seq;
          final now = _token(top);
          for (final (e, data) in await _visible(
            request,
            current,
            platform,
            last,
          )) {
            if (e.seq > top) {
              break;
            }
            write(sseEvent(e.id, e.event, data));
            beat = DateTime.now();
          }
          last = top;
          if (hub.stopping) {
            write(
              sseEvent(now, 'shutdown', {
                'schema': docs.schema,
                'retry': hub.retry,
              }),
            );
            return;
          }
          if (over) {
            return;
          }
          if (DateTime.now().difference(beat) >= beating) {
            write(': heartbeat\n\n');
            beat = DateTime.now();
          }
          if (!DateTime.now().isBefore(ends)) {
            return;
          }
          final left = beating - DateTime.now().difference(beat);
          await hub.wait(
            last,
            left < const Duration(milliseconds: 50)
                ? const Duration(milliseconds: 50)
                : left,
            stop.future,
          );
          // Before what came is written: it may be of an account made again
          // with the name of the caller's
          final still = await _stillAllowed(request, current);
          if (still == null) {
            return;
          }
          current = still;
        }
      } on Object catch (error) {
        if (!stop.isCompleted) {
          _onError?.call(request, error);
        }
      } finally {
        release();
        if (!controller.isClosed) {
          await controller.close();
        }
      }
    }

    unawaited(run());
    final headers = Headers()
      ..set('Content-Type', 'text/event-stream; charset=utf-8')
      ..set('Cache-Control', 'no-store')
      ..set('X-Accel-Buffering', 'no')
      ..set('Vary', 'Authorization, Lantern-Platform');
    return ServerReply(
      200,
      headers,
      LiveBody(
        controller.stream.map((chunk) {
          queued -= chunk.length;
          return chunk;
        }),
      ),
    );
  }

  /// `GET <base>/v1/changes?since=&wait=` (SPEC.md § 18.3): the events after
  /// `since` that the caller may see, as soon as one comes or `wait` ran out.
  Future<ServerReply> _longPoll(
    ServerRequest request,
    Caller caller,
    Map<String, String> q,
    String wait,
  ) async {
    _allow(caller, 'events');
    final hub = _hub!;
    final options = _eventOptions!;
    final since = q['since'];
    if (since == null || !RegExp(r'^\d{1,9}$').hasMatch(wait)) {
      throw ServerProblem.badRequest(
        'wait is a whole number of seconds, from 0, with since '
        '(SPEC.md § 18.3).',
      );
    }
    final platform = _platformOf(request, q, false);
    final start = _eventStart(since);
    var current = caller;
    final journal = _lib.journal;
    // Of a journal that is gone, the changes since it cannot be told: 410
    int? changesAfter() =>
        journal == null || !_allows(current, _scopeOfFamily('changes'))
        ? null
        : _sincePosition(
            's',
            since,
            journal.epoch,
            journal.oldest,
            journal.position,
          );
    changesAfter();
    final seconds = int.parse(wait);
    final deadline = DateTime.now().add(
      Duration(seconds: seconds < options.wait ? seconds : options.wait),
    );
    var found = <(HubEvent, Map<String, Object?>)>[];
    var now = '';
    // A waiting poll holds a slot like a stream does, as many as a stream's
    // (SPEC.md § 18.4), counted apart.
    final release = _takeSlot('p:${_slotKey(request)}', options);
    try {
      while (true) {
        final top = hub.seq;
        now = _token(top);
        found = [
          for (final f in await _visible(request, current, platform, start))
            if (f.$1.seq <= top) f,
        ];
        final left = deadline.difference(DateTime.now());
        if (found.isNotEmpty || left <= Duration.zero || hub.stopping) {
          break;
        }
        await hub.wait(top, left);
        // Its token may no longer hold: told nothing of what came since
        current = await _caller(request, signed: false);
        _allow(current, 'events');
      }
    } finally {
      release();
    }
    var added = <App>[];
    var removed = <String>[];
    if (changesAfter() case final after?) {
      final changes = await journal!.appChanges(after, platform);
      final hider = await _hider(current);
      added = [
        for (final a in changes.added)
          if (a.platform != 'web' && !hider.hides(a.platform, a.titleId))
            _complete(a),
      ];
      removed = changes.removed;
    }
    final doc = Changes(
      schema: docs.schema,
      added: added,
      removed: removed,
      since: found.isEmpty ? now : found.last.$1.id,
    ).toJson();
    doc['events'] = [
      for (final (e, data) in found)
        {'id': e.id, 'event': e.event, 'data': data},
    ];
    final reply = await _jsonReply(request, 200, doc);
    reply.headers.set('Cache-Control', 'no-store');
    reply.headers.remove('ETag');
    return reply;
  }
}
