// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The line for the files (SPEC.md § 25): what [ServerOptions.queue] is asked,
/// and what is said of it.
extension _QueueRoutes on LanternServer {
  /// What the line knows a caller by: its device, else its token, else the
  /// address it calls from (SPEC.md § 25.2).
  String _lineKey(ServerRequest request, Caller caller) {
    final id = caller.deviceId;
    return id != null
        ? 'd:$id'
        : 'h:${sha256Hex(utf8.encode('$uid ${_slotKey(request)}')).substring(0, 32)}';
  }

  LineCaller _lineCaller(ServerRequest request, Caller caller) => LineCaller(
    key: _lineKey(request, caller),
    account: caller.name,
    deviceId: caller.deviceId,
    address: request.remote,
  );

  /// What a device is told of a turn: its own alone, without the key.
  Map<String, Object?>? _turnFor(String key, HubEvent event) =>
      event.data['key'] == key
      ? {'schema': docs.schema, 'hold': event.data['hold']}
      : null;

  /// Asks the line before [length] bytes of a file: throws the 503 that says its
  /// place to a client that can wait. `true`: the caller waits, but its client
  /// cannot, and gets the bytes (L-25.1-5).
  Future<bool> _inLine(
    ServerRequest request,
    Caller caller,
    LibraryFile file,
    int length,
  ) async {
    final line = queue;
    if (line == null) {
      return false;
    }
    final waits = canWaitInQueue(request.headers[queueHeader]);
    final QueuePlace? place;
    try {
      place = await line.place(
        _lineCaller(request, caller),
        LineFile(
          sha256: file.sha256,
          size: file.size,
          length: length,
          canWait: waits,
        ),
      );
    } on ServerProblem {
      rethrow;
    } on Object catch (error) {
      _failed(request, error);
      return false;
    }
    if (place == null || place.state != queueWaiting) {
      return false;
    }
    if (waits) {
      throw ServerProblem.queued(_placeOf(place));
    }
    return true;
  }

  /// What is said of a place (SPEC.md § 25.1, § 25.2): only what goes with its
  /// state and is of its form. One that waits always has its `retry` and its
  /// `keep`, twice as long at least.
  static QueuePlace _placeOf(QueuePlace place, [int? schema]) {
    final said = readQueuePlace(place);
    if (said == null) {
      throw StateError(
        'the state of a place is free, full, waiting or turn, '
        'not "${place.state}"',
      );
    }
    final keep = said.keep;
    return QueuePlace(
      schema: schema,
      state: said.state,
      position: said.position,
      wait: said.wait,
      retry: said.retry,
      keep: keep == null
          ? null
          : [keep, 60, 2 * (said.retry ?? queueRetry)].reduce(max),
      priority: (said.priority ?? false) ? true : null,
      passes: said.passes,
    );
  }

  /// `GET` and `DELETE <base>/v1/queue`: where the caller's device stands, and
  /// giving its place back.
  Future<ServerReply> _queueRoute(ServerRequest request, Caller caller) async {
    _query(request);
    final who = _lineCaller(request, caller);
    if (request.method != 'DELETE') {
      return _placeReply(request, await _lineOffered.look(who));
    }
    await _lineOffered.leave(who);
    final headers = Headers();
    _setCaching(headers, request);
    headers.set('Cache-Control', 'no-store');
    return ServerReply(204, headers);
  }

  /// `PUT <base>/v1/queue/pass`.
  Future<ServerReply> _queuePass(ServerRequest request, Caller caller) async {
    _query(request);
    final place = await _lineOffered.usePass(_lineCaller(request, caller));
    if (place == null) {
      throw ServerProblem(
        409,
        'conflict',
        'This device has no place to put forward, or no pass is left.',
      );
    }
    return _placeReply(request, place);
  }

  /// It may have been removed since the route was found.
  FileLine get _lineOffered =>
      queue ?? (throw ServerProblem.notFound('No such route on this server.'));

  Future<ServerReply> _placeReply(
    ServerRequest request,
    QueuePlace place,
  ) async {
    final reply = await _jsonReply(
      request,
      200,
      _placeOf(place, docs.schema).toJson(),
    );
    reply.headers
      ..set('Cache-Control', 'no-store') // it is of the moment (L-25.2-4)
      ..remove('ETag');
    return reply;
  }
}
