// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// The mirrors a server names in a grant (SPEC.md § 19.7): a file read as ranges
// of one source after another, each chunk checked by the server's index as it
// comes (§ 22.5). reader.dart says what to ask and checks it, the requests are
// made here.

/// How the mirrors a grant names are reached (SPEC.md § 19.7).
/// `IoSourceTransport` does it over `dart:io`; a browser cannot check an
/// `spki`, so a web application gives a transport that refuses one.
abstract interface class SourceTransport {
  /// Sends [request] to a mirror. Over HTTPS, the certificate of the very
  /// connection is checked before a byte of the request is written (L-19.7-6):
  /// with [spki], its key must have that fingerprint, whatever its names, its
  /// dates and the CA store say; without, the CA store must vouch for it
  /// ([sourceTrusted]). Nobody is asked (L-19.7-18), no redirect is followed
  /// (L-19.7-8), and nothing is added to the request but what HTTP needs
  /// (L-19.7-7).
  ///
  /// Throws a [TransportException] or a [PinMismatchException]: the next
  /// source is tried.
  Future<Response> send(
    Request request, {
    required Duration timeout,
    String? spki,
  });
}

/// Gets a chunk of a file, checked (SPEC.md § 22.5). The next one is read once
/// it is done.
typedef ChunkWriter = Future<void> Function(Uint8List chunk);

/// What takes the bytes failed: no other source would do better.
final class _KeepFailure implements Exception {
  final Object error;
  final StackTrace stack;
  const _KeepFailure(this.error, this.stack);
}

/// A source gave its bytes too slowly: [rate] of them per second.
final class _TooSlow implements Exception {
  final double rate;
  const _TooSlow(this.rate);
}

/// One file being read by a route: who was trusted on the way.
final class _Reading {
  final Client client;
  final Expected expected;
  final Sources sources;
  final Route route;
  final Tuning tuning;

  /// Whether each peer was let in, asked of the user once.
  final Map<Peer, bool> _trusted = <Peer, bool>{};

  /// A maintenance kept the server from giving a grant: it is asked again once it
  /// is over.
  bool _unanswered;

  /// The server began to send the file: it goes on for as long as it answers,
  /// maintenance or not.
  bool _begun = false;

  final _Taker _who = _Taker();

  _Reading(
    this.client,
    this.expected,
    this.sources,
    this.route,
    this._unanswered,
  ) : tuning = tuningForTests ?? const Tuning();

  /// Reads what [reader] still lacks, and gives the source of its last bytes.
  Future<Source> read(FileReader reader, ChunkWriter keep) async {
    var from = Source.server;
    while (!reader.finished) {
      if (route.needsGrant(client.now)) {
        await _renew();
      }
      if (route.wait case (final place, final seconds)) {
        final said = route.later.pace(place.url);
        await client._pause(expected.sha256, _sourceOf(place), said, seconds);
      }
      final ask = reader.next();
      try {
        await _readAsk(reader, ask, keep);
        from = _sourceOf(ask.place);
      } on _Stopped {
        rethrow;
      } on _KeepFailure catch (failure) {
        Error.throwWithStackTrace(failure.error, failure.stack);
      } on _TooSlow catch (slow) {
        route.failed(
          ask.place,
          TransportException('${ask.place.url}: too slow'),
          slow: slow.rate,
        );
      } on Exception catch (error) {
        if (ask.place.via == Via.server &&
            route.nearby != null &&
            Nearby.takesOver(error)) {
          route.failed(ask.place, error);
          _begun = false;
          continue;
        }
        if (ask.place.via == Via.server &&
            error is ProblemException &&
            _inMaintenance(error)) {
          await client._waitOver(expected.sha256, ask.place.url, error);
          _begun = false;
          if (_unanswered) {
            await _renew(); // its mirrors spare a server that is just back
          }
          continue;
        }
        if (ask.place.via == Via.server &&
            _isQueued(error) &&
            client._queues(ask.place.url)) {
          if (identical(error, _who.gaveUp)) {
            rethrow;
          }
          continue; // asked again, it waits first
        }
        route.failed(ask.place, error);
      }
    }
    return from;
  }

  /// Asks the server for a grant (L-19.7-12). In maintenance it gives no other: a
  /// mirror goes on for as long as the last one lasts.
  Future<void> _renew() async {
    final (grant, unanswered) = await client._fileGrant(expected);
    _unanswered = unanswered;
    if (!unanswered || !route.keepGrant(client.now)) {
      route.granted(grant, client.now, named: sources.sourceTransport != null);
    }
  }

  Future<Response> _askServer(Ask ask) async {
    final url = ask.place.url;
    if (!_begun) {
      await client._enter(client._fileFamily(url));
    }
    try {
      // Each range: a turn may end between two
      await client._waitTurn(
        _who,
        expected.sha256,
        url,
        others: route.nearby != null,
      );
      final response = await client._openRange(
        url,
        expected,
        ask.start,
        ask.end,
      );
      _begun = true;
      client._line.served(_who);
      return response;
    } finally {
      client._line.release(_who);
    }
  }

  static Source _sourceOf(Place place) => switch (place.via) {
    Via.named => Source.named,
    Via.peer => Source.peer,
    Via.mirror => Source.mirror,
    Via.server => Source.server,
  };

  /// One range of one source, checked and kept as it comes.
  Future<void> _readAsk(FileReader reader, Ask ask, ChunkWriter keep) async {
    final place = ask.place;
    final server = place.via == Via.server;
    final timeout = server ? client._requestTimeout : _silence;
    var began = reader.now;
    final response = server ? await _askServer(ask) : await _askSource(ask);
    if (route.nearby != null) {
      began = reader.now; // what meeting a holder took says nothing of its pace
    }
    client._begins(expected.sha256, _sourceOf(place), response);
    final body = StreamIterator<List<int>>(response.body);
    try {
      while (true) {
        final bool more;
        try {
          more = await body.moveNext().timeout(timeout);
        } on LanternException {
          rethrow;
        } on Object catch (error) {
          throw TransportException(
            '${place.url}: the connection failed: $error',
          );
        }
        if (!more) {
          break;
        }
        final part = body.current;
        final data = part is Uint8List ? part : Uint8List.fromList(part);
        if (reader.came(ask, data.length, reader.now - began)) {
          throw _TooSlow(reader.slowRate ?? 0);
        }
        for (var at = 0; at < data.length;) {
          final (kept, next) = reader.take(ask, data, at);
          at = next;
          if (kept != null) {
            try {
              await keep(kept);
            } on Object catch (error, stack) {
              throw _KeepFailure(error, stack);
            }
          }
        }
        // What is done with the bytes is not the source's time.
        began = reader.now;
      }
      reader.ended(ask);
    } finally {
      // Whatever is left of it is not read, nor waited for.
      unawaited(body.cancel().onError((_, _) {}));
    }
  }

  Duration get _silence {
    final timeout = client._options.timeout;
    return timeout < tuning.silence ? timeout : tuning.silence;
  }

  /// The answer of a source for a range of the file, checked but for its body.
  /// It is sent what it needs and nothing else: no token, no signature, no
  /// language (L-19.1-2, L-19.7-7).
  Future<Response> _askSource(Ask ask) async {
    final place = ask.place;
    if (route.nearby case final nearby?) {
      final response = await client._askHolder(
        nearby,
        nearby.holderAt(place.url),
        place.url,
        expected.sha256,
        sources,
        range: 'bytes=${ask.start}-${ask.end}',
      );
      return _checked(ask, response);
    }
    final headers = Headers()
      ..set('User-Agent', client._options.userAgent)
      ..set('Accept-Encoding', 'identity')
      ..set('Range', 'bytes=${ask.start}-${ask.end}');
    final grant = route.grant;
    if (place.takesGrant && grant != null) {
      headers.set(grantHeader, grant);
    }
    final request = Request(method: 'GET', url: place.url, headers: headers);
    final unreachable = TransportException('${place.url}: no way to reach it');
    final Response response;
    switch (place.via) {
      case Via.named:
        final transport = sources.sourceTransport ?? (throw unreachable);
        response = await transport
            .send(request, timeout: _silence, spki: place.spki)
            .timeout(_silence, onTimeout: () => throw unreachable);
      case Via.peer:
        final peer = place.peer!;
        final transport = sources.peerTransport ?? (throw unreachable);
        // Decided before the grant leaves (L-19.6-1)
        final trusted = _trusted[peer] ??= await client._trustPeer(
          peer,
          transport,
          sources.trust,
        );
        if (!trusted) {
          throw unreachable;
        }
        response = await transport.send(request, timeout: _silence);
      case Via.mirror:
        final transport = sources.mirrorTransport ?? (throw unreachable);
        response = await transport.send(request, timeout: _silence);
      case Via.server:
        throw unreachable;
    }
    if (response.status != 200 && response.status != 206) {
      _drop(response);
      throw _sourceError(place.url, response.status, response.headers);
    }
    return _checked(ask, response);
  }

  Response _checked(Ask ask, Response response) {
    try {
      _checkRange(ask.place.url, response, expected, ask.start, ask.end);
    } on LanternException {
      _drop(response);
      rethrow;
    }
    return response;
  }
}

/// The error of a source's answer that has no file: a wait when it says so
/// (Annex B.2).
LanternException _sourceError(String what, int status, Headers headers) =>
    status == 429 || status == 503
    ? Client._error(what, status, headers, const <int>[])
    : _sourceFailure(what, status, headers, const <int>[]);

/// Ends an answer whose body is not wanted, without reading it.
void _drop(Response response) =>
    unawaited(response.body.listen((_) {}).cancel().onError((_, _) {}));

/// Checks an answer, but for its body, for the file's bytes [start] to [end],
/// inclusive: a `206` of exactly those, or a `200` of the whole file when all of
/// it was asked for (RFC 9110 § 14.2), whose `Repr-Digest`, when sent, is the
/// document's. A source that sends the whole file for a part of it is not read
/// further (L-22.3-3).
void _checkRange(
  String what,
  Response response,
  Expected expected,
  int start,
  int end,
) {
  final status = response.status;
  UnexpectedResponseException bad(String why) =>
      UnexpectedResponseException('a range of $what: $why', status);
  final whole = status == 200 && start == 0 && end + 1 == expected.size;
  if (status != 206 && !whole) {
    throw bad('status $status, not 206');
  }
  final encoding = response.headers['Content-Encoding'];
  if (encoding != null && encoding.trim().toLowerCase() != 'identity') {
    throw bad('served with Content-Encoding "${clip(encoding, 40)}"');
  }
  final given = response.headers['Content-Range'] ?? '';
  if (!whole && contentRange(given) != (start, end, expected.size)) {
    throw bad(
      'Content-Range "${clip(given, 80)}" is not bytes '
      '$start-$end/${expected.size}',
    );
  }
  final digest = response.headers['Repr-Digest'];
  if (digest != null &&
      digest.isNotEmpty &&
      digestSha256(digest) != expected.sha256.toLowerCase()) {
    throw IntegrityException(
      '$what: Repr-Digest "${clip(digest, 80)}" is not the document\'s SHA-256',
    );
  }
}

/// No grant, and no maintenance is why.
const (Grant?, bool) _noGrant = (null, false);

/// Files read from the mirrors a server names (SPEC.md § 19.7).
extension ClientRoutes on Client {
  /// The grant of a file, when a source of the caller's needs one, asked of the
  /// server once; `null` when the server gives none, and whether a maintenance
  /// is why.
  Future<(Grant?, bool)> _grantFor(Expected expected, Sources sources) async {
    var wanted = sources.peers.isNotEmpty && sources.peerTransport != null;
    if (!wanted && sources.sourceTransport != null) {
      if (_hello == null) {
        await handshake();
      }
      wanted = _hello?.peers != null;
    }
    return wanted ? _fileGrant(expected) : _noGrant;
  }

  Future<(Grant?, bool)> _fileGrant(Expected expected) async {
    try {
      final grant = await this.grant(expected.sha256);
      return (grant.size == expected.size ? grant : null, false);
    } on PinMismatchException {
      rethrow;
    } on Exception catch (error) {
      // No grant: what asks for one is passed by
      return (null, _inMaintenance(error));
    }
  }

  /// Where the file is read: the sources its grant names, the peers, its
  /// mirrors, and the server last.
  _Reading _reading(
    String url,
    List<Mirror> mirrors,
    Expected expected,
    Sources sources,
    (Grant?, bool) asked,
  ) {
    final (grant, unanswered) = asked;
    final others = <Place>[];
    if (sources.peerTransport != null) {
      for (final peer in sources.peers) {
        // A peer is on the LAN (§ 19.5): the grant goes to no public address,
        // and to a link between two devices only once its user opened one,
        // over HTTPS (L-19.8-2, L-19.8-3)
        if (!nearPeer(peer.address, tls: peer.tls, link: sources.peerLinks)) {
          continue;
        }
        try {
          final target = blobUrl(
            peer.url,
            expected.sha256,
            link: sources.peerLinks,
          );
          others.add(Place(target, Via.peer, peer: peer));
        } on LanternException {
          continue;
        }
      }
    }
    if (sources.mirrorTransport != null) {
      for (final address in usableMirrors(mirrors)) {
        others.add(Place(address, Via.mirror));
      }
    }
    final route = Route(
      _join(url, 'download'),
      others,
      sources.memory ?? MirrorMemory(),
      patience: _patience,
    )..granted(grant, now, named: sources.sourceTransport != null);
    return _Reading(this, expected, sources, route, unanswered);
  }

  /// The file by the sources its grant names, then the others. What was checked
  /// chunk by chunk stays in [sink] for the next call when the server fails
  /// too, the rest is dropped, but for a maintenance or a turn not waited for.
  Future<Source> _downloadRoute(
    String url,
    List<Mirror> mirrors,
    Expected expected,
    DownloadSink sink,
    Sources sources,
    Grant? grant,
    ChunksRef? chunks,
  ) async {
    ChunkList? index;
    if (chunks != null) {
      try {
        index = await _chunkIndex(chunks, expected);
      } on PinMismatchException {
        rethrow;
      } on Exception {
        index = null; // checked at the end alone
      }
    }
    final reading = _reading(url, mirrors, expected, sources, (grant, false));
    try {
      return await _save(reading, index, sink);
    } on IntegrityException {
      // The index does not agree with its document: the whole file (L-22.3-4)
      await sink.reset();
      await _download(url, sink, expected);
      return Source.server;
    }
  }

  /// Saves the file of [reading] into [sink], from what is there already.
  Future<Source> _save(
    _Reading reading,
    ChunkList? index,
    DownloadSink sink,
  ) async {
    final reader = FileReader(
      reading.expected,
      index,
      reading.route,
      reading.tuning,
    );
    await reader.resume(sink);
    try {
      var from = await reading.read(reader, sink.append);
      while (!reader.finish()) {
        await sink.reset();
        from = await reading.read(reader, sink.append);
      }
      await sink.commit();
      return from;
    } on IntegrityException {
      await sink.reset();
      rethrow;
    } on Object catch (error) {
      if (!reader.byChunks && !_inMaintenance(error) && !_isQueued(error)) {
        await sink.reset();
      }
      rethrow;
    }
  }

  /// A file of the library, a chunk at a time, for an installer that takes it
  /// as it comes (SPEC.md § 22.5): from the sources
  /// [ClientSources.downloadVia] reads and the server last, each chunk held
  /// whole and checked by the server's index ([chunks]) before [write] gets it
  /// (L-22.5-1, L-22.5-2); one that fails is taken from the next source
  /// (L-22.5-4). Nothing is final before this returns: only then was the whole
  /// file checked too (L-22.5-3). It gives the source of the last bytes.
  ///
  /// Before anything is read, throws a [DocumentException] for a file without
  /// an index, or with one a client cannot use, and any error of reading it.
  /// Then those of the server and of [write]; and an [IntegrityException] at
  /// the end when the whole file is not its document's: undo what was
  /// installed.
  Future<Source> readChecked(
    String url,
    List<Mirror> mirrors,
    Expected expected,
    ChunksRef? chunks,
    Sources sources,
    ChunkWriter write,
  ) => _told(() async {
    if (chunks == null) {
      throw const DocumentException('a file without a chunk index', 'chunks');
    }
    final index = await _awaitedIndex(chunks, expected);
    final grant = await _grantFor(expected, sources);
    final reading = _reading(url, mirrors, expected, sources, grant);
    final reader = FileReader(expected, index, reading.route, reading.tuning);
    final from = await reading.read(reader, write);
    reader.finish();
    return from;
  });

  /// An app's file, a chunk at a time, for an installer that takes it as it
  /// comes (see [readChecked]). [system] and [onSystem] as
  /// [ClientSources.downloadAppVia] takes them: checked before anything is
  /// read.
  Future<Source> readAppChecked(
    App app,
    Sources sources,
    ChunkWriter write, {
    String? system,
    SystemAsk? onSystem,
  }) async {
    await checkSystemBeforeDownload(app.minSystem, system, onSystem);
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return readChecked(
      _onOriginUrl(app.file, 'download'),
      app.mirrors ?? const <Mirror>[],
      Expected(sha256: app.sha256, size: app.size),
      app.chunks,
      sources,
      write,
    );
  }

  /// A homebrew's package saved into [sink] as `downloadPackage` does, after
  /// the same checks (manifest, signature), from the sources
  /// [ClientSources.downloadVia] reads. It gives the source it came from.
  Future<Source> downloadPackageVia(
    Homebrew entry,
    Package package,
    DownloadSink sink,
    Sources sources,
  ) async {
    await checkPackage(entry, package);
    if (package.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadVia(
      _onOriginUrl(package.file, 'download'),
      package.mirrors ?? const <Mirror>[],
      Expected(sha256: package.sha256, size: package.size),
      sink,
      sources,
      chunks: package.chunks,
    );
  }
}
