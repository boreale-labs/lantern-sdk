// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// Files that go on when the server is away, on the permit it gave (SPEC.md
// § 27).

/// The seconds between two permits, at least (§ 27.6).
const int _permitEvery = 86400;

/// How long what runs in a zone waits for the server at most, when others may
/// stand in for it (L-27.6-1).
final Object _hurry = Object();

/// Where what runs in a zone has the time of the server's last answer noted,
/// whatever that answer was (L-27.4-2).
final Object _dated = Object();

final class _Date {
  double? seconds;
}

/// What the server says of its permits.
typedef _PermitTerms = ({String uid, Uint8List key, int lifetime, bool peers});

LanternException _noWay(NearHolder holder) =>
    TransportException('${clip(holder.base, 100)}: no way to reach it');

/// Permits, for when the server is away (SPEC.md § 27).
extension ClientOffline on Client {
  /// `null` when the server gives none.
  _PermitTerms? get _permitTerms {
    final hello = _hello;
    final offline = hello?.offline;
    final peers = hello?.peers;
    final level = hello?.features['offline'] ?? 0;
    final key = peers == null ? null : grantKey(peers);
    return hello == null ||
            offline == null ||
            key == null ||
            level < 1 ||
            level > schema
        ? null
        : (
            uid: hello.uid,
            key: key,
            lifetime: offline.lifetime,
            peers: offline.peers ?? false,
          );
  }

  int get _seconds => now.floor();

  bool _permitDue(KeptPermit? kept) {
    final terms = _permitTerms;
    return kept == null ||
        terms == null ||
        kept.says.uid != terms.uid ||
        toHex(kept.serverKey) != toHex(terms.key) ||
        !kept.good(_seconds) ||
        _seconds < kept.asked ||
        _seconds - kept.asked >= _permitEvery;
  }

  SigningKey get _deviceKey =>
      _key ??
      (throw const DocumentException(
        'a permit is for a device whose token is bound to its key',
        'key',
      ));

  /// What to keep for when the server is away: its permit for this device, whose
  /// token is bound to its key ([setToken]), with the list of files that it
  /// stands for and the mirrors that take it (SPEC.md § 27.1, § 27.2). Call it
  /// when an application starts and gets its catalogue, with what is [kept].
  ///
  /// It gives [kept] itself while it is less than a day old; else a new one, to
  /// keep in its place; `null` when the server gives no permits, or none any
  /// more: erase what is kept. Erase it too when this or any other call throws
  /// an error for which [erasesPermit] is true, when the user signs out, and
  /// when they remove the server (L-27.6-2); keep it when the server is only
  /// away. The list is read again only when it changed. [platform] is the one
  /// whose files to list, all without it.
  ///
  /// Throws a [DocumentException] without a device key, and an
  /// [IntegrityException] for a permit that is not this server's for this
  /// device.
  Future<KeptPermit?> permit(KeptPermit? kept, {String? platform}) async {
    if (_hello == null || _permitDue(kept)) {
      await handshake();
    }
    if (_permitTerms == null) {
      return null;
    }
    if (!_permitDue(kept)) {
      return kept;
    }
    _deviceKey;
    try {
      return await _askPermit(kept, platform);
    } on IntegrityException {
      // The library may change between the two answers (L-27.2-2).
      return _askPermit(kept, platform);
    } on ProblemException catch (error) {
      if (error.kind != ProblemKind.notFound) {
        rethrow;
      }
      return _askPermit(kept, platform);
    }
  }

  Future<KeptPermit> _askPermit(KeptPermit? kept, String? platform) async {
    final reply = await _send(
      _Call('permit', '/offline')..query = Client._platformQuery(platform),
    );
    final answer = loadJson(reply.body, jsonDocument, 'permit');
    final text = answer is Map<Object?, Object?> ? answer['permit'] : null;
    final terms = _permitTerms;
    if (answer is! Map<Object?, Object?> || text is! String || terms == null) {
      throw const DocumentException("a permit's answer without one", 'permit');
    }
    final List<String> files;
    final says = await readPermit(text, terms.uid, terms.key);
    if (kept != null && says?.root == kept.says.root) {
      files = kept.files;
    } else {
      final list = answer['files'];
      final url = list is Map<Object?, Object?> ? list['url'] : null;
      final root = url is String ? url.split('?').first.split('/').last : '';
      if (!lowerHex(root)) {
        throw const DocumentException(
          'without the list it stands for',
          'files',
        );
      }
      final call = _Call("a permit's files", '/offline/files/$root')
        ..query = Client._platformQuery(platform);
      files = _document(
        (await _send(call)).body,
        call.what,
        OfflineFiles.fromJson,
      ).files;
    }
    final asked = _seconds;
    final problem = await permitProblem(
      text,
      files,
      PermitTerms(
        uid: terms.uid,
        key: terms.key,
        deviceKey: _deviceKey.publicKey,
        lifetime: terms.lifetime,
        now: asked,
      ),
    );
    // Its mirrors one by one: one that this library cannot read is passed by,
    // and the permit is as good without it.
    final found = problem != null
        ? null
        : await KeptPermit.of(
            text,
            uid: terms.uid,
            serverKey: terms.key,
            files: files,
            mirrors: readOfflineMirrors(answer['mirrors']),
            peers: terms.peers,
            asked: asked,
          );
    return found ??
        (throw IntegrityException("the server's permit: ${problem ?? 'bad'}"));
  }

  /// What a `Holder` asks its server (SPEC.md § 27.3). It throws nothing, and
  /// does not wait much over ten seconds: without a status, the server did not
  /// answer.
  Future<WithdrawnAnswer> askWithdrawn() async {
    final date = _Date();
    WithdrawnAnswer answer(int? status, [Object? document]) => WithdrawnAnswer(
      status: status,
      document: document,
      date: date.seconds?.toInt(),
    );
    final call = _Call('what was withdrawn', '/offline/withdrawn');
    try {
      final reply = await runZoned(
        () => _send(call),
        zoneValues: {_hurry: withdrawnTimeout, _dated: date},
      );
      try {
        return answer(
          reply.status,
          loadJson(reply.body, jsonDocument, call.what),
        );
      } on DocumentException {
        return answer(reply.status); // an answer that cannot be read
      }
    } on ProblemException catch (error) {
      return answer(error.status);
    } on UnexpectedResponseException catch (error) {
      return answer(error.status);
    } on LanternException {
      return answer(null);
    }
  }

  /// The card of this console, which shares: its server's word that the peer
  /// [peer] (its `uid`, SPEC.md § 19.5) shows the certificate [spki] (§ 27.5).
  /// Ask once a day while it shares.
  ///
  /// Throws a [ProblemException]: [ProblemKind.forbidden] when the server lets
  /// no console give files on a permit, [ProblemKind.conflict] when the peer's
  /// `uid` has another device's card: stop serving then (L-27.5-9). A
  /// [DocumentException] for a peer or a fingerprint that is not one, an
  /// [IntegrityException] for a card that is not one for this console.
  Future<String> shareCard(String peer, String spki) async {
    if (!isUuid(peer) || peer != peer.toLowerCase()) {
      throw const DocumentException(
        "a peer's uid is a UUID, in lower case",
        'peer',
      );
    }
    if (!lowerHex(spki)) {
      throw const DocumentException(
        "the SHA-256 of the certificate's key, in lower-case hex",
        'spki',
      );
    }
    final body = OfflineCardRequest(schema: schema, peer: peer, spki: spki);
    final call = _Call('card', '/offline/card')
      ..method = 'PUT'
      ..body = Uint8List.fromList(utf8.encode(jsonEncode(body.toJson())))
      ..jsonBody = true;
    final reply = await runZoned(() async {
      if (_hello == null) {
        await handshake();
      }
      return _send(call);
    }, zoneValues: {_hurry: withdrawnTimeout});
    final card = _document(reply.body, call.what, OfflineCard.fromJson).card;
    final terms = _permitTerms;
    if (terms == null ||
        !await vouchedFor(
          card,
          terms.uid,
          terms.key,
          peer: peer,
          presented: spki,
          now: _seconds,
        )) {
      throw const IntegrityException(
        "the server's card is not one for this console",
      );
    }
    return card;
  }

  /// Tells the server that this console shares no more.
  Future<void> dropCard() => _send(
    _Call('card', '/offline/card')
      ..method = 'DELETE'
      ..statuses = const <int>[]
      ..emptyStatuses = const <int>[204],
  );

  /// Saves an app's file into [sink], as [ClientSources.downloadAppVia] does,
  /// while the server may be away (SPEC.md § 27.6). It gives who sent the last
  /// bytes: a mirror is [Source.named].
  ///
  /// The server is asked first, and the permit used only when it cannot be
  /// reached, is silent for ten seconds or answers 5xx (L-27.6-1): then the
  /// permit's mirrors, by [Sources.sourceTransport], then the consoles of
  /// [Sources.peers] that the server vouches for, by a [Sources.peerTransport]
  /// that is a [PeerTransport], without a question to the user and whatever is
  /// pinned. The server is tried again each minute, and goes on with the file.
  /// What was checked by the file's index stays in the sink for the next call.
  ///
  /// [app] is of the catalogue kept: what comes is checked against it, whoever
  /// gives it (L-27.6-4, L-27.6-7); for a homebrew package, give an [App] with
  /// the package's file, size, SHA-256 and chunks. [kept] is what [permit] gave,
  /// `null` without one. [system] and [onSystem] as
  /// [ClientSources.downloadAppVia] takes them.
  ///
  /// Throws the server's own error when nobody else gives the file, and as
  /// [ClientSources.downloadVia]; a [DocumentException] without a device key.
  Future<Source> downloadWithoutServer(
    App app,
    KeptPermit? kept,
    DownloadSink sink,
    Sources sources, {
    String? system,
    SystemAsk? onSystem,
  }) => _nearby(() async {
    final reading = await _nearbyReading(app, kept, sources, system, onSystem);
    final index = await _nearbyIndex(reading, app.chunks);
    return _save(reading, index, sink);
  });

  /// [downloadWithoutServer] a chunk at a time, for an installer, as
  /// [ClientRoutes.readAppChecked] gives it (§ 22.5): each chunk is checked by
  /// the index before [write] gets it, whoever gave the index too.
  ///
  /// Throws a [DocumentException] before any chunk when nobody gives an index
  /// for the file; an [IntegrityException] after the last one when the whole
  /// file is not its document's.
  Future<Source> readWithoutServer(
    App app,
    KeptPermit? kept,
    Sources sources,
    ChunkWriter write, {
    String? system,
    SystemAsk? onSystem,
  }) => _nearby(() async {
    final reading = await _nearbyReading(app, kept, sources, system, onSystem);
    final index = await _nearbyIndex(reading, app.chunks);
    if (index == null) {
      throw const DocumentException(
        'nobody gave an index for this file',
        'chunks',
      );
    }
    final reader = FileReader(
      reading.expected,
      index,
      reading.route,
      reading.tuning,
    );
    final from = await reading.read(reader, write);
    reader.finish();
    return from;
  });

  Future<T> _nearby<T>(Future<T> Function() read) => runZoned(
    () => _told(read),
    zoneValues: {_hurry: (tuningForTests ?? const Tuning()).silence},
  );

  Future<_Reading> _nearbyReading(
    App app,
    KeptPermit? kept,
    Sources sources,
    String? system,
    SystemAsk? onSystem,
  ) async {
    _deviceKey;
    await checkSystemBeforeDownload(app.minSystem, system, onSystem);
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    final good = kept != null && kept.good(_seconds) && kept.lists(app.sha256)
        ? kept
        : null;
    final memory = sources.memory ?? MirrorMemory();
    return _Reading(
      this,
      Expected(sha256: app.sha256, size: app.size),
      sources,
      Route(
        _onOriginUrl(app.file, 'download'),
        const <Place>[],
        memory,
        patience: _patience,
        nearby: Nearby(
          good,
          sources.peers,
          app.sha256,
          () => memory.now,
          link: sources.peerLinks,
        ),
      ),
      false,
    );
  }

  /// The file's chunk index, checked: the server's, or from a holder; `null`
  /// when nobody gives it, and the whole is checked at the end.
  Future<ChunkList?> _nearbyIndex(_Reading reading, ChunksRef? chunks) async {
    if (chunks == null || chunks.size < 1 || chunks.size > chunkIndex) {
      return null;
    }
    final route = reading.route;
    final expected = reading.expected;
    while (route.current().via == Via.server) {
      try {
        return await _chunkIndex(chunks, expected);
      } on PinMismatchException {
        rethrow;
      } on LanternException catch (error) {
        if (error is IntegrityException ||
            error is DocumentException ||
            error is NewerSchemaException ||
            error is UnexpectedResponseException ||
            (error is ProblemException && error.kind == ProblemKind.notFound)) {
          return null;
        }
        if (_isQueued(error)) {
          rethrow; // the file waits in the line, not its index
        }
        route.failed(route.server, error);
        if (route.wait case (final place, final seconds)) {
          await _pause(
            expected.sha256,
            _Reading._sourceOf(place),
            route.later.pace(place.url),
            seconds,
          );
        }
      }
    }
    final nearby = route.nearby!;
    for (final holder in nearby.holders(route.left)) {
      final Uint8List raw;
      try {
        raw = await _holderIndex(nearby, holder, chunks, reading);
      } on LanternException catch (error) {
        final status = switch (error) {
          ProblemException(:final status) => status,
          UnexpectedResponseException(:final status) => status,
          _ => null,
        };
        if (!holder.met || (status != 404 && status != 429)) {
          // It is left; one without the index may hold the file.
          final via = holder.peer == null ? Via.named : Via.peer;
          route.failed(Place(holder.url, via), error);
        }
        continue;
      }
      try {
        return readChunkIndex(raw, chunks, expected.sha256, expected.size);
      } on LanternException {
        return null; // the server's own, as it is
      }
    }
    return null;
  }

  /// The bytes of the index from a holder, checked by the server's document, in
  /// the time that the slowest is given.
  Future<Uint8List> _holderIndex(
    Nearby nearby,
    NearHolder holder,
    ChunksRef chunks,
    _Reading reading,
  ) async {
    final sha256 = reading.expected.sha256;
    final what = clip(holder.base, 100);
    final response = await _askHolder(
      nearby,
      holder,
      '${holder.base}/v1/chunks/sha256/$sha256',
      sha256,
      reading.sources,
    );
    if (response.status != 200) {
      _drop(response);
      throw _sourceError(what, response.status, response.headers);
    }
    final raw = await _readWithin(
      response,
      chunks.size,
      (reading.tuning.silence.inMicroseconds / 1e6) +
          chunks.size / slowestSource,
      () => reading.route.memory.now,
      what,
    );
    if (raw.length != chunks.size || sha256Hex(raw) != chunks.sha256) {
      throw IntegrityException('$what: another chunk index');
    }
    return raw;
  }

  /// The answer of a holder, asked on the permit: once more by the holder's time
  /// when that is why it refused (L-27.6-5).
  Future<Response> _askHolder(
    Nearby nearby,
    NearHolder holder,
    String url,
    String sha256,
    Sources sources, {
    String? range,
  }) async {
    final kept = nearby.kept!;
    if (!holder.met) {
      holder
        ..shown = await _meet(holder, kept, sources)
        ..met = true;
    }
    for (var again = false; ; again = true) {
      final created = max(0, (now + holder.offset).floor());
      final permit = await kept.headers(
        _deviceKey,
        sha256: sha256,
        url: url,
        presented: holder.shown,
        created: created,
        nonce: _nonce(),
      );
      final request = _plainRequest('GET', url);
      for (final (name, value) in permit.entries) {
        request.headers.set(name, value);
      }
      if (range != null) {
        request.headers.set('Range', range);
      }
      final response = await _sendHolder(
        holder,
        request,
        holder.shown,
        sources,
      );
      if (response.status == 200 || response.status == 206) {
        return response;
      }
      _drop(response);
      final date = response.headers['Date'];
      final said = date == null ? null : parseHttpDate(date);
      final step = afterHolder(
        response.status,
        signedAt: created,
        date: said?.toInt(),
        again: again,
      );
      if (said == null || step != HolderStep.sign) {
        throw _sourceError(clip(url, 100), response.status, response.headers);
      }
      holder.offset = said - now;
    }
  }

  /// What a holder is sent besides the permit: nothing of the user, of the
  /// device nor of the server.
  Request _plainRequest(String method, String url) => Request(
    method: method,
    url: url,
    headers: Headers()
      ..set('User-Agent', _options.userAgent)
      ..set('Accept-Encoding', 'identity'),
  );

  Duration get _holderTimeout {
    final silence = (tuningForTests ?? const Tuning()).silence;
    return silence < _options.timeout ? silence : _options.timeout;
  }

  /// Sends [request] over a connection whose certificate is [spki], or without
  /// one is vouched for by the CA store.
  Future<Response> _sendHolder(
    NearHolder holder,
    Request request,
    String? spki,
    Sources sources,
  ) async {
    final timeout = _holderTimeout;
    final Future<Response> answer;
    if (holder.peer == null) {
      final transport = sources.sourceTransport ?? (throw _noWay(holder));
      answer = transport.send(request, timeout: timeout, spki: spki);
    } else {
      final transport = sources.peerTransport;
      if (transport is! PeerTransport || spki == null) {
        throw _noWay(holder);
      }
      // Each time: a grant may have had another key allowed there meanwhile.
      transport.allowKey(request.url, spki);
      answer = transport.send(request, timeout: timeout);
    }
    return answer.timeout(
      timeout + const Duration(seconds: 1),
      onTimeout: () => throw _noWay(holder),
    );
  }

  /// Checks a holder before anything of the permit goes to it, and gives the key
  /// to sign for: the permit goes over connections that show it alone (L-27.6-3,
  /// L-27.6-8). It is the one that the server gave for a mirror, one that the CA
  /// store vouches for when it gave none, or whatever a console shows, whose
  /// card, read over it, decides (L-27.5-7).
  Future<String?> _meet(
    NearHolder holder,
    KeptPermit kept,
    Sources sources,
  ) async {
    final base = clip(holder.base, 100);
    final peer = holder.peer;
    if (peer == null) {
      if (!holder.base.startsWith('https://')) {
        return null;
      }
      final given = holder.spki;
      if (given != null) {
        return given;
      }
      final look = await _sendHolder(
        holder,
        _plainRequest('HEAD', holder.base),
        null,
        sources,
      );
      _drop(look);
      return look.spki?.toLowerCase() ??
          (throw TransportException('$base: it shows no certificate'));
    }
    final transport = sources.peerTransport;
    if (transport is! PeerTransport) {
      throw _noWay(holder);
    }
    final shown =
        (await transport
                .presentedKey(peer.url)
                .timeout(_holderTimeout, onTimeout: () => throw _noWay(holder)))
            .toLowerCase();
    final request = _plainRequest(
      'GET',
      '${holder.base}/v1/offline/cards/${kept.says.uid}',
    );
    request.headers.set('Accept', jsonType);
    final response = await _sendHolder(holder, request, shown, sources);
    if (response.status != 200) {
      _drop(response);
      throw _sourceError(base, response.status, response.headers);
    }
    final body = await _readWithin(
      response,
      _errorBody,
      _holderTimeout.inMicroseconds / 1e6,
      () => (sources.memory ?? _anyTime).now,
      base,
    );
    final card = _document(body, 'card', OfflineCard.fromJson).card;
    if (!await vouchedFor(
      card,
      kept.says.uid,
      kept.serverKey,
      peer: peer.uid,
      presented: shown,
      now: _seconds,
    )) {
      throw UnexpectedResponseException(
        '$base: the server does not vouch for it',
      );
    }
    return shown;
  }
}

final MirrorMemory _anyTime = MirrorMemory();

/// Reads an answer whole, [limit] bytes at most, in [seconds] of [clock] at
/// most: the transport bounds the wait between two reads, not one that drips.
Future<Uint8List> _readWithin(
  Response response,
  int limit,
  double seconds,
  double Function() clock,
  String what,
) {
  final start = clock();
  return readBody(
    response.body.map((part) {
      if (clock() - start > seconds) {
        throw TransportException('$what: too slow');
      }
      return part;
    }),
    limit,
    what,
  );
}
