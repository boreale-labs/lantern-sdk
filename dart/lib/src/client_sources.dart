// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// Mirrors and peers (SPEC.md § 19): a file read from somewhere nearer than the
// server, checked as if the server had served it.
//
// Mirrors and peers are untrusted: nothing they say (a size, a header, a
// redirect) decides anything, the bytes are checked against the server's
// document before anything is kept (L-19.1-1), and they get none of the
// server's credentials (L-19.1-2): no token, no signature, no cookie. A peer,
// or a mirror a grant names (§ 19.7, client_route.dart), gets a grant (§ 19.3)
// and nothing else.
//
// They are reached through transports of their own: a mirror's certificate is
// checked as any site's, a peer's is its own and nobody pins it (§ 19.4), so
// neither is the transport of the client, which pins the server's key.

/// The seconds a grant may live beyond `peers.grant_lifetime` before it is
/// refused: the clocks of the two sides are not the same to the second.
const int _grantSlack = 60;

/// Where a file came from.
enum Source {
  /// A peer of the network (§ 19.4).
  peer,

  /// One of the file's mirrors (§ 19.2).
  mirror,

  /// A mirror the server named in the file's grant (§ 19.7).
  named,

  /// The server.
  server,
}

/// Where [ClientSources.downloadVia] looks for a file before it asks the
/// server.
final class Sources {
  /// Peers to try first, in order: those that take this server's grants. A
  /// grant is asked of the server once.
  final List<Peer> peers;

  /// The transport that reaches the peers; it must accept a certificate of
  /// the peer's own (§ 19.4).
  final Transport? peerTransport;

  /// The transport that reaches the mirrors; it must check certificates as a
  /// browser does. The file's own mirrors (§ 19.2) are tried after the peers.
  final Transport? mirrorTransport;

  /// How the peers are trusted (SPEC.md § 19.6): the pins kept and whom to
  /// ask. By default nobody is asked, so a peer whose state asks is refused
  /// (L-19.6-5), and none is remembered.
  final PeerTrust trust;

  /// Whether this device's user opened or joined a link between two devices
  /// (SPEC.md § 19.8): its peers, at `169.254.0.0/16`, are then asked too,
  /// over HTTPS alone (L-19.8-2). Off unless the app says so (L-19.8-3).
  final bool peerLinks;

  /// The transport that reaches the mirrors the server names in the file's
  /// grant (SPEC.md § 19.7), which are then tried before any other, in the
  /// server's order. `null`: they are not used.
  final SourceTransport? sourceTransport;

  /// What is remembered of those mirrors for an hour: which one lied, and how
  /// fast each was. Keep one per server for as long as the application runs;
  /// `null` remembers nothing after the call.
  final MirrorMemory? memory;

  /// Sources: none, the server alone, by default.
  const Sources({
    this.peers = const <Peer>[],
    this.peerTransport,
    this.mirrorTransport,
    this.trust = const PeerTrust(),
    this.peerLinks = false,
    this.sourceTransport,
    this.memory,
  });
}

LanternException _sourceFailure(
  String what,
  int status,
  Headers headers,
  List<int> body,
) => UnexpectedResponseException(
  status >= 300 && status < 400
      ? '$what: a redirect ($status), which Lantern never sends'
      : '$what: status $status',
  status,
);

/// Mirrors and peers (SPEC.md § 19).
extension ClientSources on Client {
  /// A grant to read a file from a peer (SPEC.md § 19.3), by its SHA-256, for
  /// the scope `library`. It is checked before it is given: it names this file
  /// and its size, it is signed by the server's grant key (the handshake's
  /// `peers.key`) for this server's `uid`, and it lives `peers.grant_lifetime`
  /// seconds at most (L-19.3-2).
  ///
  /// Throws a [ProblemException] (`notFound`) for a file the server would not
  /// serve; an [UnexpectedResponseException] for a grant that does not hold,
  /// or from a server that offers no peers; any other error of the exchange.
  Future<Grant> grant(String sha256) async {
    if (!lowerHex(sha256)) {
      throw const DocumentException('64 lower-case hex digits', 'sha256');
    }
    final reply = await _send(_Call('grant', '/grants/sha256/$sha256'));
    final grant = _document(reply.body, 'grant', Grant.fromJson);
    if (_hello == null) {
      await handshake();
    }
    UnexpectedResponseException bad(String why) =>
        UnexpectedResponseException('grant: $why');
    final hello = _hello;
    final peers = hello?.peers;
    if (hello == null || peers == null) {
      throw bad('a grant from a server that offers no peers');
    }
    if (grantKey(peers) == null) {
      throw bad("the server's grant key is not a key");
    }
    final now = this.now.floor();
    final payload = await verifyGrant(grant.grant, {hello.uid: peers.key}, now);
    if (payload == null) {
      throw bad("it does not verify with the server's grant key");
    }
    if (grant.grant.length > grantLimit) {
      throw bad('above its limit');
    }
    if (grant.sha256 != sha256 || payload.sha256 != sha256) {
      throw bad('it names another file');
    }
    if (payload.size != grant.size) {
      throw bad("its size is not the document's");
    }
    if (peers.grantLifetime > grantLifetimeLimit ||
        payload.exp > now + peers.grantLifetime + _grantSlack) {
      throw bad('it lives longer than peers.grant_lifetime');
    }
    return grant;
  }

  /// Saves an app's file into [sink] as [downloadApp] does, from a peer or a
  /// mirror when it can, and from the server when none gives the file (see
  /// [downloadVia]). Gives the source the file came from.
  ///
  /// [system] is the device's system version, dotted, in the profile's
  /// numbering (`17.0.2`): with it, an app that asks for a newer system
  /// (`min_system`, SPEC.md § 6.1) is checked before anything is downloaded
  /// (L-6.1-8) and [onSystem] is told, with both versions; it answers `false`
  /// to stop. With none, a floor goes on and an exact version is refused
  /// (L-6.1-9). Throws a [SystemTooOldException] for an app not downloaded.
  Future<Source> downloadAppVia(
    App app,
    DownloadSink sink,
    Sources sources, {
    String? system,
    SystemAsk? onSystem,
  }) async {
    await checkSystemBeforeDownload(app.minSystem, system, onSystem);
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadVia(
      _onOriginUrl(app.file, 'download'),
      app.mirrors ?? const <Mirror>[],
      Expected(sha256: app.sha256, size: app.size),
      sink,
      sources,
      chunks: app.chunks,
    );
  }

  /// A file of the library (an app's, a homebrew package's) saved into [sink]
  /// from a peer or a mirror when it can, and from the server when none gives
  /// it (L-19.1-3): a source that fails, or whose bytes fail the check, is
  /// passed by. A copy a source left half done is resumed from the next one.
  /// It gives the source the file came from, or its end.
  ///
  /// With [Sources.sourceTransport], and a server that names mirrors in the
  /// file's grant (SPEC.md § 19.7), those come first. The file is then read as
  /// ranges, each chunk checked by the server's index ([chunks], the `chunks`
  /// of its app or package) before it is kept, and what an interrupted call
  /// left in [sink] is taken again as far as it is right. A source that lies,
  /// refuses, stalls or slows down is left for the next one, then for the
  /// server, from the last chunk checked (L-19.7-9 to L-19.7-11): only what the
  /// server itself answers is an error. Without [chunks] the file is checked at
  /// its end alone, and read again whole when a source lied.
  ///
  /// [url] is the file's route on the server, [mirrors] its own mirrors (those
  /// a client may not read are passed by), [expected] its size and SHA-256
  /// from the server's document.
  ///
  /// A mirror the grant names that asks to come back later (`429`, or `503` with
  /// `Retry-After`: Annex B.2) is passed by until then, and asked again; the
  /// server is waited for with a [ClientOptions.onPace].
  ///
  /// A maintenance of the server (SPEC.md § 4.4) leaves the mirrors as they are;
  /// what only the server gives is waited for as [ClientOptions.onMaintenance]
  /// says. Without one its error is thrown, and the next call goes on from what
  /// [sink] holds.
  ///
  /// Throws as [download], when the server's turn comes; a
  /// [PinMismatchException] at once, whatever the source.
  Future<Source> downloadVia(
    String url,
    List<Mirror> mirrors,
    Expected expected,
    DownloadSink sink,
    Sources sources, {
    ChunksRef? chunks,
  }) =>
      _told(() => _downloadVia(url, mirrors, expected, sink, sources, chunks));

  Future<Source> _downloadVia(
    String url,
    List<Mirror> mirrors,
    Expected expected,
    DownloadSink sink,
    Sources sources,
    ChunksRef? chunks,
  ) async {
    var tried = false;
    var (grant, unanswered) = await _grantFor(expected, sources);
    while (unanswered &&
        (sources.mirrorTransport == null || usableMirrors(mirrors).isEmpty) &&
        _waiting.holds('library') != null) {
      await _waitOver(expected.sha256, _join(url, 'download'), _heldBack());
      // Its mirrors spare a server that has just come back
      (grant, unanswered) = await _grantFor(expected, sources);
    }
    final named = sources.sourceTransport == null ? null : grant?.sources;
    if (expected.size > 0 &&
        named != null &&
        named.any((s) => !(sources.memory?.banned(s.url) ?? false))) {
      return _downloadRoute(
        url,
        mirrors,
        expected,
        sink,
        sources,
        grant,
        chunks,
      );
    }
    final peerTransport = sources.peerTransport;
    if (peerTransport != null) {
      if (grant != null) {
        for (final peer in sources.peers) {
          // A link's peer is asked only once its user opened one, and no
          // grant goes there in the clear (L-19.8-2, L-19.8-3)
          if (isLinkAddress(peer.address) &&
              !nearPeer(peer.address, tls: peer.tls, link: sources.peerLinks)) {
            continue;
          }
          final String target;
          try {
            target = blobUrl(
              peer.url,
              expected.sha256,
              link: sources.peerLinks,
            );
          } on LanternException {
            continue;
          }
          // Decided before the grant leaves (L-19.6-1)
          if (!await _trustPeer(peer, peerTransport, sources.trust)) {
            continue;
          }
          tried = true;
          final extra = Headers()..set(grantHeader, grant.grant);
          if (await _readSource(
            Source.peer,
            peerTransport,
            target,
            extra,
            sink,
            expected,
          )) {
            return Source.peer;
          }
        }
      }
    }
    final mirrorTransport = sources.mirrorTransport;
    if (mirrorTransport != null) {
      for (final address in usableMirrors(mirrors)) {
        tried = true;
        if (await _readSource(
          Source.mirror,
          mirrorTransport,
          address,
          Headers(),
          sink,
          expected,
        )) {
          return Source.mirror;
        }
      }
    }
    try {
      await _download(url, sink, expected);
    } on IntegrityException {
      if (!tried) {
        rethrow;
      }
      // What a source left half done was not the file's: the sink is clean
      // now, and the server gives the whole.
      await _download(url, sink, expected);
    }
    return Source.server;
  }

  /// Whether the peer may be sent a grant, by the state of its connection
  /// (SPEC.md § 19.6): known and first-sight peers go on, the others only when
  /// the user chose to trust or to pin; without a user, they are refused.
  Future<bool> _trustPeer(
    Peer peer,
    Transport transport,
    PeerTrust trust,
  ) async {
    // Plain HTTP on a link between two devices: refused with no question, and
    // no pin is used or kept (L-19.8-2)
    if (peerOverLink(peer.address, tls: peer.tls) == PeerOverLink.refuse) {
      return false;
    }
    // A peer with no uid has no pin looked up or kept (L-19.5-6)
    final uid = peer.uid;
    final pins = uid == null ? null : trust.pins;
    final String? presented;
    if (peer.tls) {
      // Only a transport that shows the certificate before anything is sent
      // can be trusted over HTTPS
      if (transport is! PeerTransport) {
        return false;
      }
      try {
        presented = await transport.presentedKey(peer.url);
      } on Exception {
        return false;
      }
    } else {
      presented = null;
    }
    final assessment = assessPeer(
      pin: uid == null ? null : pins?.read(uid),
      tls: peer.tls,
      announced: peer.spki,
      presented: presented,
      identified: uid != null,
    );
    var keep = false;
    if (assessment.asks) {
      final ask = trust.ask;
      if (ask == null) {
        return false;
      }
      final PeerChoice choice;
      try {
        choice = await ask(PeerQuestion(peer, assessment, presented));
      } on Exception {
        return false;
      }
      if (choice == PeerChoice.refuse) {
        return false;
      }
      // "Pin" is no choice of a peer with no uid (L-19.6-10): a refusal
      if (choice == PeerChoice.pin && !assessment.choices.contains(choice)) {
        return false;
      }
      keep = choice == PeerChoice.pin;
    } else if (assessment.state == PeerState.firstSight) {
      keep = true;
    }
    if (keep && pins != null && uid != null) {
      pins.write(
        uid,
        presented == null ? const PeerPin.plain() : PeerPin.tls(presented),
      );
    }
    if (presented != null && transport is PeerTransport) {
      transport.allowKey(peer.url, presented);
    }
    return true;
  }

  /// One read of a file at an address that is not the server's: none of the
  /// server's credentials goes, a redirect is not followed, and the answer is
  /// checked as the server's is. Whether it gave the file.
  Future<bool> _readSource(
    Source source,
    Transport transport,
    String target,
    Headers extra,
    DownloadSink sink,
    Expected expected,
  ) async {
    try {
      await runDownload(
        target,
        sink,
        expected,
        true,
        (offset) {
          final headers = Headers()
            ..set('User-Agent', _options.userAgent)
            ..set('Accept', '*/*')
            ..set('Accept-Encoding', 'identity');
          if (offset > 0) {
            headers.set('Range', 'bytes=$offset-');
          }
          for (final (name, value) in extra.entries) {
            headers.set(name, value);
          }
          return transport.send(
            Request(method: 'GET', url: target, headers: headers),
            timeout: _options.timeout,
          );
        },
        _sourceFailure,
        needDigest: false,
        opened: (response) => _begins(expected.sha256, source, response),
      );
      return true;
    } on _Stopped {
      rethrow;
    } on Exception {
      return false;
    }
  }
}
