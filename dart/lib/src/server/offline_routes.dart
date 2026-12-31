// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The 403 of a caller whose token no key binds (L-27-1).
ServerProblem get _needsAKey => ServerProblem(
  403,
  'forbidden',
  'Permits are for a paired device whose token is bound to a key.',
);

final class _Rights implements Rights {
  final Permits _permits;
  final List<App> _apps;
  final List<Homebrew> _homebrew;

  @override
  final Set<String> held;

  @override
  final Set<String> away;

  /// The devices that may have a permit, by their ids: their keyid, and the name
  /// of their cap.
  final Map<String, (String, String)> callers = <String, (String, String)>{};

  /// What each cap hides, by its name.
  final Map<String, _Hider> hiders = <String, _Hider>{};

  final Map<(String?, String), Readable> _found =
      <(String?, String), Readable>{};

  _Rights(this._permits, this._apps, this._homebrew, this.away)
    : held = {
        for (final a in _apps) a.sha256,
        for (final e in _homebrew)
          for (final p in packagesOf(e)) p.sha256,
      };

  @override
  Readable? of(String device, String key, String? platform) {
    final caller = callers[device];
    if (caller == null || caller.$1 != key) {
      return null;
    }
    return _found.putIfAbsent((platform, caller.$2), () {
      final hider = hiders[caller.$2]!;
      return _permits.readableOf({
        for (final a in _apps)
          if ((platform == null || a.platform == platform) &&
              !hider.hides(a.platform, a.titleId))
            a.sha256,
        for (final e in _homebrew)
          if ((platform == null || e.platform == platform) &&
              !hider.hidesHomebrew(e))
            for (final p in packagesOf(e)) p.sha256,
      });
    });
  }
}

/// What a server signs for when it is away (SPEC.md § 27), and what it keeps to
/// take it back.
extension _OfflineRoutes on LanternServer {
  Permits _permitsOf() => _permits ?? (throw _notOffered);

  /// A caller that may have a permit (L-27-1).
  static (String, String, Uint8List) _holdingOf(Caller caller) =>
      _hasAKey(caller)
      ? (caller.name!, caller.deviceId!, caller._key!)
      : (throw _needsAKey);

  /// What each of these devices may read at this moment, each answer worked out
  /// once.
  Future<_Rights> _rights(Permits permits, Set<String> devices) async {
    final away = {...?await permits.options.away?.call()};
    final rights = _Rights(
      permits,
      await _allApps(),
      _lib.offers('homebrew') ? await _lib.homebrew(const []) : const [],
      away,
    );
    final auth = _pairingGate().auth;
    final now = _now();
    final accounts = <String, AccountInfo?>{};
    for (final (_, record) in await auth.tokens.list()) {
      final key = record.key;
      final expires = record.expires;
      if (key == null ||
          record.suspendedAt(now) ||
          (expires != null && expires <= now) ||
          !devices.contains(record.id)) {
        continue;
      }
      if (!accounts.containsKey(record.account)) {
        accounts[record.account] = await auth.accounts.account(record.account);
      }
      final account = accounts[record.account];
      if (account == null ||
          account.frozenAt(now) ||
          !record.scopes.contains('library') ||
          !account.scopes.contains('library')) {
        continue;
      }
      final cap = stricterCap(record.ratingCap, account.ratingCap);
      final name = cap == null ? '' : jsonEncode(cap.toJson());
      rights.hiders[name] ??= await _hiderOf(cap);
      rights.callers[record.id] = (keyId(key), name);
    }
    return rights;
  }

  /// One change of the store, for the caller [device], with what each device may
  /// read. That is read just before it, once the permits to judge are known: one
  /// that another request, or another process, adds meanwhile is not judged by
  /// it, since it may be of a device paired since. It is at the next request.
  Future<void> _changeOffline(
    String device,
    void Function(Permits permits, OfflineState state, _Rights rights) work,
  ) async {
    final permits = _permitsOf();
    final devices = <String>{device};
    var last = 0;
    await permits.options.store.change((state) {
      for (final permit in state.permits()) {
        last = max(last, permit.id);
        devices.add(permit.device);
      }
    });
    final rights = await _rights(permits, devices);
    await permits.options.store.change((state) {
      permits.sweep(state, rights, last, _now());
      work(permits, state, rights);
    });
  }

  /// What a permit for this caller states. It throws when the server could not
  /// take it back, its lists of what was withdrawn being full.
  Future<PermitPayload> _permitFor(Caller caller, String? platform) async {
    final (user, device, bound) = _holdingOf(caller);
    final lifetime = offlineSettings.lifetime;
    final key = keyId(bound);
    final drawn = Uint8List(16);
    _pairingGate().auth.entropy(drawn);
    final fresh = 'a_${toBase64Url(drawn)}';
    late PermitPayload says;
    await _changeOffline(device, (permits, state, rights) {
      final now = _now();
      final allowed =
          rights.of(device, key, platform) ?? permits.readableOf(const {});
      var exp = now;
      var followed = 0;
      int? first;
      for (final permit in state.permits()) {
        if (permit.device != device || permit.platform != platform) {
          continue;
        }
        // The new one stands for those whose list it holds; it is followed until
        // the last of them ends.
        if (permit.root != allowed.root &&
            !state.files(permit.root).every(allowed.lists)) {
          followed++;
          first = min(first ?? permit.iat, permit.iat);
          continue;
        }
        exp = max(exp, permit.exp);
        state.dropPermit(permit);
      }
      if (first != null && followed >= permitsFollowed) {
        Permits.withdraw(state, now, {key: first}, const {});
      }
      final withdrawn = state.withdrawn();
      final counted = {
        key,
        ...withdrawn.keys.keys,
        for (final permit in state.permits()) permit.key,
      };
      if (counted.length > withdrawnLimit) {
        throw ServerProblem.unavailable(
          'Too many devices have a permit; try again later.',
        );
      }
      // Later than what ended others, of this device or of these files
      // (L-27.3-3)
      var iat = max(now, (withdrawn.keys[key] ?? -1) + 1);
      for (final MapEntry(key: file, value: at) in withdrawn.files.entries) {
        if (at >= iat && allowed.lists(file)) {
          iat = at + 1;
        }
      }
      says = PermitPayload(
        account: state.account(user, fresh),
        count: allowed.files.length,
        exp: iat + lifetime,
        iat: iat,
        key: bound,
        root: allowed.root,
        uid: _uid,
      );
      if (allowed.files.isNotEmpty) {
        // One that lists nothing opens nothing
        state.add(
          StoredPermit(
            device: device,
            platform: platform,
            key: key,
            iat: iat,
            exp: max(exp, says.exp),
            root: allowed.root,
          ),
          allowed.files,
        );
      }
    });
    return says;
  }

  /// The `mirrors` of a permit's answer: those the application names that a
  /// client may ask (L-27.1-5), one at a private address for a caller of a
  /// private network alone (L-19.7-4), 8 at most.
  Future<List<OfflineMirror>?> _offlineMirrors(
    ServerRequest request,
    Caller caller,
    String? platform,
  ) async {
    final namer = _permits?.options.mirrors;
    if (namer == null) {
      return null;
    }
    final address = request.remote;
    final List<OfflineMirror> named;
    try {
      named = await namer(
        OfflineQuery(
          platform: platform,
          address: address,
          account: caller.name!,
          deviceId: caller.deviceId!,
        ),
      );
    } on Object catch (error) {
      _failed(request, error); // a mirror is a hint: it costs no permit
      return null;
    }
    // A proxy's address says nothing of who is behind it
    final near =
        address != null && !request.remoteShared && plainHttpToPeer(address);
    final kept = <OfflineMirror>[];
    for (final one in named) {
      final mirror = usableOfflineMirror(one);
      if (mirror == null) {
        _failed(
          request,
          DocumentException(
            'a mirror whose address or spki is not one is not named: '
                '${limits.clip(one.url, 200)}',
            'mirrors',
          ),
        );
      } else if (near || !plainHttpToPeer(Uri.parse(mirror.url).host)) {
        kept.add(mirror);
        if (kept.length == mirrorsLimit) {
          break;
        }
      }
    }
    return kept.isEmpty ? null : kept;
  }

  /// `GET <base>/v1/offline` (SPEC.md § 27.1): a permit.
  Future<ServerReply> _offline(ServerRequest request, Caller caller) async {
    final platform = _platformOf(request, _query(request), false);
    final says = await _permitFor(caller, platform);
    final reply = await _jsonReply(
      request,
      200,
      Offline(
        schema: docs.schema,
        permit: await signPermit(await _grantKey!, says),
        expires: formatRfc3339(says.exp),
        files: OfflineList(
          url: '$base/v1/offline/files/${says.root}',
          count: says.count,
        ),
        mirrors: await _offlineMirrors(request, caller, platform),
      ).toJson(),
    );
    // Of the moment, and of one device (L-27.1-6)
    reply.headers.set('Cache-Control', 'no-store');
    reply.headers.remove('ETag');
    return reply;
  }

  /// `GET <base>/v1/offline/files/{root}` (SPEC.md § 27.2): the list that a
  /// permit made now for this caller has, for this platform or for one that it
  /// asked a permit for (L-27.2-1).
  Future<ServerReply> _offlineFiles(
    ServerRequest request,
    Caller caller,
    String root,
  ) async {
    final platform = _platformOf(request, _query(request), false);
    final (_, device, bound) = _holdingOf(caller);
    final key = keyId(bound);
    List<String>? files;
    if (_sha256Lower.hasMatch(root)) {
      await _changeOffline(device, (_, state, rights) {
        for (final asked in {
          platform,
          for (final permit in state.permits())
            if (permit.device == device) permit.platform,
        }) {
          final readable = rights.of(device, key, asked);
          if (readable != null && readable.root == root) {
            files = readable.files;
            return;
          }
        }
      });
    }
    final found = files;
    if (found == null) {
      throw ServerProblem.notFound(
        'Not the list that a permit of this device would have now: ask for a '
        'new one.',
      );
    }
    final reply = await _jsonReply(
      request,
      200,
      OfflineFiles(schema: docs.schema, files: found).toJson(),
    );
    // Its address names it (L-14-5)
    reply.headers.set('Cache-Control', 'private, max-age=31536000, immutable');
    return reply;
  }

  /// `GET <base>/v1/offline/withdrawn` (SPEC.md § 27.3): what was withdrawn,
  /// signed.
  Future<ServerReply> _offlineWithdrawn(
    ServerRequest request,
    Caller caller,
  ) async {
    _query(request);
    Map<String, Object?>? known;
    late Withdrawn changed;
    final permits = _permitsOf();
    await _changeOffline(_holdingOf(caller).$2, (_, state, _) {
      final signed = permits.signed;
      if (signed != null && signed.$1 == state.withdrawnAt()) {
        known = signed.$2;
      } else {
        changed = state.withdrawn();
      }
    });
    var document = known;
    if (document == null) {
      document = await signWithdrawn(await _grantKey!, _uid, changed);
      permits.signed = (changed.iat, document);
    }
    return _jsonReply(request, 200, document);
  }

  /// `PUT <base>/v1/offline/card` (SPEC.md § 27.5): the card of a console that
  /// shares.
  Future<ServerReply> _offlineCard(ServerRequest request, Caller caller) async {
    final permits = _permitsOf();
    final settings = permits.settings;
    if (!settings.peers) {
      // L-27.5-1
      throw ServerProblem(
        403,
        'forbidden',
        'This server does not let consoles give files.',
      );
    }
    _query(request);
    final body = _document(request);
    final peer = body['peer'];
    final spki = body['spki'];
    if (peer is! String ||
        !_validUid(peer) ||
        spki is! String ||
        !_sha256Lower.hasMatch(spki)) {
      throw ServerProblem.badRequest(
        'peer is a UUID in lower case, version 4 or 7, and spki 64 lower-case '
        'hex digits.',
      );
    }
    final (_, device, _) = _holdingOf(caller);
    final now = _now();
    final exp = now + settings.lifetime;
    await permits.options.store.change((state) {
      StoredCard? held;
      var mine = 0;
      for (final card in state.cards()) {
        if (card.exp < now) {
          continue;
        }
        if (card.peer == peer) {
          held = card;
        } else if (card.device == device) {
          mine++;
        }
      }
      if ((held != null && held.device != device) || mine >= cardsKept) {
        // L-27.5-2, without a word of whose it is (L-27.5-4)
        throw ServerProblem(
          409,
          'conflict',
          'Another device has a card for this peer, or this one has too many.',
        );
      }
      state.keepCard(
        StoredCard(peer: peer, device: device, exp: max(exp, held?.exp ?? 0)),
      );
    });
    final reply = await _jsonReply(
      request,
      200,
      OfflineCard(
        schema: docs.schema,
        card: await signCard(
          await _grantKey!,
          CardPayload(exp: exp, iat: now, peer: peer, spki: spki, uid: _uid),
        ),
        expires: formatRfc3339(exp),
      ).toJson(),
    );
    reply.headers.set('Cache-Control', 'no-store');
    reply.headers.remove('ETag');
    return reply;
  }

  /// `DELETE <base>/v1/offline/card`: the console shares no more (L-27.5-3).
  Future<ServerReply> _offlineCardDrop(
    ServerRequest request,
    Caller caller,
  ) async {
    _query(request);
    final (_, device, _) = _holdingOf(caller);
    await _permitsOf().options.store.change((state) {
      for (final card in state.cards()) {
        if (card.device == device) {
          state.dropCard(card.peer);
        }
      }
    });
    final headers = Headers();
    _setCaching(headers, request);
    return ServerReply(204, headers);
  }

  /// Forgets a deleted account: another of the same name gets another value. Its
  /// permits are withdrawn at the next request of the family, with its devices.
  Future<void> _forgetOffline(String user) async =>
      _permits?.options.store.change((state) => state.forgetAccount(user));
}
