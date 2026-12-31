// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// One's own account and its activity (SPEC.md § 5.8): the family `account`,
/// which every active token has whatever its scopes, the lists the scope
/// `account` opens, and the sign-out, which a frozen account's device keeps.
/// The server's icon (§ 4.2) is here too.

/// A download of the same thing by the same device within this many seconds is
/// one (L-5.8-11).
const int _sameDownload = 86400;

/// What a file is of: its platform, its title id or its homebrew's id, its
/// name.
typedef _FileOf = (String, String?, String?, String?);

/// A device's name as its user gives it (SPEC.md § 5.2, § 5.8), or 400.
String _deviceName(String value) {
  final name = value.trim();
  if (!lineOk(name, limits.nameBytes) ||
      utf8.encode(value).length > limits.nameBytes) {
    throw ServerProblem.badRequest(
      "device is the device's name, 512 bytes at most, without control "
      'characters.',
    );
  }
  return name;
}

/// What a client says of itself (SPEC.md § 5.2), or 400.
ClientApp? _clientApp(ClientApp? app) {
  if (app == null) {
    return null;
  }
  if (![app.name, app.version].every((t) => lineOk(t, limits.nameBytes))) {
    throw ServerProblem.badRequest(
      'app is {name, version}, two texts of 512 bytes at most, without '
      'control characters.',
    );
  }
  return ClientApp(name: app.name.trim(), version: app.version.trim());
}

extension _OwnAccount on LanternServer {
  /// The routes of the family `account`, for a path of `account/…`.
  List<_Route> _accountRoutes(List<String> rest) => switch (rest) {
    [] => [
      _Route('account', _read, (r, c, s) => _account(r, c)),
      _Route('messages', ['PATCH'], (r, c, s) => _accountUpdate(r, c)),
    ],
    ['devices'] => [
      _Route('account.read', _read, (r, c, s) => _accountDevices(r, c)),
    ],
    ['devices', 'current'] => [
      _Route('account', ['PATCH'], (r, c, s) => _deviceUpdate(r, c)),
      _Route('sign_out', ['DELETE'], (r, c, s) => _signOut(r, c)),
    ],
    ['activity'] => [
      _Route('account.read', [
        'GET',
        'HEAD',
        'DELETE',
      ], (r, c, s) => _accountActivity(r, c)),
    ],
    _ => const [],
  };

  /// `GET <base>/v1/server/icon/{name}`: the server's icon, for whoever
  /// reaches it (L-4.2-14): its address holds its SHA-256, and never changes.
  ServerReply _serverIcon(ServerRequest request, String name) {
    final icon = _about?.iconFile;
    if (icon == null) {
      throw ServerProblem.notFound('No such route on this server.');
    }
    if (request.method != 'GET' && request.method != 'HEAD') {
      throw ServerProblem.methodNotAllowed(_read);
    }
    if (name != _about?.iconName) {
      throw ServerProblem.notFound('No such image.');
    }
    final ServerReply reply;
    if (_etagMatches(request.headers['If-None-Match'] ?? '', icon.etag)) {
      reply = ServerReply(304, Headers()..set('ETag', icon.etag));
    } else {
      reply = _serveFile(request, icon);
      reply.headers.remove('Vary'); // the same for every caller
    }
    reply.headers.set('Cache-Control', 'public, max-age=31536000, immutable');
    return reply;
  }

  /// The caller's account and device, as they are now.
  Future<(AccountInfo, String, TokenRecord)> _me(Caller caller) async {
    final gate = _pairingGate();
    final account = await gate.auth.accounts.account(_owner(caller));
    if (account != null) {
      for (final (hash, record) in await gate.auth.tokens.list()) {
        if (record.id == caller.deviceId && record.account == account.name) {
          return (account, hash, record);
        }
      }
    }
    throw _deadToken();
  }

  ServerProblem _deadToken() => ServerProblem.unauthorized(
    'Unknown, revoked or expired token.',
    invalidToken: true,
  );

  /// The devices of an account whose token still works.
  Future<List<TokenRecord>> _devicesOf(String user) async {
    final now = _now();
    return [
      for (final (_, r) in await _pairingGate().auth.tokens.list())
        if (r.account == user && (r.expires ?? now + 1) > now) r,
    ];
  }

  /// The ids of the devices, of [user] or of everyone, whose token still works.
  Future<Set<String>> _deviceIds([String? user]) async {
    final now = _now();
    return {
      for (final (_, r) in await _pairingGate().auth.tokens.list())
        if ((user == null || r.account == user) && (r.expires ?? now + 1) > now)
          r.id,
    };
  }

  /// A device of the caller's account, for its user: no key, no address
  /// (L-5.8-4).
  AccountDevice _ownDevice(
    Caller caller,
    AccountInfo account,
    TokenRecord device, {
    int? schema,
  }) {
    final used = device.lastUsed;
    final expires = device.expires;
    return AccountDevice(
      schema: schema,
      id: device.id,
      device: device.device,
      current: device.id == caller.deviceId ? true : null,
      app: device.app,
      scopes: [
        for (final s in device.scopes)
          if (account.scopes.contains(s)) s,
      ],
      bound: device.key != null,
      created: formatRfc3339(device.created),
      lastUsed: used == null ? null : formatRfc3339(used),
      expires: expires == null ? null : formatRfc3339(expires),
      ratingCap: stricterCap(device.ratingCap, account.ratingCap),
    );
  }

  /// `GET <base>/v1/account`: the account and the calling device, with only the
  /// counts of what the token may list (L-5.8-2).
  Future<ServerReply> _account(ServerRequest request, Caller caller) async {
    _query(request);
    final (account, _, device) = await _me(caller);
    final user = account.name;
    final reads = _allows(caller, 'account');
    final saves = _saves;
    final requests = _requests;
    final messages = _messages != null && _allows(caller, 'messages')
        ? await _messageTotals(user)
        : null;
    final apps = _offers('app_backups') && _allows(caller, 'app_backups')
        ? _appBackups
        : null;
    final views = messages != null && _parts.views
        ? await _messagesLock.run(() async => _messagesOf().sharesViews(user))
        : null;
    final created = account.created;
    return _jsonReply(
      request,
      200,
      AccountDetails(
        schema: docs.schema,
        name: user,
        state: caller.state.word,
        created: created == null ? null : formatRfc3339(created),
        scopes: reads
            ? [
                for (final s in gen.scopes)
                  if (account.scopes.contains(s)) s,
              ]
            : null,
        views: views,
        device: _ownDevice(caller, account, device),
        totals: AccountTotals(
          devices: reads ? (await _devicesOf(user)).length : null,
          saves: saves != null && _allows(caller, 'saves')
              ? (await _savesLock.run(
                  () async => saves.store.saves(user),
                )).length
              : null,
          requests: requests != null && _allows(caller, 'requests')
              ? (await _requestsLock.run(
                  () async => requests.requests(user),
                )).length
              : null,
          messages: messages?.seen,
          unread: messages?.unread,
          unreadQuiet: messages?.quiet,
          appBackups: apps == null
              ? null
              : (await _appBackupsLock.run(
                  () async => apps.store.backups(user),
                )).length,
          telemetry: reads ? await _telemetryTotal(user) : null,
        ),
      ).toJson(),
    );
  }

  /// How many entries of telemetry the account has; `null` without the family.
  Future<int?> _telemetryTotal(String user) async {
    final records = telemetry;
    await records?.refresh();
    return records == null || !records.offered
        ? null
        : (await records.entries(user: user)).length;
  }

  /// `PATCH <base>/v1/account`: `views`, whether the account says which
  /// messages it saw (SPEC.md § 5.9), which it alone sets (L-5.9-53).
  Future<ServerReply> _accountUpdate(
    ServerRequest request,
    Caller caller,
  ) async {
    final store = _messagesOf();
    _query(request);
    final views = _typedDocument(
      request,
      'views is true or false.',
      AccountUpdate.fromJson,
    ).views;
    await _messagesLock.run(() async {
      if (views && !_parts.views) {
        throw ServerProblem(
          403,
          'forbidden',
          'This server does not keep which messages were seen.',
        );
      }
      await store.shareViews(_owner(caller), share: views);
    });
    return _account(request, caller);
  }

  /// `GET <base>/v1/account/devices`: the last paired first.
  Future<ServerReply> _accountDevices(
    ServerRequest request,
    Caller caller,
  ) async {
    final q = _query(request);
    final (account, _, _) = await _me(caller);
    final page = await _adminPage(
      request,
      q,
      await _devicesOf(account.name),
      (d) => <Object>[-d.created, d.id],
      scopeOf(['account-devices', account.name]),
    );
    return _jsonReply(
      request,
      200,
      AccountDevices(
        schema: docs.schema,
        items: [for (final d in page.items) _ownDevice(caller, account, d)],
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  /// `PATCH <base>/v1/account/devices/current`: the calling device's name, its
  /// app, or both (L-5.8-5).
  Future<ServerReply> _deviceUpdate(
    ServerRequest request,
    Caller caller,
  ) async {
    _query(request);
    final body = _typedDocument(
      request,
      'A change is {schema, device?, app?}.',
      AccountDeviceUpdate.fromJson,
    );
    final given = body.device;
    final name = given == null ? null : _deviceName(given);
    final app = _clientApp(body.app);
    if (name == null && app == null) {
      throw ServerProblem.badRequest(
        "Give device (the device's new name), app, or both.",
      );
    }
    final (account, hash, _) = await _me(caller);
    final after = await _pairingGate().auth.tokens.update(
      hash,
      device: name,
      app: app,
    );
    if (after == null) {
      throw _deadToken();
    }
    return _jsonReply(
      request,
      200,
      _ownDevice(caller, account, after, schema: docs.schema).toJson(),
    );
  }

  /// `DELETE <base>/v1/account/devices/current`: revokes the caller's own token
  /// (L-5.8-6), a frozen account's too (L-5.8-7); nothing else goes.
  Future<ServerReply> _signOut(ServerRequest request, Caller caller) async {
    _query(request);
    // A suspended device leaves its key behind, so that pairing again does not
    // lift the suspension (L-5.11-11)
    final tokens = _pairingGate().auth.tokens;
    if (tokens case final Holds holds) {
      final (_, _, record) = await _me(caller);
      if (record.suspendedAt(_now())) {
        await holds.hold(record);
      }
    }
    await revokeDevice(caller.deviceId ?? '');
    return _noContent(request);
  }

  /// `GET` and `DELETE <base>/v1/account/activity`.
  Future<ServerReply> _accountActivity(
    ServerRequest request,
    Caller caller,
  ) async {
    final q = _query(request);
    final user = _owner(caller);
    if (request.method == 'DELETE') {
      await _activity?.forget(user);
      return _noContent(request);
    }
    final hider = await _hider(caller);
    final rated = <(String, String), List<Rating>?>{
      if (caller.ratingCap != null && _lib.offers('homebrew'))
        for (final e in await _lib.homebrew(const []))
          (e.platform, e.id): e.ratings,
    };
    // Within the token's rating cap (L-5.8-13)
    bool hidden(StoredActivity i) {
      final platform = i.platform ?? '';
      final title = i.titleId;
      final homebrew = i.homebrew;
      return title != null && hider.hides(platform, title) ||
          homebrew != null && hider.hidesRated(rated[(platform, homebrew)]);
    }

    final page = await _adminPage(
      request,
      q,
      [
        for (final i in await activityOf(user))
          if (!hidden(i)) i,
      ],
      (i) => <Object>[-i.seq],
      scopeOf(['account-activity', user]),
    );
    return _jsonReply(
      request,
      200,
      AccountActivity(
        schema: docs.schema,
        items: [for (final i in page.items) i.document],
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  // What is noted.

  Future<void> _noteActivity(
    String user,
    String deviceId,
    String device,
    String kind, {
    String? platform,
    String? titleId,
    String? homebrew,
    String? name,
  }) => _underway.run(() async {
    final store = _activity;
    // Nothing is kept for an account deleted meanwhile (L-5.7-7)
    if (store == null ||
        await _pairingGate().auth.accounts.account(user) == null) {
      return;
    }
    await _purgeActivity(store);
    await store.add(
      StoredActivity(
        id: 'a_${toBase64Url(_random(_pairingGate().auth.entropy, 9))}',
        user: user,
        kind: kind,
        time: _now(),
        device: device,
        deviceId: deviceId,
        platform: platform,
        titleId: titleId,
        homebrew: homebrew,
        name: name,
      ),
      _now() - _sameDownload,
    );
  });

  /// Erases what is older than `activityDays` (L-5.8-12), once a minute at
  /// most.
  Future<void> _purgeActivity(ActivityStore store) async {
    final now = _now();
    if (_due(_activityPurged, now)) {
      _activityPurged = now;
      await store.purge(now - _activityDays * 86400);
    }
  }

  /// Whether what was last purged at [last] is to be again.
  bool _due(int? last, int now) => last == null || (now - last).abs() >= 60;

  /// What the caller's device did to a title, or to a homebrew.
  Future<void> _note(
    Caller caller,
    String kind,
    String platform, {
    String? titleId,
    String? homebrew,
    String? name,
  }) async {
    final device = caller.deviceId;
    if (_activity == null || device == null) {
      return;
    }
    await _noteActivity(
      _owner(caller),
      device,
      caller.device ?? '?',
      kind,
      platform: platform,
      titleId: titleId,
      homebrew: homebrew,
      name:
          name ??
          (titleId == null ? null : await _titleName(platform, titleId)),
    );
  }

  /// A device read the file [id] of an app or of a homebrew: what it is is
  /// looked up once per file, whose id never names another.
  Future<void> _noteDownload(Caller caller, String id) async {
    if (_activity == null || caller.deviceId == null) {
      return;
    }
    var what = _fileOf[id];
    if (what == null) {
      what = await _whatIs(id);
      if (what == null) {
        return;
      }
      if (_fileOf.length >= 1024) {
        _fileOf.clear();
      }
      _fileOf[id] = what;
    }
    final (platform, titleId, homebrew, name) = what;
    await _note(
      caller,
      'download',
      platform,
      titleId: titleId,
      homebrew: homebrew,
      name: name,
    );
  }

  Future<_FileOf?> _whatIs(String id) async {
    final tail = '/files/$id';
    for (final a in await _allApps()) {
      if (a.file.endsWith(tail)) {
        return (
          a.platform,
          a.titleId,
          null,
          await _titleName(a.platform, a.titleId),
        );
      }
    }
    if (_lib.offers('homebrew')) {
      for (final e in await _lib.homebrew(const [])) {
        if (packagesOf(e).any((p) => p.file.endsWith(tail))) {
          return (e.platform, null, e.id, e.name);
        }
      }
    }
    return null;
  }
}
