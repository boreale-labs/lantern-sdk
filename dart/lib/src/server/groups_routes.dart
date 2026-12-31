// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// One request: 16 documents in base64, and room.
const int _groupBody = 512 << 10;

/// A sealed document, in base64.
const int _groupSealedText = (groupSealedLimit + 2) ~/ 3 * 4;

typedef _Sent = ({String name, int seq, String sealed});

ServerProblem _badGroup() => ServerProblem.badRequest(
  'documents is 0 to 16 of {name, seq, sealed}, each name once (SPEC.md § 28).',
);

ServerProblem _groupTooLarge(String detail) =>
    ServerProblem(413, 'too_large', detail);

/// One document sent. What is not sealed is refused, and never kept (L-28-9).
_Sent _sentDocument(Object? value) {
  if (value is! Map<Object?, Object?>) {
    throw _badGroup();
  }
  final name = value['name'];
  final seq = value['seq'];
  final sealed = value['sealed'];
  if (name is! String ||
      !isGroupName(name) ||
      seq is! int ||
      seq < 1 ||
      seq > groupSeqLimit ||
      sealed is! String) {
    throw _badGroup();
  }
  final large = _groupTooLarge(
    'A sealed document is $groupSealedLimit bytes at most (SPEC.md § 28).',
  );
  if (sealed.length > _groupSealedText) {
    throw large;
  }
  final Uint8List raw;
  try {
    raw = base64.decode(sealed);
  } on FormatException {
    throw _badGroup();
  }
  if (raw.length > groupSealedLimit) {
    throw large;
  }
  if (groupKeyIdOf(raw) == null) {
    throw ServerProblem.badRequest(
      "A group's document begins with $groupMagic (SPEC.md § 28).",
    );
  }
  return (name: name, seq: seq, sealed: sealed);
}

/// The routes of one account's groups (SPEC.md § 28): the caller's account's
/// and no other's, administrators included (L-28-8). Nothing here is in the
/// account's activity, and no event tells of it.
extension _Groups on LanternServer {
  List<_Route> _groupRoutes(List<String> rest) => switch (rest) {
    [final homebrew] when homebrew.isNotEmpty => [
      _Route('groups', ['POST'], (r, c, s) => _groupExchange(r, c, homebrew)),
      _Route('groups', ['DELETE'], (r, c, s) => _groupErase(r, c, homebrew)),
    ],
    [final homebrew, 'devices', 'current'] when homebrew.isNotEmpty => [
      _Route('groups', ['DELETE'], (r, c, s) => _groupLeave(r, c, homebrew)),
    ],
    _ => const [],
  };

  /// The account and the device of a caller of this family, whose token is
  /// bound to its key (L-28-2).
  (String, String) _grouped(Caller caller, String homebrew) {
    if (!_hasAKey(caller)) {
      throw ServerProblem(
        403,
        'forbidden',
        'A group is for a device whose token is bound to its key.',
      );
    }
    if (!isHomebrewId(homebrew)) {
      throw ServerProblem.badRequest("Not a homebrew's id (SPEC.md § 8.1).");
    }
    return (caller.name!, caller.deviceId!);
  }

  Future<ServerReply> _groupExchange(
    ServerRequest request,
    Caller caller,
    String homebrew,
  ) async {
    final (user, device) = _grouped(caller, homebrew);
    _query(request);
    final body = _document(request, _groupBody, {'sealed': _groupBody});
    final since = body['since'];
    if (since is! String?) {
      throw ServerProblem.badRequest('since is a string (SPEC.md § 28).');
    }
    final documents = body['documents'];
    if (documents is! List<Object?> || documents.length > groupNamesLimit) {
      throw _badGroup();
    }
    final sent = [for (final d in documents) _sentDocument(d)];
    if ({for (final d in sent) d.name}.length != sent.length) {
      throw _badGroup();
    }
    final answer = await _groupsLock.run(
      () => _exchange(user, device, homebrew, since, sent),
    );
    return _jsonReply(request, 200, answer.toJson());
  }

  Future<GroupExchange> _exchange(
    String user,
    String device,
    String homebrew,
    String? since,
    List<_Sent> sent,
  ) async {
    final store = _groups!;
    // A token revoked or expired elsewhere (L-28-12), the caller's own too
    final live = await _sweepGroupsOf(store, user);
    if (!live.contains(device)) {
      throw ServerProblem.unauthorized('Unknown, revoked or expired token.');
    }
    final count = await store.change();
    // A `since` this server no longer knows gives everything, and no error.
    final after = since != null && _groupSince.hasMatch(since)
        ? int.tryParse(since.substring(2)) ?? 0
        : 0;
    final seenUpTo = after <= count ? after : 0;
    var kept = await store.documents(user);
    var mine = {
      for (final d in kept)
        if (d.homebrew == homebrew && d.device == device) d.name: d,
    };
    if (sent.isNotEmpty) {
      if (mine.isEmpty && !groupsNew) {
        // L-28-5
        throw ServerProblem(
          403,
          'forbidden',
          'This server takes no new device in a group (SPEC.md § 28).',
        );
      }
      final homebrews = {
        for (final d in kept)
          if (d.device == device && d.homebrew != homebrew) d.homebrew,
      };
      if (homebrews.length >= groupHomebrewsLimit) {
        throw _groupTooLarge(
          "A device takes part in $groupHomebrewsLimit homebrews' groups at "
          'most.',
        );
      }
      if ({...mine.keys, for (final d in sent) d.name}.length >
          groupNamesLimit) {
        throw _groupTooLarge(
          'A device keeps $groupNamesLimit names for one homebrew at most.',
        );
      }
    }
    // One sent again, or older, is ignored, not refused (L-28-7).
    final newer = [
      for (final d in sent)
        if (mine[d.name] == null || d.seq > mine[d.name]!.seq)
          StoredGroupDocument(
            user: user,
            homebrew: homebrew,
            device: device,
            name: d.name,
            seq: d.seq,
            sealed: d.sealed,
          ),
    ];
    if (newer.isNotEmpty) {
      await store.keep(newer);
      kept = await store.documents(user);
    }
    final group = [
      for (final d in kept)
        if (d.homebrew == homebrew) d,
    ]..sort((a, b) => a.name.compareTo(b.name));
    mine = {
      for (final d in group)
        if (d.device == device) d.name: d,
    };
    final now = formatRfc3339(_now() - _now() % 60);
    if (mine.isNotEmpty && await store.seen(device) != now) {
      await store.saw(device, now);
    }
    final others = {
      for (final d in group)
        if (d.device != device) d.device,
    }.toList()..sort();
    return GroupExchange(
      schema: docs.schema,
      since: 'g_${await store.change()}',
      devices: [
        GroupExchangeDevices(
          deviceId: device,
          current: true,
          documents: [
            for (final d in mine.values)
              GroupExchangeDevicesDocuments(name: d.name, seq: d.seq),
          ],
        ),
        for (final other in others)
          GroupExchangeDevices(
            deviceId: other,
            current: false,
            seen: await store.seen(other),
            documents: [
              for (final d in group)
                if (d.device == other && d.change > seenUpTo)
                  GroupExchangeDevicesDocuments(
                    name: d.name,
                    seq: d.seq,
                    sealed: d.sealed,
                  ),
            ],
          ),
      ],
    );
  }

  Future<ServerReply> _groupLeave(
    ServerRequest request,
    Caller caller,
    String homebrew,
  ) async {
    final (user, device) = _grouped(caller, homebrew);
    _query(request);
    await _groupsLock.run(
      () async => _groups!.erase(user, homebrew: homebrew, device: device),
    );
    return _noContent(request);
  }

  Future<ServerReply> _groupErase(
    ServerRequest request,
    Caller caller,
    String homebrew,
  ) async {
    final (user, _) = _grouped(caller, homebrew);
    _query(request);
    await _groupsLock.run(() async => _groups!.erase(user, homebrew: homebrew));
    return _noContent(request);
  }

  /// Erases what the devices of [user] without an access left (L-28-12), and
  /// gives those that have one. Call it under [_groupsLock].
  Future<Set<String>> _sweepGroupsOf(GroupStore store, String user) async {
    final devices = {for (final d in await store.documents(user)) d.device};
    // Read last: a device just paired is there
    final live = await _deviceIds(user);
    for (final gone in devices.difference(live)) {
      await store.erase(user, device: gone);
    }
    return live;
  }

  /// The same for every account, once a minute at most.
  Future<void> _sweepGroups() async {
    final store = _groups;
    final now = _now();
    if (store == null || !_due(_groupsSwept, now)) {
      return;
    }
    _groupsSwept = now;
    await _groupsLock.run(() async {
      for (final user in await store.users()) {
        await _sweepGroupsOf(store, user);
      }
    });
  }

  /// Erases what a device left, or an account all of it (L-28-12).
  Future<void> _forgetGroups(String user, {String? device}) async {
    final store = _groups;
    if (store != null) {
      await _groupsLock.run(() async => store.erase(user, device: device));
    }
  }
}

final RegExp _groupSince = RegExp(r'^g_\d{1,19}$');
