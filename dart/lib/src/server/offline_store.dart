// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a server keeps of the permits it signs (SPEC.md § 27), and its settings.
library;

import 'dart:async';

import '../error.dart';
import '../generated/models.dart' show OfflineMirror;
import '../offline.dart';

/// What the server's owner chose of the permits, which
/// `LanternServer.offlineSettings` changes while it runs.
final class OfflineSettings {
  /// Offers the family to nobody.
  final bool off;

  /// How many seconds a permit is good, an hour to 30 days (a week by default):
  /// the longest that a right withdrawn can last at a holder cut off from the
  /// server, which an owner is told where they set it (L-27.7-1).
  final int lifetime;

  /// Whether consoles give files on a permit too (SPEC.md § 27.5); not by
  /// default.
  final bool peers;

  /// The settings.
  const OfflineSettings({
    this.off = false,
    this.lifetime = permitLifetime,
    this.peers = false,
  });

  /// Throws a [DocumentException] for a lifetime out of [permitLifetimeRange].
  void check() {
    if (lifetime < permitLifetimeRange.$1 ||
        lifetime > permitLifetimeRange.$2) {
      throw const DocumentException(
        '3600 to 2592000 seconds (SPEC.md § 27)',
        'offline.lifetime',
      );
    }
  }
}

/// Who asks for a permit ([OfflineMirrorNamer]).
final class OfflineQuery {
  /// The platform the caller named, `null` when it named none.
  final String? platform;

  /// The caller's network address, as the listener gives it.
  final String? address;

  /// The caller's account.
  final String account;

  /// The caller's device.
  final String deviceId;

  /// Who asks.
  const OfflineQuery({
    this.platform,
    this.address,
    required this.account,
    required this.deviceId,
  });
}

/// Names the mirrors that take permits (SPEC.md § 27.1), each with a `Holder`.
/// One that throws costs no permit: `onError` is told, and it goes without any.
typedef OfflineMirrorNamer =
    FutureOr<List<OfflineMirror>> Function(OfflineQuery query);

/// Permits, with which a client goes on with a mirror or a console nearby while
/// the server is away (SPEC.md § 27): give it to `ServerOptions.offline`.
final class OfflineOptions {
  /// Where the server keeps what it signed. One that forgot it would never
  /// withdraw it (L-27.3-2): a real server keeps it in a file, with
  /// `SqliteOffline` of `package:lantern_protocol_sqlite`.
  final OfflineStore store;

  /// What the server's owner chose.
  final OfflineSettings settings;

  /// Names the mirrors that take permits; none by default.
  final OfflineMirrorNamer? mirrors;

  /// The SHA-256 of the files that the library lacks for a moment, on a disk
  /// that was unplugged: they are not withdrawn for that. It throws
  /// `ServerProblem.unavailable` while what the library holds is not known,
  /// during a scan.
  final FutureOr<Iterable<String>> Function()? away;

  /// The options of the family `offline`.
  const OfflineOptions({
    required this.store,
    this.settings = const OfflineSettings(),
    this.mirrors,
    this.away,
  });
}

/// A permit still good, as the server follows it: whose, and the list it stands
/// for.
final class StoredPermit {
  /// What the store calls it, from 1, higher for each one added;
  /// [OfflineState.add] gives it.
  final int id;

  /// The device's id.
  final String device;

  /// The platform it asked for; `null` for all.
  final String? platform;

  /// The `keyid` of its key.
  final String key;

  /// When the permit was made.
  final int iat;

  /// The latest end of the permits this one stands for.
  final int exp;

  /// The root of its list.
  final String root;

  /// A permit followed.
  const StoredPermit({
    this.id = 0,
    required this.device,
    this.platform,
    required this.key,
    required this.iat,
    required this.exp,
    required this.root,
  });

  /// The same, with another list, or as the store calls it.
  StoredPermit copyWith({int? id, String? root}) => StoredPermit(
    id: id ?? this.id,
    device: device,
    platform: platform,
    key: key,
    iat: iat,
    exp: exp,
    root: root ?? this.root,
  );
}

/// The card of a console that shares.
final class StoredCard {
  /// Its peer's `uid`.
  final String peer;

  /// The device it was given to.
  final String device;

  /// When it ends.
  final int exp;

  /// A card.
  const StoredCard({
    required this.peer,
    required this.device,
    required this.exp,
  });
}

/// What an [OfflineStore] keeps, inside one change of it.
abstract interface class OfflineState {
  /// All the permits, the oldest first.
  List<StoredPermit> permits();

  /// The list of this root, in ascending order; empty when no permit has it.
  List<String> files(String root);

  /// Follows a permit, whose list is [files], in ascending order; its
  /// [StoredPermit.id] is the store's to give, never one it gave before.
  void add(StoredPermit permit, List<String> files);

  /// Follows it no more; its list goes with the last permit that has it.
  void dropPermit(StoredPermit permit);

  /// When what was withdrawn last changed, 0 at first.
  int withdrawnAt();

  /// What was withdrawn.
  Withdrawn withdrawn();

  /// Adds these entries, or puts them later, never earlier, and says that the
  /// list changed at their [Withdrawn.iat].
  void withdraw(Withdrawn entries);

  /// Drops the entries of before [before], and says that the list changed at
  /// [iat] if there were any.
  void forgetWithdrawn(int iat, int before);

  /// The cards, by their peers.
  List<StoredCard> cards();

  /// Keeps a card, in place of the one of the same peer.
  void keepCard(StoredCard card);

  /// Drops the card of this peer.
  void dropCard(String peer);

  /// The value of the account [user] in a permit: [fresh] the first time, and
  /// that one after (L-27.1-4).
  String account(String user, String fresh);

  /// Forgets that value.
  void forgetAccount(String user);
}

/// Where a server keeps what it signed (SPEC.md § 27).
abstract interface class OfflineStore {
  /// Runs [work] on what is kept, once: one change at a time, for all the
  /// processes of the server, whole or not at all (when it throws, nothing is
  /// kept), and once made, it outlives a power cut.
  FutureOr<void> change(void Function(OfflineState state) work);
}

/// An [OfflineStore] in memory, for tests and demos: a server that restarts with
/// it forgets the permits it signed, and never withdraws them.
final class MemoryOffline implements OfflineStore {
  _MemoryState _state = _MemoryState();

  /// An empty store.
  MemoryOffline();

  @override
  void change(void Function(OfflineState state) work) {
    final next = _MemoryState.of(_state);
    work(next);
    _state = next;
  }
}

final class _MemoryState implements OfflineState {
  final List<StoredPermit> _permits;
  final Map<String, List<String>> _lists;
  final Map<String, int> _keys;
  final Map<String, int> _files;
  final Map<String, StoredCard> _cards;
  final Map<String, String> _accounts;
  int _next = 0;
  int _changed = 0;

  _MemoryState()
    : _permits = [],
      _lists = {},
      _keys = {},
      _files = {},
      _cards = {},
      _accounts = {};

  _MemoryState.of(_MemoryState other)
    : _permits = [...other._permits],
      _lists = {...other._lists},
      _keys = {...other._keys},
      _files = {...other._files},
      _cards = {...other._cards},
      _accounts = {...other._accounts},
      _next = other._next,
      _changed = other._changed;

  @override
  List<StoredPermit> permits() => [..._permits];

  @override
  List<String> files(String root) => _lists[root] ?? const [];

  @override
  void add(StoredPermit permit, List<String> files) {
    _lists.putIfAbsent(permit.root, () => List.unmodifiable(files));
    _permits.add(permit.copyWith(id: ++_next));
  }

  @override
  void dropPermit(StoredPermit permit) {
    _permits.removeWhere((p) => p.id == permit.id);
    if (!_permits.any((p) => p.root == permit.root)) {
      _lists.remove(permit.root);
    }
  }

  @override
  int withdrawnAt() => _changed;

  @override
  Withdrawn withdrawn() =>
      Withdrawn(iat: _changed, keys: {..._keys}, files: {..._files});

  @override
  void withdraw(Withdrawn entries) {
    _later(_keys, entries.keys);
    _later(_files, entries.files);
    _changed = entries.iat;
  }

  static void _later(Map<String, int> entries, Map<String, int> more) {
    for (final MapEntry(key: name, value: at) in more.entries) {
      if (at > (entries[name] ?? -1)) {
        entries[name] = at;
      }
    }
  }

  @override
  void forgetWithdrawn(int iat, int before) {
    final count = _keys.length + _files.length;
    _keys.removeWhere((_, at) => at < before);
    _files.removeWhere((_, at) => at < before);
    if (_keys.length + _files.length < count) {
      _changed = iat;
    }
  }

  @override
  List<StoredCard> cards() =>
      _cards.values.toList()..sort((a, b) => a.peer.compareTo(b.peer));

  @override
  void keepCard(StoredCard card) => _cards[card.peer] = card;

  @override
  void dropCard(String peer) => _cards.remove(peer);

  @override
  String account(String user, String fresh) =>
      _accounts.putIfAbsent(user, () => fresh);

  @override
  void forgetAccount(String user) => _accounts.remove(user);
}
