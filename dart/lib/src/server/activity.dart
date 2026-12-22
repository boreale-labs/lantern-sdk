// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What an account's devices did (SPEC.md § 5.8), on the server's side: what
/// the server remembers for the account to read and erase.
///
/// The server does the protocol's work: it notes a pairing, a sign-out, a file
/// read, a backup and a request as they happen, keeps one download per device
/// and per title or homebrew within a day (L-5.8-11), erases what is older than
/// `activityDays` (L-5.8-12), and forgets an account that is deleted. What is
/// kept holds no address, key or token (L-5.8-4): a device's name and id, and
/// the title.
library;

import 'dart:async';

import '../generated/models.dart' show ActivityItem;
import 'time.dart';

/// The items kept per account, the oldest erased beyond.
const int activityLimit = 1000;

/// How many days a server may keep an item at most (SPEC.md § 5.8).
const int activityDaysLimit = 90;

/// An item, as an [ActivityStore] keeps it.
final class StoredActivity {
  /// Its id (`a_…`).
  final String id;

  /// The account.
  final String user;

  /// `download`, `save`, `request`, `signed_in` or `signed_out`.
  final String kind;

  /// When, Unix seconds.
  final int time;

  /// The device's name then.
  final String device;

  /// The device's id, which clients do not read.
  final String deviceId;

  /// The platform of what it is about.
  final String? platform;

  /// The title.
  final String? titleId;

  /// The homebrew's id.
  final String? homebrew;

  /// Its name, when the library knew it.
  final String? name;

  /// Its order, which the store gives.
  final int seq;

  /// An item.
  const StoredActivity({
    required this.id,
    required this.user,
    required this.kind,
    required this.time,
    required this.device,
    required this.deviceId,
    this.platform,
    this.titleId,
    this.homebrew,
    this.name,
    this.seq = 0,
  });

  /// The same item, at its place.
  StoredActivity at(int seq) => StoredActivity(
    id: id,
    user: user,
    kind: kind,
    time: time,
    device: device,
    deviceId: deviceId,
    platform: platform,
    titleId: titleId,
    homebrew: homebrew,
    name: name,
    seq: seq,
  );

  /// Whether both are a download of the same thing by the same device.
  bool sameDownload(StoredActivity other) =>
      kind == 'download' &&
      other.kind == kind &&
      other.user == user &&
      other.deviceId == deviceId &&
      other.platform == platform &&
      other.titleId == titleId &&
      other.homebrew == homebrew;

  /// The item as its account reads it.
  ActivityItem get document => ActivityItem(
    id: id,
    kind: kind,
    time: formatRfc3339(time),
    device: device,
    platform: platform,
    titleId: titleId,
    homebrew: homebrew,
    name: name,
  );
}

/// Where a server keeps the activity of its accounts. [MemoryActivity] holds
/// it in memory. Times are Unix seconds. What a store throws makes the server
/// answer 500.
abstract interface class ActivityStore {
  /// Keeps [item] as its account's newest; `false`, and nothing kept, for a
  /// download already kept after [since] ([StoredActivity.sameDownload]).
  /// Beyond [activityLimit] items, the account's oldest go. It must decide and
  /// keep at once, even when a device reads several files together.
  FutureOr<bool> add(StoredActivity item, int since);

  /// The items of [user] of after [since], the newest first.
  FutureOr<List<StoredActivity>> activity(String user, int since);

  /// Erases every account's items of [until] or before.
  FutureOr<void> purge(int until);

  /// Erases an account's items (its own `DELETE`, or its account deleted).
  FutureOr<void> forget(String user);
}

/// An [ActivityStore] in memory, for tests, demos and small servers.
final class MemoryActivity implements ActivityStore {
  // By account, the oldest first
  final Map<String, List<StoredActivity>> _items =
      <String, List<StoredActivity>>{};
  int _seq = 0;

  /// An empty store.
  MemoryActivity();

  @override
  bool add(StoredActivity item, int since) {
    final mine = _items.putIfAbsent(item.user, () => <StoredActivity>[]);
    if (mine.any((i) => i.time > since && i.sameDownload(item))) {
      return false;
    }
    mine.add(item.at(++_seq));
    if (mine.length > activityLimit) {
      mine.removeRange(0, mine.length - activityLimit);
    }
    return true;
  }

  @override
  List<StoredActivity> activity(String user, int since) => [
    for (final i in (_items[user] ?? const <StoredActivity>[]).reversed)
      if (i.time > since) i,
  ];

  @override
  void purge(int until) {
    for (final items in _items.values) {
      items.removeWhere((i) => i.time <= until);
    }
    _items.removeWhere((_, items) => items.isEmpty);
  }

  @override
  void forget(String user) => _items.remove(user);
}
