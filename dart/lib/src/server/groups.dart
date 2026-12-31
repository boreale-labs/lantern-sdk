// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// One account's devices together (SPEC.md § 28), on the server's side: what a
/// server keeps of them.
///
/// A store holds, for each account, homebrew, device and name, the last sealed
/// document taken, as sent, and reads none: it has no key. The server does the
/// protocol's work: who may take part, the turns, the limits and what is
/// erased.
library;

import 'dart:async';

/// The most homebrews whose groups one device takes part in (L-28-10).
const int groupHomebrewsLimit = 8;

/// A sealed document as it was sent.
final class StoredGroupDocument {
  /// The account.
  final String user;

  /// The homebrew whose group it is.
  final String homebrew;

  /// The id of the device that sent it.
  final String device;

  /// Its name.
  final String name;

  /// Its turn.
  final int seq;

  /// Its sealed bytes, in base64.
  final String sealed;

  /// The store's count when it was kept: what an answer's `since` is compared
  /// with. The store sets it.
  final int change;

  /// A document.
  const StoredGroupDocument({
    required this.user,
    required this.homebrew,
    required this.device,
    required this.name,
    required this.seq,
    required this.sealed,
    this.change = 0,
  });
}

/// What the server keeps of its accounts' groups. The server calls it one
/// request at a time.
abstract interface class GroupStore {
  /// What an account's devices keep, every homebrew.
  FutureOr<List<StoredGroupDocument>> documents(String user);

  /// Keeps each in place of the one of its account, homebrew, device and name,
  /// with the next `change`, set here.
  FutureOr<void> keep(List<StoredGroupDocument> documents);

  /// The `change` of the last document kept, never one given before.
  FutureOr<int> change();

  /// Notes when a device last passed, to the minute.
  FutureOr<void> saw(String device, String at);

  /// When it did, `null` when nothing was noted.
  FutureOr<String?> seen(String device);

  /// The accounts whose devices keep something.
  FutureOr<Set<String>> users();

  /// Erases an account's documents, of one homebrew or all, of one device or
  /// all.
  FutureOr<void> erase(String user, {String? homebrew, String? device});

  /// Erases everything: its owner turned the family off (L-28-12).
  FutureOr<void> clear();
}

/// Groups held in memory: gone with the process, which L-28-40 has its devices
/// send again.
final class MemoryGroups implements GroupStore {
  final Map<(String, String, String, String), StoredGroupDocument> _documents =
      {};
  final Map<String, String> _seen = {};

  // From the clock, so that a `since` given before a restart is below every
  // document sent again after it
  int _change = DateTime.now().millisecondsSinceEpoch;

  @override
  List<StoredGroupDocument> documents(String user) => [
    for (final d in _documents.values)
      if (d.user == user) d,
  ];

  @override
  void keep(List<StoredGroupDocument> documents) {
    for (final d in documents) {
      _documents[(d.user, d.homebrew, d.device, d.name)] = StoredGroupDocument(
        user: d.user,
        homebrew: d.homebrew,
        device: d.device,
        name: d.name,
        seq: d.seq,
        sealed: d.sealed,
        change: ++_change,
      );
    }
  }

  @override
  int change() => _change;

  @override
  void saw(String device, String at) => _seen[device] = at;

  @override
  String? seen(String device) => _seen[device];

  @override
  Set<String> users() => {for (final d in _documents.values) d.user};

  @override
  void erase(String user, {String? homebrew, String? device}) {
    _documents.removeWhere(
      (_, d) =>
          d.user == user &&
          (homebrew == null || d.homebrew == homebrew) &&
          (device == null || d.device == device),
    );
    final still = {for (final d in _documents.values) d.device};
    _seen.removeWhere((id, _) => !still.contains(id));
  }

  @override
  void clear() {
    _documents.clear();
    _seen.clear();
  }
}
