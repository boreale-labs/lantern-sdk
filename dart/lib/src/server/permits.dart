// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a server signs in advance (SPEC.md § 27), over an [OfflineStore].
library;

import 'dart:convert';
import 'dart:math' show max;

import '../digest.dart' show sha256Hex;
import '../offline.dart';
import '../recent.dart';
import 'offline_store.dart';

/// The files a device may read now: every one, and those its permit lists, in
/// ascending order, whose tree has the root.
final class Readable {
  /// Every one of them.
  final Set<String> every;

  /// Those a permit lists.
  final List<String> files;

  /// The root of [files].
  final String root;

  /// What a device may read.
  const Readable(this.every, this.files, this.root);

  /// Whether its permit lists all of them.
  bool get whole => every.length == files.length;

  /// Whether its permit lists [file].
  bool lists(String file) => placeOf(files, file) >= 0;
}

/// Who may read what, at one moment.
abstract interface class Rights {
  /// Every file the server serves to someone.
  Set<String> get held;

  /// Those on a disk that was unplugged for a moment, which need not be
  /// withdrawn.
  Set<String> get away;

  /// What this device may read, for this platform (`null`: all); `null` when it
  /// is no longer one of the server's, with this key and the right to read the
  /// library.
  Readable? of(String device, String key, String? platform);
}

/// The permits followed for one device and one platform: more than one only
/// while a file is away for a moment.
const int permitsFollowed = 8;

/// The consoles one device may have a card for.
const int cardsKept = 4;

/// What a server signs in advance, over an [OfflineStore].
///
/// A permit cannot be called back. So the server remembers the list of each one
/// that is still good, and compares it, at each request of the family, with what
/// its device may read now: whatever took a right away (a device revoked, an
/// account frozen, a file hidden or removed, a rating cap), what changed is
/// withdrawn, without a hook in each place that changes a right.
final class Permits {
  /// What the application gave.
  final OfflineOptions options;

  /// What the server's owner chose, now.
  OfflineSettings settings;

  /// The last list of what was withdrawn that was signed, and when it changed.
  (int, Map<String, Object?>)? signed;

  // The roots, by the SHA-256 of the lists: the tree of a large library is long
  // to make, and changes only with it.
  final Recent<String, String> _roots = Recent<String, String>(64);

  // The pairs of roots of which nothing of the first is missing in the second.
  final Recent<(String, String), bool> _complete =
      Recent<(String, String), bool>(1024);

  /// Over the store of [options].
  Permits(this.options) : settings = options.settings;

  /// What a device that may read [every] file has in its permit.
  Readable readableOf(Set<String> every) {
    var files = every.toList()..sort();
    if (files.length > permitFilesLimit) {
      files = files.sublist(0, permitFilesLimit);
    }
    return Readable(every, files, _rootOf(files));
  }

  String _rootOf(List<String> files) {
    final name = sha256Hex(ascii.encode(files.join()));
    return _roots[name] ?? _roots.keep(name, filesRoot(files));
  }

  /// Withdraws what is no longer allowed, before any answer of the family
  /// (L-27.3-1): of the permits up to [last].
  void sweep(OfflineState state, Rights rights, int last, int now) {
    final goneKeys = <String, int>{};
    final goneFiles = <String, int>{};
    Map<String, int>? known;
    final missed = <(String, Readable), List<String>>{};
    for (final one in state.permits()) {
      if (one.exp < now) {
        state.dropPermit(one);
        continue;
      }
      if (one.id > last) {
        continue;
      }
      final at = max(now, one.iat);
      final allowed = rights.of(one.device, one.key, one.platform);
      if (allowed == null) {
        _later(goneKeys, one.key, at);
        continue;
      }
      final pair = (one.root, allowed.root);
      if (allowed.root == one.root ||
          (allowed.whole && _complete[pair] != null)) {
        continue; // each list is compared once with what is read now
      }
      final missing = missed.putIfAbsent((one.root, allowed), () {
        return [
          for (final file in state.files(one.root))
            if (!allowed.every.contains(file)) file,
        ];
      });
      if (missing.isEmpty && allowed.whole) {
        _complete.keep(pair, true);
      }
      final unseen = missing.toSet()..removeAll(rights.away);
      if (unseen.isEmpty) {
        continue;
      }
      final before = known ??= state.withdrawn().files;
      final count =
          before.length +
          goneFiles.keys
              .toSet()
              .union(unseen)
              .where((f) => !before.containsKey(f))
              .length;
      // Held still, for others: it is this device's right that went.
      if (unseen.any(rights.held.contains) || count > withdrawnLimit) {
        _later(goneKeys, one.key, at);
        continue;
      }
      for (final file in unseen) {
        _later(goneFiles, file, at);
      }
      final rest = [
        for (final file in state.files(one.root))
          if (!unseen.contains(file)) file,
      ];
      state.dropPermit(one);
      if (rest.isNotEmpty) {
        state.add(one.copyWith(root: _rootOf(rest)), rest);
      }
    }
    if (goneKeys.isNotEmpty || goneFiles.isNotEmpty) {
      withdraw(state, now, goneKeys, goneFiles);
    }
    // An entry stays until the permits that it ends have all expired (L-27.3-2)
    state.forgetWithdrawn(
      max(state.withdrawnAt() + 1, now),
      now - permitLifetimeRange.$2,
    );
    for (final card in state.cards()) {
      if (card.exp < now) {
        state.dropCard(card.peer);
      }
    }
  }

  /// Withdraws these entries now, and follows no more the permits they end.
  static void withdraw(
    OfflineState state,
    int now,
    Map<String, int> keys,
    Map<String, int> files,
  ) {
    // It grows (L-27.3-4)
    final iat = max(state.withdrawnAt() + 1, now);
    state.withdraw(Withdrawn(iat: iat, keys: keys, files: files));
    for (final permit in state.permits()) {
      if ((keys[permit.key] ?? -1) >= permit.iat) {
        state.dropPermit(permit);
      }
    }
  }

  static void _later(Map<String, int> entries, String name, int at) =>
      entries[name] = max(entries[name] ?? 0, at);
}
