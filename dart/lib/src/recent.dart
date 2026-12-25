// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What was worked out not long ago.
library;

/// What was worked out for the last keys asked for, [limit] at most.
final class Recent<K extends Object, V extends Object> {
  /// How many are kept at most.
  final int limit;

  final Map<K, V> _known = <K, V>{};

  /// Nothing yet.
  Recent(this.limit);

  /// What was worked out for [key], if it is still known.
  V? operator [](K key) => _known[key];

  /// Keeps [value] for [key], and gives it back.
  V keep(K key, V value) {
    if (_known.length >= limit) {
      _known.clear();
    }
    return _known[key] = value;
  }
}
