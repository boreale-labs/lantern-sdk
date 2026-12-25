// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The vectors of the permits (SPEC.md § 27), as the tests read them.

import 'dart:convert';
import 'dart:io';

/// spec/vectors/offline.json.
Map<String, Object?> offlineVectors() =>
    object(jsonDecode(File('../spec/vectors/offline.json').readAsStringSync()));

/// A JSON object.
Map<String, Object?> object(Object? value) =>
    (value! as Map<Object?, Object?>).cast<String, Object?>();

/// A list of texts.
List<String> strings(Object? value) => (value! as List<Object?>).cast<String>();

/// The cases of this name: there are some.
List<Map<String, Object?>> cases(Map<String, Object?> vectors, String name) {
  final found = (vectors[name]! as List<Object?>).map(object).toList();
  if (found.isEmpty) {
    throw StateError('no $name in the vectors');
  }
  return found;
}
