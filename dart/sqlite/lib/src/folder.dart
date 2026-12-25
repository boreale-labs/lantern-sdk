// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The folder of a store that keeps files: `index.json`, their documents, and
/// the bytes beside it.
library;

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart'
    show DocumentException, JsonObject;
import 'package:lantern_protocol/server.dart';

import 'file.dart';

/// The schema of `index.json`.
const int _schema = 1;

/// The `index.json` of a store's folder, held in memory. One of a newer `schema`
/// than this version's is never written over.
final class FolderIndex {
  /// The folder.
  final String folder;

  /// Whether the index is of a schema this version knows.
  final bool writable;

  /// What the server calls what it keeps there, in a 503.
  final String _what;

  JsonObject _document;

  FolderIndex._(
    this.folder,
    this._what,
    this._document, {
    required this.writable,
  });

  /// Opens the index of [folder]; [empty] is that of a folder that has none.
  /// Throws a [DocumentException] for an index that is not one.
  static Future<FolderIndex> open(
    String folder, {
    required String what,
    required JsonObject empty,
  }) async {
    final file = File('$folder/index.json');
    final String text;
    try {
      text = await file.readAsString();
    } on PathNotFoundException {
      return FolderIndex._(folder, what, {
        'schema': _schema,
        ...empty,
      }, writable: true);
    }
    final Object? index;
    try {
      index = jsonDecode(text);
    } on FormatException catch (e) {
      throw DocumentException('not JSON (${e.message})', file.path);
    }
    if (index case {'schema': final int schema}) {
      return FolderIndex._(folder, what, {
        for (final MapEntry(:key, :value) in index.entries) '$key': value,
      }, writable: schema <= _schema);
    }
    throw DocumentException('an object with an integer schema', file.path);
  }

  /// What the index has under [key]; `null` for one of a newer schema, which
  /// reads as empty.
  Object? operator [](String key) => writable ? _document[key] : null;

  /// The list the index has under [key], or an empty one.
  List<Object?> list(String key) => switch (this[key]) {
    final List<Object?> entries => entries,
    _ => const [],
  };

  /// Writes the index with [changes], then holds it: one that could not be
  /// written changes nothing.
  Future<void> write(JsonObject changes) async {
    checkWritable();
    final next = {..._document, ...changes};
    await replacePrivate('$folder/index.json', utf8.encode(jsonEncode(next)));
    _document = next;
  }

  /// 503 when the index is of a newer schema.
  void checkWritable() {
    if (!writable) {
      throw ServerProblem.unavailable(
        'The index of $_what is of a newer schema than this server: it keeps '
        'none now.',
        3600,
      );
    }
  }
}
