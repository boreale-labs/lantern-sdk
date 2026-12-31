// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart'
    show DocumentException, JsonObject, Save;
import 'package:lantern_protocol/server.dart';

import 'file.dart';
import 'folder.dart';

/// The ids that are safe as names of files.
final RegExp _saveId = RegExp(r'^s_[A-Za-z0-9_-]{1,64}$');
final RegExp _uploadId = RegExp(r'^u_[A-Za-z0-9_-]{1,64}$');

/// The save backups in a folder (SPEC.md § 9): what `MemorySaves` is, surviving
/// a restart, the uploads under way included. The folder is the Python
/// library's `FileSaveStore`: `index.json`, their documents,
/// `archives/<save id>` and `uploads/<upload id>`, the bytes as sent. One server
/// at a time has it open.
///
/// An index of a newer `schema` than this version's reads as no backup at all,
/// and is never written over: every write then answers 503. What an index holds
/// that this version does not know is kept.
final class FileSaves implements SaveLineageStore {
  final FolderIndex _index;

  FileSaves._(this._index);

  /// The folder.
  String get folder => _index.folder;

  /// Whether the index is of a schema this version knows.
  bool get writable => _index.writable;

  /// Opens [folder], made at the first backup when it is not there. Throws a
  /// [DocumentException] for an index that is not one.
  static Future<FileSaves> open(String folder) async => FileSaves._(
    await FolderIndex.open(
      folder,
      what: 'the saves',
      empty: const {'saves': <Object?>[], 'uploads': <String, Object?>{}},
    ),
  );

  String _archive(String saveId) => '$folder/archives/$saveId';

  String _part(String id) => '$folder/uploads/$id';

  List<Object?> get _entries => _index.list('saves');

  JsonObject get _sessions => switch (_index['uploads']) {
    final JsonObject sessions => sessions,
    _ => const {},
  };

  /// The backup that a document of the index is, or `null`.
  static Save? _save(Object? raw) {
    if (raw is! JsonObject) {
      return null;
    }
    try {
      return Save.fromJson({
        for (final key in Save.keys)
          if (key != 'schema' && raw.containsKey(key)) key: raw[key],
      });
    } on FormatException {
      return null;
    }
  }

  /// A backup's document, as the index has it.
  static JsonObject _document(Save save) {
    final document = save.toJson();
    return {
      for (final key in Save.keys)
        if (key != 'schema' && document.containsKey(key)) key: document[key],
    };
  }

  /// The backup of [user] that an entry of the index is, or `null`.
  static Save? _of(String user, Object? raw) {
    if (raw is! JsonObject || raw['user'] != user) {
      return null;
    }
    final save = _save(raw);
    return save != null && _saveId.hasMatch(save.saveId) ? save : null;
  }

  List<Object?> _with(String user, Save save, String? deviceId) => [
    ..._entries,
    {'user': user, ..._document(save), 'device_id': ?deviceId},
  ];

  static void _checkId(RegExp form, String id) {
    if (!form.hasMatch(id)) {
      throw ArgumentError.value(id, 'id', 'not an id of this store');
    }
  }

  @override
  List<Save> saves(String user) => [
    for (final raw in _entries) ?_of(user, raw),
  ];

  @override
  Map<String, String> senders(String user) => {
    for (final raw in _entries)
      if (_of(user, raw) case final save?)
        if (raw case {'device_id': final String id}) save.saveId: id,
  };

  @override
  Future<LibraryFile?> archive(String user, String saveId) async {
    for (final save in saves(user)) {
      if (save.saveId == saveId) {
        final file = await regularFile(_archive(saveId));
        return file == null
            ? null
            : LibraryFile(
                size: save.size,
                sha256: save.sha256,
                contentType: save.encryption != null
                    ? 'application/octet-stream'
                    : 'application/zip',
                open: file.openRead,
              );
      }
    }
    return null;
  }

  @override
  Future<void> keep(
    String user,
    Save save,
    Uint8List data, {
    String? deviceId,
  }) async {
    _index.checkWritable();
    _checkId(_saveId, save.saveId);
    final path = _archive(save.saveId);
    await replacePrivate(path, data);
    try {
      await _index.write({'saves': _with(user, save, deviceId)});
    } on Object {
      await eraseFile(path); // bytes that nothing names
      rethrow;
    }
  }

  @override
  Future<bool> dropSave(String user, String saveId) async {
    _index.checkWritable();
    final kept = [
      for (final raw in _entries)
        if (_of(user, raw)?.saveId != saveId) raw,
    ];
    if (kept.length == _entries.length) {
      return false;
    }
    // The bytes first: a crash here leaves an entry to erase again, never bytes
    await eraseFile(_archive(saveId));
    await _index.write({'saves': kept});
    return true;
  }

  @override
  Future<void> openUpload(UploadSession session) async {
    _index.checkWritable();
    _checkId(_uploadId, session.id);
    final part = File(_part(session.id));
    await part.parent.create(recursive: true);
    await eraseFile(part.path);
    await createPrivate(part);
    try {
      await _index.write({
        'uploads': {
          ..._sessions,
          session.id: {
            'user': session.user,
            'save': _document(session.save),
            'expires': writeTime(session.expires),
            'device_id': ?session.deviceId,
          },
        },
      });
    } on Object {
      await eraseFile(part.path);
      rethrow;
    }
  }

  @override
  Future<UploadSession?> upload(String id) async {
    final raw = _sessions[id];
    if (!_uploadId.hasMatch(id) || raw is! JsonObject) {
      return null;
    }
    final save = _save(raw['save']);
    if ((raw['user'], raw['expires']) case (
      final String user,
      final String expires,
    ) when save != null) {
      final int until;
      try {
        until = readTime(expires);
      } on FormatException {
        return null;
      }
      final part = await regularFile(_part(id));
      return UploadSession(
        id: id,
        user: user,
        save: save,
        expires: until,
        offset: await part?.length() ?? 0,
        deviceId: switch (raw['device_id']) {
          final String device => device,
          _ => null,
        },
      );
    }
    return null;
  }

  @override
  Future<List<UploadSession>> uploads() async => [
    for (final id in _sessions.keys) ?await upload(id),
  ];

  @override
  Future<int> append(String id, Uint8List data) async {
    _index.checkWritable();
    if (!_sessions.containsKey(id)) {
      throw StateError('no such upload');
    }
    _checkId(_uploadId, id);
    var part = await regularFile(_part(id));
    if (part == null) {
      // Lost: it begins again, from 0. A link there is refused
      part = File(_part(id));
      await part.parent.create(recursive: true);
      await createPrivate(part);
    }
    final file = await part.open(mode: FileMode.writeOnlyAppend);
    try {
      await file.writeFrom(data);
      return await file.length();
    } finally {
      await file.close();
    }
  }

  @override
  Future<(String, Uint8List)> uploadDigest(String id) async {
    final part = _uploadId.hasMatch(id) ? await regularFile(_part(id)) : null;
    if (part == null) {
      throw StateError('no such upload');
    }
    final head = BytesBuilder();
    await part.openRead(0, 16).forEach(head.add);
    final whole = await LibraryFile.fromPath(part.path);
    return (whole.sha256, head.takeBytes());
  }

  @override
  Future<void> keepUpload(String id, Save save, {String? deviceId}) async {
    _index.checkWritable();
    _checkId(_saveId, save.saveId);
    final session = await upload(id);
    final part = session == null ? null : await regularFile(_part(id));
    if (session == null || part == null) {
      throw StateError('no such upload');
    }
    final path = _archive(save.saveId);
    await movePrivate(part, path);
    try {
      await _index.write({
        'saves': _with(session.user, save, deviceId),
        'uploads': {..._sessions}..remove(id),
      });
    } on Object {
      await File(path).rename(part.path); // still under way
      rethrow;
    }
  }

  @override
  Future<void> abandon(String id) async {
    _index.checkWritable();
    if (!_sessions.containsKey(id)) {
      return;
    }
    if (_uploadId.hasMatch(id)) {
      await eraseFile(_part(id));
    }
    await _index.write({
      'uploads': {..._sessions}..remove(id),
    });
  }

  @override
  Future<void> forget(String user) async {
    _index.checkWritable();
    bool mine(Object? raw) => raw is JsonObject && raw['user'] == user;
    final gone = _entries.where(mine).toList();
    final ended = [
      for (final MapEntry(:key, :value) in _sessions.entries)
        if (mine(value)) key,
    ];
    if (gone.isEmpty && ended.isEmpty) {
      return;
    }
    // Those this version cannot read are the account's too
    for (final raw in gone) {
      if (raw case {'save_id': final String id} when _saveId.hasMatch(id)) {
        await eraseFile(_archive(id));
      }
    }
    for (final id in ended.where(_uploadId.hasMatch)) {
      await eraseFile(_part(id));
    }
    await _index.write({
      'saves': [
        for (final raw in _entries)
          if (!mine(raw)) raw,
      ],
      'uploads': {..._sessions}..removeWhere((id, _) => ended.contains(id)),
    });
  }
}
