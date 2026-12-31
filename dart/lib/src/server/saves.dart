// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Save backups (SPEC.md § 9), and end-to-end encrypted ones (§ 9.4), which
/// the server keeps as they come: a backup sent in one request, or an upload
/// in chunks that survives a lost connection.
library;

import 'dart:async';
import 'dart:typed_data';

import '../digest.dart' show sha256Hex;
import '../generated/models.dart' show Save;
import 'library.dart' show LibraryFile;

/// The scheme of end-to-end encrypted backups (SPEC.md § 9.4).
const String saveScheme = 'lantern-save-e2e-1';

/// The limits of save backups, announced in the handshake (SPEC.md § 4.2,
/// § 9): the defaults are 8 MiB, 1 GiB, 10, 1 MiB and 24 hours.
final class SaveLimits {
  /// The largest save sent in one request (`limits.save_body`).
  final int body;

  /// The largest save at all (`limits.save_size`).
  final int size;

  /// The backups kept per title, platform and account
  /// (`limits.saves_kept_per_title`).
  final int kept;

  /// An upload's `chunk_size`.
  final int chunk;

  /// How long an upload may take before it is gone, seconds.
  final int upload;

  /// The most bytes an account's backups take in all
  /// (`limits.saves_total_size`, SPEC.md § 9.6), 2 GiB by default: `413`
  /// beyond, and nothing is dropped to make room. Below [size], it counts as
  /// [size].
  final int total;

  /// Limits of save backups.
  const SaveLimits({
    this.body = 8 << 20,
    this.size = 1 << 30,
    this.kept = 10,
    this.chunk = 1 << 20,
    this.upload = 24 * 3600,
    this.total = 2 << 30,
  });

  /// What these limits are not allowed to be, as a field and what it wants;
  /// `null` when they are what SPEC.md allows and the server can read.
  (String, String)? get problem {
    if (body < 1 || body > size) {
      return ('saves.limits.body', '1 byte to the size of the largest save');
    }
    if (kept < 1) {
      return ('saves.limits.kept', '1 or more');
    }
    if (chunk < 1 || chunk > size) {
      return ('saves.limits.chunk', '1 byte to the size of the largest save');
    }
    if (upload < 1) {
      return ('saves.limits.upload', 'a lifetime above zero');
    }
    return null;
  }
}

/// A resumable upload (SPEC.md § 9.3): the account that opened it, the backup
/// it makes (its platform, title and fields, with the `size` and `sha256`
/// announced; its `save_id` and `created` are given when it ends), when it is
/// gone, and how many bytes the store holds.
final class UploadSession {
  /// Its id (`u_…`).
  final String id;

  /// The account.
  final String user;

  /// The backup it makes.
  final Save save;

  /// When it is gone, Unix seconds.
  final int expires;

  /// How many bytes the store holds now.
  final int offset;

  /// The device that opened it, which only a [SaveLineageStore] has to keep;
  /// never sent to anyone.
  final String? deviceId;

  /// An upload.
  const UploadSession({
    required this.id,
    required this.user,
    required this.save,
    required this.expires,
    this.offset = 0,
    this.deviceId,
  });

  /// The same upload with [offset] bytes held.
  UploadSession at(int offset) => UploadSession(
    id: id,
    user: user,
    save: save,
    expires: expires,
    offset: offset,
    deviceId: deviceId,
  );
}

/// Where a server keeps save backups and the uploads under way. It keeps
/// bytes and documents: the server does the protocol's work (the fields, the
/// digests, the limits, the pruning beyond [SaveLimits.kept], the zip or the
/// encrypted header), one request at a time, so a store need not be safe
/// against itself. [MemorySaves] holds them in memory. What a store throws
/// makes the server answer 500.
abstract interface class SaveStore {
  /// The account's backups, the oldest kept first.
  FutureOr<List<Save>> saves(String user);

  /// A backup's bytes, as kept; `null` when the account has none of that id.
  FutureOr<LibraryFile?> archive(String user, String saveId);

  /// Keeps a new backup sent in one request.
  FutureOr<void> keep(String user, Save save, Uint8List data);

  /// Removes a backup; `false` when the account has none of that id.
  FutureOr<bool> dropSave(String user, String saveId);

  /// Opens an upload.
  FutureOr<void> openUpload(UploadSession session);

  /// An upload under way, with the bytes held now as its `offset`; `null`
  /// when unknown.
  FutureOr<UploadSession?> upload(String id);

  /// Every upload under way.
  FutureOr<List<UploadSession>> uploads();

  /// Adds a chunk at the end of the upload and gives its new offset.
  FutureOr<int> append(String id, Uint8List data);

  /// The SHA-256 of the bytes received, in lower-case hex, and their first 16
  /// bytes.
  FutureOr<(String, Uint8List)> uploadDigest(String id);

  /// Makes the upload's bytes the backup [save]; the upload is gone.
  FutureOr<void> keepUpload(String id, Save save);

  /// Drops an upload and its bytes.
  FutureOr<void> abandon(String id);

  /// Erases an account's backups and uploads (SPEC.md § 5.7).
  FutureOr<void> forget(String user);
}

/// A [SaveStore] that keeps what a backup was made from (SPEC.md § 9.6): a
/// server over one says `limits.save_lineage`. Over a plain [SaveStore], the
/// server says nothing of it and drops `parents` and `sealed`.
///
/// Such a store gives back, on every [Save], the `parents` it was kept with (an
/// empty list and none are not the same) and its `sealed`, keeps an
/// [UploadSession.deviceId] with its upload, and remembers which device sent
/// each backup, so that the newest of each device is not dropped. [MemorySaves]
/// is one.
abstract interface class SaveLineageStore implements SaveStore {
  @override
  FutureOr<void> keep(
    String user,
    Save save,
    Uint8List data, {
    String? deviceId,
  });

  @override
  FutureOr<void> keepUpload(String id, Save save, {String? deviceId});

  /// The device that sent each of the account's backups, by `save_id`; a backup
  /// kept without one is not there.
  FutureOr<Map<String, String>> senders(String user);
}

/// Save backups served: where they are kept, the limits and whether encrypted
/// ones are taken. Give it to [ServerOptions.saves].
final class SaveOptions {
  /// Where the backups are kept.
  final SaveStore store;

  /// The limits.
  final SaveLimits limits;

  /// Whether the server keeps encrypted backups as they come (the family
  /// `encrypted_saves`, SPEC.md § 9.4); otherwise it answers 400 to one
  /// (L-9.4-5).
  final bool encrypted;

  /// Whether new backups are taken at first. `false`: those kept are listed,
  /// given and erased, and the handshake says `limits.saves_new` (SPEC.md
  /// § 9.1). [LanternServer.savesNew] changes it while the server runs.
  final bool savesNew;

  /// The most bytes an account's backups take in all: `limits.total`, never
  /// below `limits.size`.
  int get total => limits.total < limits.size ? limits.size : limits.total;

  /// Backups kept in [store].
  const SaveOptions(
    this.store, {
    this.limits = const SaveLimits(),
    this.encrypted = true,
    this.savesNew = true,
  });
}

/// A [SaveStore] in memory, for tests, demos and small servers.
final class MemorySaves implements SaveLineageStore {
  final Map<String, List<(Save, Uint8List)>> _saves =
      <String, List<(Save, Uint8List)>>{};
  final Map<String, (UploadSession, BytesBuilder)> _uploads =
      <String, (UploadSession, BytesBuilder)>{};

  /// The device that sent a backup, by its `save_id`.
  final Map<String, String> _senders = <String, String>{};

  /// An empty store.
  MemorySaves();

  @override
  Map<String, String> senders(String user) => {
    for (final (save, _) in _saves[user] ?? const <(Save, Uint8List)>[])
      save.saveId: ?_senders[save.saveId],
  };

  @override
  List<Save> saves(String user) => [
    for (final (save, _) in _saves[user] ?? const <(Save, Uint8List)>[]) save,
  ];

  @override
  LibraryFile? archive(String user, String saveId) {
    for (final (save, data) in _saves[user] ?? const <(Save, Uint8List)>[]) {
      if (save.saveId == saveId) {
        return LibraryFile.fromBytes(
          data,
          contentType: save.encryption != null
              ? 'application/octet-stream'
              : 'application/zip',
        );
      }
    }
    return null;
  }

  @override
  void keep(String user, Save save, Uint8List data, {String? deviceId}) {
    _saves.putIfAbsent(user, () => <(Save, Uint8List)>[]).add((
      _bare(save),
      Uint8List.fromList(data),
    ));
    if (deviceId != null) {
      _senders[save.saveId] = deviceId;
    }
  }

  @override
  bool dropSave(String user, String saveId) {
    final list = _saves[user];
    if (list == null) {
      return false;
    }
    final before = list.length;
    list.removeWhere((e) => e.$1.saveId == saveId);
    if (list.length == before) {
      return false;
    }
    _senders.remove(saveId);
    return true;
  }

  @override
  void openUpload(UploadSession session) {
    _uploads[session.id] = (session.at(0), BytesBuilder(copy: false));
  }

  @override
  UploadSession? upload(String id) {
    final held = _uploads[id];
    return held?.$1.at(held.$2.length);
  }

  @override
  List<UploadSession> uploads() => [
    for (final (session, data) in _uploads.values) session.at(data.length),
  ];

  @override
  int append(String id, Uint8List data) {
    final held = _uploads[id];
    if (held == null) {
      throw StateError('no such upload');
    }
    held.$2.add(data);
    return held.$2.length;
  }

  @override
  (String, Uint8List) uploadDigest(String id) {
    final held = _uploads[id];
    if (held == null) {
      throw StateError('no such upload');
    }
    final bytes = held.$2.toBytes();
    return (
      sha256Hex(bytes),
      Uint8List.fromList(
        bytes.sublist(0, bytes.length < 16 ? bytes.length : 16),
      ),
    );
  }

  @override
  void keepUpload(String id, Save save, {String? deviceId}) {
    final held = _uploads.remove(id);
    if (held == null) {
      throw StateError('no such upload');
    }
    _saves.putIfAbsent(held.$1.user, () => <(Save, Uint8List)>[]).add((
      _bare(save),
      held.$2.takeBytes(),
    ));
    if (deviceId != null) {
      _senders[save.saveId] = deviceId;
    }
  }

  @override
  void abandon(String id) {
    _uploads.remove(id);
  }

  @override
  void forget(String user) {
    for (final (save, _)
        in _saves.remove(user) ?? const <(Save, Uint8List)>[]) {
      _senders.remove(save.saveId);
    }
    _uploads.removeWhere((_, held) => held.$1.user == user);
  }
}

/// A backup as the store keeps it: its document without the `schema` a reply
/// adds.
Save _bare(Save save) => Save.fromJson(save.toJson()..remove('schema'));
