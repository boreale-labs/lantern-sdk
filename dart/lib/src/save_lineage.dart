// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Saves between consoles (SPEC.md § 9.6): what an encrypted backup says of
/// itself in its sealed block, scheme `lantern-save-seal-1`, the digest of what
/// a save holds, and what a client concludes of the backups a server lists.
///
/// The block is sealed under the same [SaveKey] as the backup, with its own
/// first bytes (`LTNSEAL1`) and a wrapping key bound to the platform and the
/// title, so a server can neither read it nor move it to another title. It
/// names the backup's `sha256` and `parents`, so it cannot be moved to another
/// backup or its line changed unseen either.
///
/// Every function is checked against `vectors/save-lineage.json`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'bytes.dart';
import 'client.dart' show Entropy, secureEntropy;
import 'digest.dart';
import 'e2e.dart';
import 'error.dart';
import 'generated/models.dart' show Save;

/// The scheme of a save's sealed block.
const String saveSealScheme = 'lantern-save-seal-1';

/// The most a sealed block's JSON document takes, in bytes.
const int saveBlockBytes = 1024;

/// The most backups a backup names in `parents`.
const int saveParentsMax = 8;

/// The most copies a block says its copy was made from.
const int saveCopyParentsMax = 8;

final RegExp _copyId = RegExp(r'^[0-9a-f]{32}$');

bool _isCopyId(Object? value) => value is String && _copyId.hasMatch(value);

/// [block]'s JSON as sealed: the 8 newest `copy_parents`, the oldest dropped
/// first, then the field, rather than pass [saveBlockBytes] (L-9.6-12).
List<int> _sealedDocument(SaveBlock block) {
  if (block.copy != null && !_isCopyId(block.copy)) {
    throw const DocumentException('a copy is 32 lower-case hex digits', 'copy');
  }
  if (!(block.copyParents?.every(_isCopyId) ?? true)) {
    throw const DocumentException(
      'copy_parents are 32 lower-case hex digits each',
      'copy_parents',
    );
  }
  final document = block.toJson();
  var line = block.copyParents?.take(saveCopyParentsMax).toList();
  if (line != null) {
    document['copy_parents'] = line;
  }
  var out = utf8.encode(jsonEncode(document));
  while (out.length > saveBlockBytes && line != null) {
    if (line.length > 1) {
      line.removeLast();
    } else {
      line = null;
      document.remove('copy_parents');
    }
    out = utf8.encode(jsonEncode(document));
  }
  return out;
}

/// The most a `sealed` takes, in Base64 characters.
const int saveSealedChars = 1536;

final Uint8List _magic = Uint8List.fromList(ascii.encode('LTNSEAL1'));

/// What a sealed block says of its backup.
final class SaveBlock {
  /// The SHA-256 of the backup's bytes as sent: the entry's `sha256`. Left
  /// empty in a `SaveMeta.block`, which the client fills in.
  final String sha256;

  /// The entry's `parents`: `null` when the backup says nothing of its line,
  /// empty when it starts one.
  final List<String>? parents;

  /// Who plays, for a save of kind `account`: 32 lower-case hex digits drawn
  /// once for each person ([newPersonId]), the same on every console.
  final String? person;

  /// The profile's name.
  final String? name;

  /// The digest of what the save holds ([saveContentSha256]).
  final String? contentSha256;

  /// The copy the backup is: 32 lower-case hex digits drawn at random when the
  /// copy is made, kept wherever it goes and given to no other (L-9.6-11).
  final String? copy;

  /// The [copy] of each copy it was made from, the newest first. After a copy
  /// is written into a console, the next one made of that save names it
  /// (L-9.6-14). Sealing keeps the [saveCopyParentsMax] newest, and drops the
  /// oldest, then the field, rather than pass [saveBlockBytes] (L-9.6-12).
  final List<String>? copyParents;

  /// A block.
  const SaveBlock({
    this.sha256 = '',
    this.parents,
    this.person,
    this.name,
    this.contentSha256,
    this.copy,
    this.copyParents,
  });

  /// The JSON document that is sealed, of `schema` 1.
  Map<String, Object?> toJson() => {
    'schema': 1,
    'sha256': sha256,
    'parents': ?parents,
    'person': ?person,
    'name': ?name,
    'content_sha256': ?contentSha256,
    'copy': ?copy,
    'copy_parents': ?copyParents,
  };
}

Future<Uint8List> _wrapping(SaveKey key, String platform, String titleId) =>
    hkdfSha256(
      key.raw,
      utf8.encode('$saveSealScheme wrap $platform $titleId'),
      e2eKey,
    );

/// The bytes of the sealed block of [document] (the JSON, 1,024 bytes at most)
/// with the file key and wrap nonce given: for the vectors. A block sent has
/// new ones from a secure random source, as [sealSaveBlock] draws them.
///
/// Throws a [DocumentException] for a longer [document], or a file key or a
/// nonce of another length.
Future<Uint8List> sealSaveBytes(
  SaveKey key,
  String platform,
  String titleId,
  List<int> document,
  List<int> fileKey,
  List<int> wrapNonce,
) async {
  if (document.length > saveBlockBytes) {
    throw const DocumentException(
      'a sealed block holds $saveBlockBytes bytes at most',
      'sealed',
    );
  }
  if (fileKey.length != e2eKey || wrapNonce.length != e2eNonce) {
    throw const DocumentException('a file key is 32 bytes, a wrap nonce 24');
  }
  final start = Uint8List.fromList([..._magic, ...?fromHex(key.keyId)]);
  final wrapped = await xchacha20Poly1305Seal(
    await _wrapping(key, platform, titleId),
    wrapNonce,
    fileKey,
    start,
  );
  final head = Uint8List.fromList([...start, ...wrapNonce, ...wrapped]);
  return Uint8List.fromList([
    ...head,
    ...await xchacha20Poly1305Seal(
      fileKey,
      chunkNonce(0, true),
      document,
      head,
    ),
  ]);
}

/// The `sealed` of a backup of [titleId] on [platform]: [block] sealed with
/// [key], in Base64, with a new file key and wrap nonce from [entropy], the
/// platform's secure random source unless a test says otherwise (L-9.4-3).
///
/// Throws a [DocumentException] for a `copy` or `copy_parents` of another
/// form, or when the block's JSON is above [saveBlockBytes] once
/// `copy_parents` is dropped.
Future<String> sealSaveBlock(
  SaveKey key,
  String platform,
  String titleId,
  SaveBlock block, {
  Entropy entropy = secureEntropy,
}) async {
  final fileKey = Uint8List(e2eKey);
  final wrapNonce = Uint8List(e2eNonce);
  entropy(fileKey);
  entropy(wrapNonce);
  return toBase64(
    await sealSaveBytes(
      key,
      platform,
      titleId,
      _sealedDocument(block),
      fileKey,
      wrapNonce,
    ),
  );
}

Future<Uint8List?> _unseal(SaveKey key, Save entry, Uint8List data) async {
  const least = e2eHeader + e2eTag;
  if (data.length < least || data.length > least + saveBlockBytes) {
    return null;
  }
  final start = [..._magic, ...?fromHex(key.keyId)];
  for (var i = 0; i < start.length; i++) {
    if (data[i] != start[i]) {
      return null;
    }
  }
  final head = Uint8List.sublistView(data, 0, e2eHeader);
  final fileKey = await xchacha20Poly1305Open(
    await _wrapping(key, entry.platform, entry.titleId),
    data.sublist(16, 40),
    data.sublist(40, e2eHeader),
    data.sublist(0, 16),
  );
  return fileKey == null
      ? null
      : await xchacha20Poly1305Open(
          fileKey,
          chunkNonce(0, true),
          data.sublist(e2eHeader),
          head,
        );
}

/// What [entry]'s sealed block says; `null` when a reader ignores it (SPEC.md
/// § 9.6): there is none, it does not open with [key] for the entry's platform
/// and title, its `schema` is not 1, its `sha256` or `parents` are not the
/// entry's, or it is not of the block's form. Never throws for what a server
/// sent, so one bad block does not stop a listing (L-9.6-7).
Future<SaveBlock?> readSaveBlock(SaveKey key, Save entry) async {
  final sealed = entry.sealed;
  if (sealed == null || sealed.length > saveSealedChars) {
    return null;
  }
  final data = fromBase64(sealed);
  final clear = data == null ? null : await _unseal(key, entry, data);
  if (clear == null) {
    return null;
  }
  final Object? document;
  try {
    document = jsonDecode(utf8.decode(clear));
  } on FormatException {
    return null;
  }
  if (document is! Map<String, Object?> ||
      document['schema'] != 1 ||
      document['sha256'] != entry.sha256) {
    return null;
  }
  List<String>? parents;
  if (document.containsKey('parents')) {
    final raw = document['parents'];
    if (raw is! List<Object?> || raw.any((p) => p is! String)) {
      return null;
    }
    parents = raw.cast<String>().toList();
  }
  if (!_sameLine(parents, entry.parents)) {
    return null;
  }
  final person = document['person'];
  final name = document['name'];
  final content = document['content_sha256'];
  if (person is! String? || name is! String? || content is! String?) {
    return null;
  }
  // A field of another form is absent, the rest of the block read (L-9.6-13).
  final copy = document['copy'];
  final line = document['copy_parents'];
  return SaveBlock(
    sha256: entry.sha256,
    parents: parents,
    person: person,
    name: name,
    contentSha256: content,
    copy: copy is String && _isCopyId(copy) ? copy : null,
    copyParents:
        line is List<Object?> &&
            line.length <= saveCopyParentsMax &&
            line.every(_isCopyId)
        ? line.cast<String>().toList()
        : null,
  );
}

bool _sameLine(List<String>? a, List<String>? b) {
  if (a == null || b == null) {
    return a == null && b == null;
  }
  if (a.length != b.length) {
    return false;
  }
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) {
      return false;
    }
  }
  return true;
}

/// A new `person` id: 32 lower-case hex digits from [entropy], the platform's
/// secure random source unless a test says otherwise; never made from an
/// account or a console's identifier (L-9.6-6).
String newPersonId([Entropy entropy = secureEntropy]) {
  final bytes = Uint8List(16);
  entropy(bytes);
  return toHex(bytes);
}

/// One file of a save, as [saveContentSha256] takes it: it needs no byte of the
/// file, so a large one is hashed as it is read (`Sha256Sink`).
final class SaveFile {
  /// Its path from the save's root, names joined by `/`.
  final String path;

  /// Its size in bytes.
  final int size;

  /// Its SHA-256, 64 hex digits.
  final String sha256;

  /// A file.
  const SaveFile(this.path, this.size, this.sha256);

  /// A file held in memory.
  factory SaveFile.fromBytes(String path, List<int> bytes) =>
      SaveFile(path, bytes.length, sha256Hex(bytes));
}

/// The digest of what a save holds, `content_sha256`: the same files give the
/// same one on any console, whatever the zip or the encryption. [files] come in
/// any order; folders are not files.
///
/// Throws a [DocumentException] for a negative size, a digest that is not a
/// SHA-256 or a path given twice.
String saveContentSha256(Iterable<SaveFile> files) {
  final sorted = [for (final f in files) (utf8.encode(f.path), f)]
    ..sort((a, b) => _compare(a.$1, b.$1));
  final out = Sha256Sink();
  Uint8List? before;
  for (final (path, file) in sorted) {
    final digest = fromHex(file.sha256);
    if (digest == null || digest.length != 32 || file.size < 0) {
      throw const DocumentException(
        "a save's file has a size of 0 or more and a SHA-256",
        'files',
      );
    }
    if (before != null && _compare(before, path) == 0) {
      throw const DocumentException('a path given twice', 'files');
    }
    before = path;
    out
      ..add(path)
      ..add(const [0])
      ..add(ascii.encode('${file.size}'))
      ..add(const [0])
      ..add(digest);
  }
  return out.closeHex();
}

int _compare(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length && i < b.length; i++) {
    if (a[i] != b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}

/// What a client concludes of the backups of a title ([concludeSaves]). None of
/// it writes anything into a console: the user asks for that (L-9.6-8).
sealed class SaveConclusion {
  const SaveConclusion();
}

/// The only head is the base: there is nothing newer.
final class SaveSame extends SaveConclusion {
  /// The base.
  final String saveId;

  /// Nothing newer than [saveId].
  const SaveSame(this.saveId);
}

/// The only head was made from the base: a newer save exists, which the client
/// may offer.
final class SaveNewer extends SaveConclusion {
  /// The newer backup.
  final String saveId;

  /// A newer backup.
  const SaveNewer(this.saveId);
}

/// Which save the person wants cannot be known: several heads, no base, or a
/// line that cannot be followed back to the base. The client shows each choice,
/// the console's own save among them, and its user chooses (L-9.6-9).
final class SaveAsk extends SaveConclusion {
  /// The heads, newest first.
  final List<String> heads;

  /// A choice to make.
  const SaveAsk(this.heads);

  /// What the backup sent after the choice names in `parents`: every head shown,
  /// [saveParentsMax] at most, the newest first, so that the choice is not asked
  /// again (L-9.6-10).
  List<String> get parents => heads.take(saveParentsMax).toList();
}

/// What a client concludes of one person's backups of one title, `kind` and
/// `slot`, newest first as a server lists them, given the [base]: the `save_id`
/// of the backup last sent from the console's save or written into it, `null`
/// when there is none. A head is a backup no other names among its `parents`,
/// one without `parents` too.
SaveConclusion concludeSaves(Iterable<Save> entries, String? base) {
  final byId = {for (final e in entries) e.saveId: e};
  final named = {for (final e in entries) ...?e.parents};
  final heads = [
    for (final e in entries)
      if (!named.contains(e.saveId)) e.saveId,
  ];
  if (heads.length == 1 && base != null) {
    final head = heads.single;
    if (head == base) {
      return SaveSame(base);
    }
    final seen = <String>{};
    final todo = [head];
    while (todo.isNotEmpty) {
      for (final parent
          in byId[todo.removeLast()]?.parents ?? const <String>[]) {
        if (parent == base) {
          return SaveNewer(head);
        }
        if (seen.add(parent)) {
          todo.add(parent);
        }
      }
    }
  }
  return SaveAsk(heads);
}
