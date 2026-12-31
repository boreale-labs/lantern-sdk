// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// One account's devices together (SPEC.md § 28): what a device seals for the
/// others, and what it concludes from what it reads.
///
/// A server is a letterbox that reads nothing. Each device seals its documents
/// with the group key, made from the save key of § 9.4, sends what changed with
/// `Client.groupExchange`, and takes the others'. What to do with them is the
/// app's: these hold the rules that every app shares (`vectors/groups.json`).
///
/// ```dart
/// final key = await GroupKey.fromSaveKey(saveKey, 'org.example.frostline');
/// final seq = nextSeq(last, now);
/// final sent = await key.seal(
///   deviceId,
///   'presence',
///   seq,
///   groupPresence(member, 60),
/// );
/// final answer = await client.groupExchange(
///   key.homebrew,
///   documents: [sent],
///   since: since,
/// );
/// ```
///
/// The library keeps nothing: the highest `seq` taken of each member and name
/// (L-28-22), the device under which a member was first taken (L-28-28) and the
/// largest count of a period (L-28-31) are the app's to keep across restarts.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'bytes.dart';
import 'client.dart' show Entropy, secureEntropy;
import 'documents.dart' show schema;
import 'e2e.dart';
import 'error.dart';
import 'limits.dart' show loadJson;
import 'vocabulary.dart' show isHomebrewId;

/// The first 8 bytes of a sealed document, `lantern-group-e2e-1`.
const String groupMagic = 'LTNGRP01';

/// The largest sealed document, in bytes (L-28-10).
const int groupSealedLimit = 16384;

/// The smallest: the first bytes, the key id, the nonce and the tag (L-28-9).
const int groupSealedLeast = 56;

/// The most names a device keeps for one homebrew (L-28-10).
const int groupNamesLimit = 16;

/// Seconds between two exchanges while what is shared is in use (L-28-35).
const int groupInUse = 60;

/// Seconds between two exchanges otherwise (L-28-35).
const int groupAtRest = 300;

/// Seconds between two exchanges at the least, otherwise (L-28-36).
const int groupLeastInterval = 30;

/// The largest `seq`.
const int groupSeqLimit = 9007199254740991;

final RegExp _name = RegExp(r'^[a-z][a-z0-9_]{0,31}$');
final RegExp _member = RegExp(r'^[0-9a-z_-]{1,32}$');
final RegExp _keyId = RegExp(r'^[0-9a-f]{16}$');
final Uint8List _magic = Uint8List.fromList(ascii.encode(groupMagic));

/// Whether [name] names a document of a group.
bool isGroupName(String name) => _name.hasMatch(name);

/// The key id of a sealed document, in clear; `null` for anything else.
String? groupKeyIdOf(List<int> sealed) {
  if (sealed.length < groupSealedLeast) {
    return null;
  }
  for (var i = 0; i < _magic.length; i++) {
    if (sealed[i] != _magic[i]) {
      return null;
    }
  }
  return toHex(Uint8List.fromList(sealed.sublist(8, 16)));
}

/// A document as it is sent: its name, its turn and its sealed bytes.
final class SealedDocument {
  /// Its name.
  final String name;

  /// Its turn.
  final int seq;

  /// Its sealed bytes.
  final Uint8List sealed;

  /// A sealed document.
  const SealedDocument(this.name, this.seq, this.sealed);

  /// As the wire says it.
  Map<String, Object?> toJson() => {
    'name': name,
    'seq': seq,
    'sealed': toBase64(sealed),
  };
}

/// The key of one homebrew's group, and its key id (§ 9.4's). A process that
/// only exchanges is given these two and never the save key nor its phrase
/// (L-28-15). Never send it anywhere (L-28-14).
final class GroupKey {
  /// The homebrew whose group it is.
  final String homebrew;

  final Uint8List _key;

  /// The save key's id: 16 lower-case hex digits.
  final String keyId;

  GroupKey._(this.homebrew, this._key, this.keyId);

  /// A key from its 32 bytes and its id.
  ///
  /// Throws a [DocumentException] when [homebrew] is not a homebrew's id, or
  /// the key or its id is not of its form.
  factory GroupKey(String homebrew, List<int> key, String keyId) {
    _checkHomebrew(homebrew);
    if (key.length != 32 || !_keyId.hasMatch(keyId)) {
      throw const DocumentException(
        'a group key is 32 bytes and its key id 16 lower-case hex digits',
      );
    }
    return GroupKey._(homebrew, Uint8List.fromList(key), keyId);
  }

  static void _checkHomebrew(String homebrew) {
    if (!isHomebrewId(homebrew)) {
      throw const DocumentException("not a homebrew's id", 'homebrew');
    }
  }

  /// HKDF-SHA-256 of [saveKey], info `lantern-group-e2e-1 wrap <homebrew>`.
  ///
  /// Throws a [DocumentException] when [homebrew] is not a homebrew's id.
  static Future<GroupKey> fromSaveKey(SaveKey saveKey, String homebrew) async {
    _checkHomebrew(homebrew);
    final key = await hkdfSha256(
      saveKey.raw,
      ascii.encode('lantern-group-e2e-1 wrap $homebrew'),
      32,
    );
    return GroupKey._(homebrew, key, saveKey.keyId);
  }

  /// The key's 32 bytes: for the system's key store, or a process that only
  /// exchanges, never for a server (L-28-14).
  Uint8List get key => Uint8List.fromList(_key);

  @override
  String toString() => 'GroupKey($homebrew, key id $keyId)';

  Uint8List _aad(List<int> head, String deviceId, String name, int seq) =>
      Uint8List.fromList([
        ...head,
        ...utf8.encode('$homebrew\n$deviceId\n$name\n$seq'),
      ]);

  /// Seals [plaintext] as this device's document [name] of turn [seq]. A new
  /// nonce is drawn from [entropy] each time (L-28-16); [nonce] is for the
  /// vectors' tests alone.
  ///
  /// Throws a [DocumentException] for a name, a turn or a size the protocol
  /// does not allow.
  Future<SealedDocument> seal(
    String deviceId,
    String name,
    int seq,
    List<int> plaintext, {
    List<int>? nonce,
    Entropy entropy = secureEntropy,
  }) async {
    if (!isGroupName(name)) {
      throw const DocumentException("not a document's name", 'name');
    }
    if (seq < 1 || seq > groupSeqLimit) {
      throw const DocumentException('1 to 2^53-1', 'seq');
    }
    if (plaintext.length > groupSealedLimit - groupSealedLeast) {
      throw const DocumentException(
        'a sealed document is $groupSealedLimit bytes at most',
      );
    }
    final used = Uint8List(24);
    if (nonce == null) {
      entropy(used);
    } else {
      used.setAll(0, nonce);
    }
    final head = [..._magic, ...fromHex(keyId)!, ...used];
    final body = await xchacha20Poly1305Seal(
      _key,
      used,
      plaintext,
      _aad(head, deviceId, name, seq),
    );
    return SealedDocument(name, seq, Uint8List.fromList([...head, ...body]));
  }

  /// The plaintext of a sealed document of the device [deviceId].
  ///
  /// Throws a [RefusedBackupException] for another key, another device, name,
  /// homebrew or turn, or a changed byte: take nothing of it (L-28-18).
  /// [groupKeyIdOf] says which key it needs (L-28-19).
  Future<Uint8List> open(
    String deviceId,
    String name,
    int seq,
    List<int> sealed,
  ) async {
    final id = groupKeyIdOf(sealed);
    if (id == null || sealed.length > groupSealedLimit) {
      throw const RefusedBackupException("not a group's document");
    }
    if (id != keyId) {
      throw const RefusedBackupException('sealed with another key');
    }
    final out = await xchacha20Poly1305Open(
      _key,
      sealed.sublist(16, 40),
      sealed.sublist(40),
      _aad(sealed.sublist(0, 40), deviceId, name, seq),
    );
    if (out == null) {
      throw const RefusedBackupException('it does not open');
    }
    return out;
  }

  /// [open] of the base64 that an answer gives.
  Future<Uint8List> openText(
    String deviceId,
    String name,
    int seq,
    String sealed,
  ) async {
    final Uint8List raw;
    try {
      raw = base64.decode(sealed);
    } on FormatException {
      throw const RefusedBackupException("not a group's document");
    }
    return open(deviceId, name, seq, raw);
  }
}

/// What a document says once open.
final class GroupPlaintext {
  /// The app's name for the device.
  final String member;

  /// Of the document `presence` alone: the seconds until the sender's next
  /// exchange.
  final int? every;

  /// Of any other: the app's document, `null` once withdrawn.
  final Map<String, Object?>? doc;

  /// A plaintext.
  const GroupPlaintext(this.member, {this.every, this.doc});
}

Uint8List _json(Map<String, Object?> value) =>
    Uint8List.fromList(utf8.encode(jsonEncode(value)));

/// The plaintext of the document `presence`, sent anew at each exchange
/// (L-28-23): [every] is the seconds until the next one, 30 to 900.
Uint8List groupPresence(String member, int every) {
  if (!_member.hasMatch(member) || every < 30 || every > 900) {
    throw const DocumentException(
      'member is 1 to 32 of [0-9a-z_-] and every is 30 to 900',
    );
  }
  return _json({'schema': schema, 'member': member, 'every': every});
}

/// The plaintext of any other document; [doc] carries its own `schema`, or is
/// `null` once the app withdraws it. Put no password, PIN, token or key in it
/// (L-28-17).
Uint8List groupDocument(String member, Map<String, Object?>? doc) {
  if (!_member.hasMatch(member)) {
    throw const DocumentException('member is 1 to 32 of [0-9a-z_-]');
  }
  return _json({'schema': schema, 'member': member, 'doc': doc});
}

/// What an open document [name] says; `null`, as absent and without an error,
/// for a newer schema or another form (L-28-20). Read `doc['schema']` the same
/// way: it is the app's.
GroupPlaintext? readGroupPlaintext(String name, Uint8List plaintext) {
  final Object? said;
  try {
    said = loadJson(plaintext, groupSealedLimit, "a group's document");
  } on DocumentException {
    return null;
  }
  if (said is! Map<String, Object?>) {
    return null;
  }
  final version = said['schema'];
  final member = said['member'];
  if (version is! int ||
      version != schema ||
      member is! String ||
      !_member.hasMatch(member)) {
    return null;
  }
  if (name == 'presence') {
    final every = said['every'];
    return every is int && every >= 30 && every <= 900
        ? GroupPlaintext(member, every: every)
        : null;
  }
  final doc = said['doc'];
  if (!said.containsKey('doc') || doc is! Map<String, Object?>?) {
    return null;
  }
  return GroupPlaintext(member, doc: doc);
}

/// The `seq` to send for a name: above every one sent before, and no less than
/// the clock's Unix time, [now] (L-28-21). [last] is the highest sent, or the
/// one the server says it keeps when higher.
int nextSeq(int? last, int now) => max(now, (last ?? 0) + 1);

/// Whether a document of turn [seq] is taken, [highest] being the highest
/// taken for its member and name (L-28-22).
bool takesSeq(int? highest, int seq) => highest == null || seq > highest;

/// Whether a member is away (L-28-24). [quiet] is the seconds, by this
/// device's own clock, since its `presence` last took a higher `seq` than an
/// earlier exchange gave since this process started; `null` when it never did:
/// what a first exchange gives says nothing.
bool isAway(int every, num? quiet) =>
    quiet == null || quiet >= max(3 * every, 180);

/// The names to send again, with a higher `seq`: those an answer does not list
/// ([listed]) at the `seq` last sent ([sent]) (L-28-40).
List<String> toResend(Map<String, int> sent, Map<String, int> listed) => [
  for (final MapEntry(:key, :value) in sent.entries)
    if (listed[key] != value) key,
];

/// What an exchange's answer is to a client: `ok`, `unreachable` or
/// `withdrawn` (L-28-33, L-28-34). [status] is `null` when the server was not
/// reached; [tookPart] is whether this device kept something there before;
/// [offered] is `features.groups` of a handshake taken with that token, `null`
/// when none was. Once withdrawn, stop applying what came by this channel
/// alone, and say so.
String readGroupAnswer(
  int? status,
  String? code, {
  required bool tookPart,
  int? offered,
}) {
  if (offered == 0 ||
      (status == 401 && code == 'unauthorized') ||
      (status == 403 && code == 'account_frozen')) {
    return 'withdrawn';
  }
  if (status == 403 && code == 'forbidden') {
    // limits.groups_new, for a device that never took part
    return tookPart ? 'withdrawn' : 'ok';
  }
  return status != null && status >= 200 && status < 300 ? 'ok' : 'unreachable';
}

/// What to do with a member's document (L-28-26 to L-28-28): `take` it, `ask`
/// its user to confirm the member, say that its device `changed` (and take
/// nothing until confirmed again), or `ignore` it (this device's [own]
/// member). [devices] maps a confirmed member to the `device_id` it was first
/// taken under.
String judgeMember(
  Iterable<String> confirmed,
  Map<String, String> devices,
  String own,
  String member,
  String deviceId,
) {
  if (member == own) {
    return 'ignore';
  }
  if (!confirmed.contains(member)) {
    return 'ask';
  }
  return (devices[member] ?? deviceId) != deviceId ? 'changed' : 'take';
}

/// A count that only grows within a period, such as the minutes played in a
/// day: the largest of what was [taken] and what each channel [told], never
/// their sum (L-28-30, L-28-31).
int? dayCount(int? taken, [Iterable<int?> told = const []]) {
  var most = taken;
  for (final value in told) {
    if (value != null && (most == null || value > most)) {
      most = value;
    }
  }
  return most;
}
