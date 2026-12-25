// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Permits, for when the server is away (SPEC.md § 27): what a server signs in
/// advance, what a holder (a mirror, a console that shares) checks before it
/// gives a file on one, and what a client decides.
///
/// A **permit** is the server's word, for some days, that one device may read
/// the files of a list; it carries the root of a Merkle tree over that list, and
/// the device proves with a few hashes that a file is in it. A **card** is its
/// word that a certificate is one of its consoles'. What it takes back it says
/// in a signed list, the **withdrawn**. All three are signed by its grant key
/// (`peers.key` in its handshake), each with a `purpose` of its own. A client
/// has `Client.permit`, a holder `Holder`, a server `ServerOptions.offline`.
/// Test vectors: `vectors/offline.json`.
library;

import 'dart:typed_data';

import 'bytes.dart';
import 'canonical.dart';
import 'digest.dart';
import 'documents.dart' show schema;
import 'error.dart';
import 'generated/models.dart' show OfflineMirror;
import 'limits.dart' show ijsonInteger, loadJson;
import 'peers.dart' show lowerHex, mirrorAllowed, mirrorsLimit;
import 'problem.dart';
import 'recent.dart';
import 'signatures.dart';
import 'transport.dart' show Headers;
import 'uid.dart' show isUuid;

/// The `purpose` of a permit.
const String permitPurpose = 'lantern-permit-1';

/// The `purpose` of a card.
const String cardPurpose = 'lantern-card-1';

/// The `purpose` of the list of what was withdrawn.
const String withdrawnPurpose = 'lantern-withdrawn-1';

/// The bounds of `offline.lifetime`, in seconds: an hour to 30 days.
const (int, int) permitLifetimeRange = (3600, 30 * 86400);

/// A good `offline.lifetime`: a week.
const int permitLifetime = 7 * 86400;

/// The files a permit lists at most (SPEC.md § 13).
const int permitFilesLimit = 100000;

/// The entries of each list of what was withdrawn, at most (SPEC.md § 13).
const int withdrawnLimit = 50000;

/// The bytes of a permit, a card or a proof at most (SPEC.md § 13).
const int statementLimit = 1024;

/// The seconds from the holder's time within which a request on a permit is
/// signed (L-27.4-3).
const int permitSkew = 300;

/// The header that carries the permit.
const String permitHeader = 'Lantern-Permit';

/// The header that carries the file's place in the list, and the hashes that
/// lead to the root.
const String proofHeader = 'Lantern-Proof';

/// The header that names the holder's certificate.
const String holderHeader = 'Lantern-Holder';

/// What [holderHeader] says over plain HTTP, on loopback.
const String noCertificate = 'none';

/// A holder asks its server for what was withdrawn within this time (L-27.4-5).
const Duration withdrawnEvery = Duration(seconds: 60);

/// How long it waits for the answer.
const Duration withdrawnTimeout = Duration(seconds: 10);

final RegExp _statement = RegExp(r'^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{86})$');
final RegExp _proof = RegExp(
  r'^(0|[1-9][0-9]{0,5});path=:([A-Za-z0-9+/]*={0,2}):$',
);
final RegExp _account = RegExp(r'^[A-Za-z0-9_-]{8,64}$');
final RegExp _keyId = RegExp(r'^[A-Za-z0-9_-]{43}$');

const Set<String> _permitKeys = <String>{
  'account',
  'count',
  'exp',
  'iat',
  'key',
  'purpose',
  'root',
  'uid',
};
const Set<String> _cardKeys = <String>{
  'exp',
  'iat',
  'peer',
  'purpose',
  'spki',
  'uid',
};

/// Whether [text] may be a permit's `account`.
bool isPermitAccount(String text) => _account.hasMatch(text);

/// A time in Unix seconds, or a count; `null` for anything else.
int? offlineCount(Object? value) =>
    value is int && value >= 0 && value <= ijsonInteger ? value : null;

bool _same(List<int> a, List<int> b) {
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

// The list of a permit, and the tree over it (SPEC.md § 27.2, RFC 9162 § 2.1).

/// What a leaf hashes: the 32 bytes of a SHA-256, after a 0.
Uint8List _leaf(String sha256Text) => sha256(
  Uint8List(33)..setRange(1, 33, fromHex(sha256Text) ?? Uint8List(32)),
);

Uint8List _node(List<int> left, List<int> right) => sha256(
  Uint8List(65)
    ..[0] = 1
    ..setRange(1, 33, left)
    ..setRange(33, 65, right),
);

/// The level above: a last hash without a neighbour goes up as it is, which
/// makes RFC 9162's tree.
List<Uint8List> _above(List<Uint8List> row) => [
  for (var i = 0; i < row.length; i += 2)
    i + 1 < row.length ? _node(row[i], row[i + 1]) : row[i],
];

/// The root of the tree over a permit's list: the SHA-256 of its files, each
/// once, in ascending order.
String filesRoot(List<String> files) {
  if (files.isEmpty) {
    return sha256Hex(const <int>[]);
  }
  var row = [for (final file in files) _leaf(file)];
  while (row.length > 1) {
    row = _above(row);
  }
  return toHex(row.first);
}

/// Where [sha256] is in [files], in ascending order; below 0 when it is not
/// there.
int placeOf(List<String> files, String sha256) {
  var low = 0;
  var high = files.length - 1;
  while (low <= high) {
    final middle = (low + high) ~/ 2;
    final order = files[middle].compareTo(sha256);
    if (order == 0) {
      return middle;
    }
    if (order < 0) {
      low = middle + 1;
    } else {
      high = middle - 1;
    }
  }
  return -1;
}

/// `Lantern-Proof` for a file of the list (§ 27.4): its place, and the hashes
/// that lead from it to the root.
///
/// Throws a [DocumentException] when the list does not have this file.
String fileProof(List<String> files, String sha256) {
  final place = placeOf(files, sha256);
  if (place < 0) {
    throw const DocumentException(
      'the permit does not list this file',
      'sha256',
    );
  }
  final path = BytesBuilder(copy: false);
  var row = [for (final file in files) _leaf(file)];
  for (var at = place; row.length > 1; at = at ~/ 2) {
    final beside = at.isEven ? at + 1 : at - 1;
    if (beside < row.length) {
      path.add(row[beside]);
    }
    row = _above(row);
  }
  return '$place;path=:${toBase64(path.takeBytes())}:';
}

/// The place and the hashes of a `Lantern-Proof`; `null` when it is not one.
({int place, List<Uint8List> path})? readProof(String? text) {
  if (text == null || text.length > statementLimit) {
    return null;
  }
  final match = _proof.firstMatch(text.trim());
  final raw = match == null ? null : fromBase64(match.group(2)!);
  if (match == null || raw == null || raw.length % 32 != 0) {
    return null;
  }
  return (
    place: int.parse(match.group(1)!),
    path: [
      for (var at = 0; at < raw.length; at += 32)
        Uint8List.sublistView(raw, at, at + 32),
    ],
  );
}

/// Whether [path] leads from the file [sha256Text], at [place] of [count], to
/// [root] (RFC 9162 § 2.1.3.2).
bool proofLeads(
  String sha256Text,
  int place,
  int count,
  List<List<int>> path,
  String root,
) {
  if (!lowerHex(sha256Text) || place < 0 || place >= count) {
    return false;
  }
  var f = place;
  var s = count - 1;
  var r = _leaf(sha256Text);
  for (final p in path) {
    if (s == 0) {
      return false;
    }
    if (f.isOdd || f == s) {
      r = _node(p, r);
      while (f != 0 && f.isEven) {
        f = f ~/ 2;
        s = s ~/ 2;
      }
    } else {
      r = _node(r, p);
    }
    f = f ~/ 2;
    s = s ~/ 2;
  }
  return s == 0 && toHex(r) == root;
}

// Statements (SPEC.md § 27.1, § 27.5): <payload>.<signature>, as a grant is
// written.

/// What a permit states (SPEC.md § 27.1): whose key may read which list, of
/// which server, from when until when.
final class PermitPayload {
  /// The same for the devices of one account, and says nothing else.
  final String account;

  /// How many files the list has.
  final int count;

  /// When it ends, in Unix seconds.
  final int exp;

  /// When it was made.
  final int iat;

  /// The 32 bytes of the device's public key.
  final Uint8List key;

  /// The root of the tree over the list, in lower-case hex.
  final String root;

  /// The server's `uid`.
  final String uid;

  /// A permit's payload.
  const PermitPayload({
    required this.account,
    required this.count,
    required this.exp,
    required this.iat,
    required this.key,
    required this.root,
    required this.uid,
  });
}

/// What a card states (SPEC.md § 27.5): that the peer [peer] of the server [uid]
/// has the certificate [spki].
final class CardPayload {
  /// When it ends, in Unix seconds.
  final int exp;

  /// When it was made.
  final int iat;

  /// The peer's `uid`.
  final String peer;

  /// The fingerprint of its certificate.
  final String spki;

  /// The server's `uid`.
  final String uid;

  /// A card's payload.
  const CardPayload({
    required this.exp,
    required this.iat,
    required this.peer,
    required this.spki,
    required this.uid,
  });
}

Future<String> _sign(SigningKey key, Map<String, Object?> document) async {
  final payload = canonicalBytes(document);
  return '${toBase64Url(payload)}.${toBase64Url(await key.sign(payload))}';
}

/// A permit signed by the server's grant key.
///
/// Throws a [DocumentException] for an account, a key, a root or a number that
/// is not one.
Future<String> signPermit(SigningKey key, PermitPayload permit) async {
  if (!isPermitAccount(permit.account) ||
      !lowerHex(permit.root) ||
      permit.key.length != 32 ||
      permit.count < 0 ||
      permit.iat < 0 ||
      permit.exp < 0) {
    throw const DocumentException(
      'a permit names an account by 8 to 64 characters of base64url, a key of '
          '32 bytes and a root',
      'permit',
    );
  }
  return _sign(key, {
    'account': permit.account,
    'count': permit.count,
    'exp': permit.exp,
    'iat': permit.iat,
    'key': toBase64(permit.key),
    'purpose': permitPurpose,
    'root': permit.root,
    'uid': permit.uid,
  });
}

/// A card signed by the server's grant key.
///
/// Throws a [DocumentException] for a peer or a fingerprint that is not one.
Future<String> signCard(SigningKey key, CardPayload card) async {
  if (!isUuid(card.peer) ||
      !lowerHex(card.spki) ||
      card.iat < 0 ||
      card.exp < 0) {
    throw const DocumentException(
      'a card names a peer by its uid, and its certificate by a SHA-256 in '
          'lower-case hex',
      'card',
    );
  }
  return _sign(key, {
    'exp': card.exp,
    'iat': card.iat,
    'peer': card.peer,
    'purpose': cardPurpose,
    'spki': card.spki,
    'uid': card.uid,
  });
}

/// The payload of a statement of this [purpose] that the server [uid] signed, by
/// its very bytes; `null` otherwise.
Future<Map<Object?, Object?>?> _readStatement(
  String? text,
  String purpose,
  Set<String> keys,
  String uid,
  List<int> key,
) async {
  if (text == null || text.length > statementLimit) {
    return null;
  }
  final match = _statement.firstMatch(text);
  final payload = match == null ? null : fromBase64Url(match.group(1)!);
  final signature = match == null ? null : fromBase64Url(match.group(2)!);
  if (payload == null || signature == null) {
    return null;
  }
  final Object? document;
  try {
    document = loadJson(payload, statementLimit, 'statement');
    if (document is! Map<Object?, Object?> ||
        document.length != keys.length ||
        !document.keys.every(keys.contains) ||
        !_same(canonicalBytes(document), payload)) {
      return null;
    }
  } on LanternException {
    return null;
  }
  return document['purpose'] == purpose &&
          document['uid'] == uid &&
          offlineCount(document['exp']) != null &&
          offlineCount(document['iat']) != null &&
          await ed25519Verify(key, payload, signature)
      ? document
      : null;
}

/// What a permit states, when the server [uid] signed it with its grant key
/// [key] (32 bytes); `null` otherwise. Its end is the caller's to check, by its
/// own time.
Future<PermitPayload?> readPermit(
  String? text,
  String uid,
  List<int> key,
) async {
  final said = await _readStatement(text, permitPurpose, _permitKeys, uid, key);
  if (said == null) {
    return null;
  }
  final account = said['account'];
  final root = said['root'];
  final count = offlineCount(said['count']);
  final encoded = said['key'];
  final bound = encoded is String ? fromBase64(encoded) : null;
  if (account is! String ||
      !isPermitAccount(account) ||
      root is! String ||
      !lowerHex(root) ||
      count == null ||
      bound == null ||
      bound.length != 32) {
    return null;
  }
  return PermitPayload(
    account: account,
    count: count,
    exp: offlineCount(said['exp'])!,
    iat: offlineCount(said['iat'])!,
    key: bound,
    root: root,
    uid: uid,
  );
}

/// What a card states, when the server [uid] signed it with its grant key
/// [key]; `null` otherwise.
Future<CardPayload?> readCard(String? text, String uid, List<int> key) async {
  final said = await _readStatement(text, cardPurpose, _cardKeys, uid, key);
  final peer = said?['peer'];
  final spki = said?['spki'];
  return said != null && peer is String && spki is String && lowerHex(spki)
      ? CardPayload(
          exp: offlineCount(said['exp'])!,
          iat: offlineCount(said['iat'])!,
          peer: peer,
          spki: spki,
          uid: uid,
        )
      : null;
}

// What was withdrawn (SPEC.md § 27.3).

/// What a server took back (SPEC.md § 27.3): a permit made at that time or
/// before opens nothing (of that device), or not that file.
final class Withdrawn {
  /// When the list last changed, in Unix seconds.
  final int iat;

  /// The `keyid` of each device, and when.
  final Map<String, int> keys;

  /// The SHA-256 of each file, and when.
  final Map<String, int> files;

  /// What was withdrawn: nothing by default.
  const Withdrawn({
    this.iat = 0,
    this.keys = const <String, int>{},
    this.files = const <String, int>{},
  });

  /// Whether [permit] no longer opens the file [sha256].
  bool ends(PermitPayload permit, String sha256) =>
      (keys[keyId(permit.key)] ?? -1) >= permit.iat ||
      (files[sha256] ?? -1) >= permit.iat;
}

List<Object?> _entries(Map<String, int> entries) => [
  for (final name in entries.keys.toList()..sort()) [name, entries[name]],
];

/// The document of `GET <base>/v1/offline/withdrawn`, signed by the server's
/// grant key.
Future<Map<String, Object?>> signWithdrawn(
  SigningKey key,
  String uid,
  Withdrawn withdrawn,
) async {
  final document = <String, Object?>{
    'schema': schema,
    'purpose': withdrawnPurpose,
    'uid': uid,
    'iat': withdrawn.iat,
    'keys': _entries(withdrawn.keys),
    'files': _entries(withdrawn.files),
  };
  document['signature'] = toBase64(await key.sign(canonicalBytes(document)));
  return document;
}

/// The names and times of a list of pairs, each name [ok], each once, in
/// ascending order; `null` otherwise.
Map<String, int>? _readEntries(Object? value, bool Function(String name) ok) {
  if (value is! List<Object?> || value.length > withdrawnLimit) {
    return null;
  }
  final entries = <String, int>{};
  var last = '';
  for (final entry in value) {
    if (entry case [
      final String name,
      final int at,
    ] when ok(name) && offlineCount(at) != null && name.compareTo(last) > 0) {
      entries[name] = at;
      last = name;
    } else {
      return null;
    }
  }
  return entries;
}

/// What the server [uid] withdrew, when it signed [document] with its grant key
/// [key]; `null` otherwise (L-27.4-6). A `schema` newer than this library's is
/// read as none.
Future<Withdrawn?> readWithdrawn(
  Object? document,
  String uid,
  List<int> key,
) async {
  if (document is! Map<Object?, Object?> ||
      document['schema'] != schema ||
      document['purpose'] != withdrawnPurpose ||
      document['uid'] != uid) {
    return null;
  }
  final iat = offlineCount(document['iat']);
  final said = document['signature'];
  final signature = said is String ? fromBase64(said) : null;
  if (iat == null || signature == null || signature.length != 64) {
    return null;
  }
  final Uint8List body;
  try {
    body = canonicalBytes({
      for (final MapEntry(:key, :value) in document.entries)
        if (key is String && key != 'signature') key: value,
    });
  } on LanternException {
    return null;
  }
  if (!await ed25519Verify(key, body, signature)) {
    return null;
  }
  final keys = _readEntries(document['keys'], _keyId.hasMatch);
  final files = _readEntries(document['files'], lowerHex);
  return keys == null || files == null
      ? null
      : Withdrawn(iat: iat, keys: keys, files: files);
}

// What a client decides (SPEC.md § 27.6).

/// What a client checks a permit by (L-27.2-2).
final class PermitTerms {
  /// The server's `uid`, from its handshake.
  final String uid;

  /// Its grant key, the 32 bytes of `peers.key`.
  final Uint8List key;

  /// The 32 bytes of the device's own public key.
  final Uint8List deviceKey;

  /// `offline.lifetime`.
  final int lifetime;

  /// The time, in Unix seconds.
  final int now;

  /// What to check a permit by.
  const PermitTerms({
    required this.uid,
    required this.key,
    required this.deviceKey,
    required this.lifetime,
    required this.now,
  });
}

bool _isList(List<String> files) {
  if (files.length > permitFilesLimit) {
    return false;
  }
  for (var i = 0; i < files.length; i++) {
    if (!lowerHex(files[i]) ||
        (i > 0 && files[i - 1].compareTo(files[i]) >= 0)) {
      return false;
    }
  }
  return true;
}

/// What is wrong with the permit [text] and its list [files] (L-27.2-2); `null`
/// when a client keeps them.
Future<String?> permitProblem(
  String? text,
  List<String> files,
  PermitTerms terms,
) async {
  final permit = await readPermit(text, terms.uid, terms.key);
  if (permit == null) {
    return 'the permit is not one that this server signed';
  }
  if (!_same(permit.key, terms.deviceKey)) {
    return 'the permit is bound to another key';
  }
  if (terms.now >= permit.exp || permit.exp > permit.iat + terms.lifetime) {
    return 'the permit is past its end, or longer than offline.lifetime';
  }
  if (!_isList(files)) {
    return 'the list is not of SHA-256, each once, in order';
  }
  return files.length != permit.count || filesRoot(files) != permit.root
      ? "the list is not the permit's"
      : null;
}

/// Whether a client sends its permit to the peer [peer] (L-27.5-7): [card] is
/// what that peer gave for the server [uid], whose grant key is [key];
/// [presented], the fingerprint of the certificate of the connection the client
/// then uses, `null` over plain HTTP.
Future<bool> vouchedFor(
  String? card,
  String uid,
  List<int> key, {
  required String? peer,
  required String? presented,
  required int now,
}) async {
  if (peer == null || peer.isEmpty || presented == null || presented.isEmpty) {
    return false;
  }
  final said = await readCard(card, uid, key);
  return said != null &&
      said.exp >= now &&
      said.peer == peer &&
      said.spki == presented;
}

/// What a client does of its server's answer (SPEC.md § 27.6).
enum ServerStep {
  /// It goes on with the server.
  server,

  /// The server is away: it uses its permit (L-27.6-1).
  permit,

  /// It erases its permit and its list (L-27.6-2).
  erase,
}

/// What a client does of its server's answer, [status] `null` when none came
/// for 10 seconds.
ServerStep withoutServer(int? status, [String? code]) =>
    switch ((status, code)) {
      (401, _) || (403, 'account_frozen') => ServerStep.erase,
      (null, _) => ServerStep.permit,
      (final int s, != 'queued') when s >= 500 => ServerStep.permit,
      _ => ServerStep.server,
    };

/// Whether what a server answered has its permit and its list erased
/// (L-27.6-2).
bool erasesPermit(Object error) =>
    error is ProblemException &&
    withoutServer(error.status, error.code) == ServerStep.erase;

/// What a client does of a holder's answer (L-27.6-5).
enum HolderStep {
  /// It keeps what it checks.
  keep,

  /// It signs once more, with the holder's time.
  sign,

  /// It goes on with the next one.
  next,
}

/// What a client does of a holder's answer. [signedAt]: the `created` it signed
/// with; [date]: the answer's `Date`; [again]: it signed twice already.
HolderStep afterHolder(
  int? status, {
  required int signedAt,
  int? date,
  bool again = false,
}) => switch (status) {
  200 || 206 => HolderStep.keep,
  403 when !again && date != null && (date - signedAt).abs() > permitSkew =>
    HolderStep.sign,
  _ => HolderStep.next,
};

/// The mirrors of a permit's answer that a client may ask (§ 27.1): HTTPS alone,
/// 8 at most, one with a wrong `spki` skipped, never read as one without.
List<OfflineMirror> readOfflineMirrors(Object? value) => [
  if (value is List<Object?>)
    for (final one in value.take(mirrorsLimit))
      if (one case {'url': final String url, 'spki': final String spki})
        ?usableOfflineMirror(OfflineMirror(url: url, spki: spki))
      else if (one case {'url': final String url} when !one.containsKey('spki'))
        ?usableOfflineMirror(OfflineMirror(url: url)),
];

/// A mirror as a client asks it, its address without a last slash; `null` for
/// one that it may not.
OfflineMirror? usableOfflineMirror(OfflineMirror mirror) {
  final spki = mirror.spki;
  return mirror.url.startsWith('https://') &&
          mirrorAllowed(mirror.url) &&
          !mirror.url.contains('?') &&
          (spki == null || lowerHex(spki))
      ? OfflineMirror(
          url: mirror.url.replaceFirst(RegExp(r'/+$'), ''),
          spki: spki,
        )
      : null;
}

/// What the signature of a request on a permit covers after the method and the
/// address (§ 27.4).
List<(String, String)> permitComponents(
  String permit,
  String proof,
  String holder,
) => [
  ('lantern-permit', permit),
  ('lantern-proof', proof),
  ('lantern-holder', holder),
];

/// What a client keeps of a server for when it is away (SPEC.md § 27.6), for
/// each profile of the console, with the catalogue: the permit, its list and the
/// mirrors that came with it, and the server's `uid` and grant key, read over
/// the connection it trusts. `Client.permit` gives one.
///
/// Keep [toJson] where the token is kept, written with the catalogue so that a
/// power cut leaves the old ones or the new ones. Erase it when its user signs
/// out or removes the server, and when [erasesPermit] says so.
final class KeptPermit {
  /// The permit, as the server gave it.
  final String permit;

  /// What it states.
  final PermitPayload says;

  /// The 32 bytes of the server's grant key.
  final Uint8List serverKey;

  /// The SHA-256 of the files it lists, in ascending order.
  final List<String> files;

  /// The mirrors that take it; plain HTTP is for one on loopback alone.
  final List<OfflineMirror> mirrors;

  /// Whether the server lets consoles give files on a permit (`offline.peers`).
  final bool peers;

  /// When it was given, by the server's time.
  final int asked;

  final Recent<String, String> _proofs = Recent<String, String>(1024);

  KeptPermit._(
    this.permit,
    this.says,
    this.serverKey,
    this.files,
    this.mirrors,
    this.peers,
    this.asked,
  );

  /// The permit [permit] of the server [uid], whose grant key is [serverKey],
  /// with its list; `null` when they do not go together.
  static Future<KeptPermit?> of(
    String permit, {
    required String uid,
    required Uint8List serverKey,
    required List<String> files,
    List<OfflineMirror> mirrors = const <OfflineMirror>[],
    bool peers = false,
    int asked = 0,
  }) async {
    final says = await readPermit(permit, uid, serverKey);
    return says != null &&
            says.count == files.length &&
            _isList(files) &&
            filesRoot(files) == says.root
        ? KeptPermit._(
            permit,
            says,
            serverKey,
            List<String>.unmodifiable(files),
            List<OfflineMirror>.unmodifiable(mirrors),
            peers,
            asked,
          )
        : null;
  }

  /// What [toJson] gave, checked again whole; `null` for anything else, a newer
  /// `schema` included.
  static Future<KeptPermit?> fromJson(Object? document) async {
    if (document is! Map<Object?, Object?> || document['schema'] != schema) {
      return null;
    }
    final uid = document['uid'];
    final permit = document['permit'];
    final encoded = document['key'];
    final key = encoded is String ? fromBase64(encoded) : null;
    final files = document['files'];
    if (uid is! String ||
        permit is! String ||
        key == null ||
        key.length != 32 ||
        files is! List<Object?> ||
        !files.every((f) => f is String)) {
      return null;
    }
    return of(
      permit,
      uid: uid,
      serverKey: key,
      files: files.cast<String>().toList(),
      mirrors: readOfflineMirrors(document['mirrors']),
      peers: document['peers'] == true,
      asked: offlineCount(document['asked']) ?? 0,
    );
  }

  /// What to keep, the same as the other libraries'.
  Map<String, Object?> toJson() => {
    'schema': schema,
    'uid': says.uid,
    'key': toBase64(serverKey),
    'permit': permit,
    'files': files,
    'mirrors': [for (final mirror in mirrors) mirror.toJson()],
    'peers': peers,
    'asked': asked,
  };

  /// Whether the permit lists this file. That is not to be shown as
  /// "available": it may be that nobody nearby holds it (L-27.6-6).
  bool lists(String sha256) => placeOf(files, sha256) >= 0;

  /// Whether it is still good at [now], in Unix seconds.
  bool good(int now) => now < says.exp;

  /// All a request for the file [sha256] carries of its device (§ 27.4), signed
  /// for [url] and for the holder whose certificate, on this very connection,
  /// has the fingerprint [presented] (L-27.6-8); `null` over plain HTTP, on
  /// loopback. A new [nonce] for each request: a holder takes one once.
  ///
  /// Throws a [DocumentException] when the list does not have this file.
  Future<Headers> headers(
    SigningKey device, {
    required String sha256,
    required String url,
    required String? presented,
    required int created,
    required String nonce,
    String method = 'GET',
  }) async {
    final proof =
        _proofs[sha256] ?? _proofs.keep(sha256, fileProof(files, sha256));
    final holder = presented ?? noCertificate;
    final signed = await device.signRequest(
      method: method,
      url: url,
      named: permitComponents(permit, proof, holder),
      created: created,
      nonce: nonce,
    );
    return Headers()
      ..set(permitHeader, permit)
      ..set(proofHeader, proof)
      ..set(holderHeader, holder)
      ..set('Signature-Input', signed.signatureInput)
      ..set('Signature', signed.signature);
  }
}

/// What a server answered of what it withdrew (`Client.askWithdrawn`).
final class WithdrawnAnswer {
  /// Its status; `null` when no answer came.
  final int? status;

  /// The document of a 200.
  final Object? document;

  /// The `Date` of the answer, whatever it was, in Unix seconds.
  final int? date;

  /// An answer; none by default.
  const WithdrawnAnswer({this.status, this.document, this.date});
}
