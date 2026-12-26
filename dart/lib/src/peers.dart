// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Mirrors, grants and peers (SPEC.md § 19): what a client checks of a
/// mirror's address, what a grant says and whether it verifies, and the
/// addresses a peer is reached at.
///
/// A file comes from a mirror or a peer only by its hash: whatever they serve
/// is checked by its size and SHA-256 before anything is kept (L-19.1-1), and
/// they get no credential of the server (L-19.1-2).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'bytes.dart';
import 'error.dart';
import 'generated/models.dart' show HandshakePeers, Mirror;
import 'http.dart' show isLoopback;
import 'limits.dart' show ijsonInteger, loadJson;
import 'signatures.dart' show SigningKey, ed25519Verify, toBase64Url;
import 'spki.dart' show shortFingerprint;
import 'transport.dart' show Transport;
import 'uid.dart' show isUuid;

/// A grant's `purpose` (SPEC.md § 19.3).
const String grantPurpose = 'lantern-grant-1';

/// A grant's longest text (SPEC.md § 13).
const int grantLimit = 1024;

/// The longest life of a grant, in seconds (SPEC.md § 19.3).
const int grantLifetimeLimit = 900;

/// A file's mirrors, at most (SPEC.md § 19.2).
const int mirrorsLimit = 8;

/// The header a peer reads a grant from (SPEC.md § 19.4).
const String grantHeader = 'Lantern-Grant';

/// The DNS-SD service type of peers (SPEC.md § 19.5).
const String peerService = '_lantern-peer._tcp.local.';

/// The length of an Ed25519 signature, in base64url without padding.
const int _signatureText = 86;

/// The longest address of a mirror.
const int _mirrorUrl = 4096;

/// What a grant says (SPEC.md § 19.3).
final class GrantPayload {
  /// When it ends, in Unix seconds.
  final int exp;

  /// Always [grantPurpose].
  final String purpose;

  /// The file it names, SHA-256 in hex.
  final String sha256;

  /// The file's size.
  final int size;

  /// The `uid` of the server that gave it.
  final String uid;

  /// A grant's payload.
  const GrantPayload({
    required this.exp,
    required this.purpose,
    required this.sha256,
    required this.size,
    required this.uid,
  });

  @override
  bool operator ==(Object other) =>
      other is GrantPayload &&
      other.exp == exp &&
      other.purpose == purpose &&
      other.sha256 == sha256 &&
      other.size == size &&
      other.uid == uid;

  @override
  int get hashCode => Object.hash(exp, purpose, sha256, size, uid);

  @override
  String toString() => 'GrantPayload($uid, $sha256, $size, exp $exp)';
}

/// Whether [text] is 64 lower-case hex digits.
bool lowerHex(String text) => RegExp(r'^[0-9a-f]{64}$').hasMatch(text);

/// A grant's payload: the UTF-8 bytes of the object with these keys in this
/// order and no space (SPEC.md § 19.3).
///
/// Throws a [DocumentException] for a [sha256] that is not 64 lower-case hex
/// digits, or a [size] or [exp] that is not an integer from 0 to 2^53-1.
Uint8List makeGrantPayload(String uid, String sha256, int size, int exp) {
  if (!lowerHex(sha256)) {
    throw const DocumentException('64 lower-case hex digits', 'sha256');
  }
  if (size < 0 || size > ijsonInteger || exp < 0 || exp > ijsonInteger) {
    throw const DocumentException('integers from 0 to 2^53-1', 'size and exp');
  }
  return Uint8List.fromList(
    utf8.encode(
      '{"exp":$exp,"purpose":"$grantPurpose","sha256":"$sha256",'
      '"size":$size,"uid":${jsonEncode(uid)}}',
    ),
  );
}

/// A grant signed by a server's grant key: `<payload>.<signature>`, each in
/// base64url without padding.
///
/// Throws as [makeGrantPayload].
Future<String> signGrant(
  SigningKey key,
  String uid,
  String sha256,
  int size,
  int exp,
) async {
  final payload = makeGrantPayload(uid, sha256, size, exp);
  return '${toBase64Url(payload)}.${toBase64Url(await key.sign(payload))}';
}

/// A grant's payload as it reads, unverified; `null` when it is not of a
/// grant's form. Only the canonical bytes are a grant: another spelling of
/// the same object is not.
GrantPayload? grantContents(String grant) {
  if (grant.length > grantLimit) {
    return null;
  }
  final dot = grant.indexOf('.');
  if (dot < 0) {
    return null;
  }
  final body = grant.substring(0, dot);
  final signature = grant.substring(dot + 1);
  if (signature.length != _signatureText) {
    return null;
  }
  final payload = fromBase64Url(body);
  if (payload == null || fromBase64Url(signature) == null) {
    return null;
  }
  final Object? document;
  try {
    document = loadJson(payload, grantLimit, 'grant');
  } on LanternException {
    return null;
  }
  if (document is! Map<Object?, Object?>) {
    return null;
  }
  final exp = document['exp'];
  final size = document['size'];
  final purpose = document['purpose'];
  final sha256 = document['sha256'];
  final uid = document['uid'];
  if (exp is! int ||
      size is! int ||
      purpose is! String ||
      sha256 is! String ||
      uid is! String) {
    return null;
  }
  if (purpose != grantPurpose || !lowerHex(sha256)) {
    return null;
  }
  final Uint8List again;
  try {
    again = makeGrantPayload(uid, sha256, size, exp);
  } on LanternException {
    return null;
  }
  if (!_same(again, payload)) {
    return null;
  }
  return GrantPayload(
    exp: exp,
    purpose: purpose,
    sha256: sha256,
    size: size,
    uid: uid,
  );
}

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

/// The payload of a grant that verifies (SPEC.md § 19.4): signed by the grant
/// key of the server whose `uid` it names, among [keys] (`uid` → the
/// handshake's `peers.key`, in base64), and not past at [now] (Unix seconds);
/// `null` otherwise. The signature is checked by the strict equation
/// (L-8.4-4).
Future<GrantPayload?> verifyGrant(
  String grant,
  Map<String, String> keys,
  int now,
) async {
  final contents = grantContents(grant);
  if (contents == null) {
    return null;
  }
  final text = keys[contents.uid];
  final key = text == null ? null : fromBase64(text);
  if (key == null || key.length != 32 || contents.exp < now) {
    return null;
  }
  final dot = grant.indexOf('.');
  final body = fromBase64Url(grant.substring(0, dot));
  final signature = fromBase64Url(grant.substring(dot + 1));
  if (body == null || signature == null) {
    return null;
  }
  return await ed25519Verify(key, body, signature) ? contents : null;
}

/// The 32 bytes of a handshake's `peers.key`; `null` when it is not one.
Uint8List? grantKey(HandshakePeers peers) {
  final key = fromBase64(peers.key);
  return key != null && key.length == 32 ? key : null;
}

/// The bytes of an IP address's text (4 or 16), or `null` when [host] is not
/// one. An IPv6 address may be in brackets and carry a `%zone`.
List<int>? ipBytes(String host) {
  var h = host;
  if (h.startsWith('[')) {
    h = h.substring(1);
  }
  if (h.endsWith(']')) {
    h = h.substring(0, h.length - 1);
  }
  final zone = h.indexOf('%');
  if (zone >= 0) {
    h = h.substring(0, zone);
  }
  try {
    return h.contains(':') ? Uri.parseIPv6Address(h) : Uri.parseIPv4Address(h);
  } on FormatException {
    return null;
  }
}

bool _privateV4(List<int> a) =>
    a[0] == 10 ||
    (a[0] == 172 && a[1] >= 16 && a[1] <= 31) ||
    (a[0] == 192 && a[1] == 168);

bool _mappedV4(List<int> a) {
  for (var i = 0; i < 10; i++) {
    if (a[i] != 0) {
      return false;
    }
  }
  return a[10] == 0xff && a[11] == 0xff;
}

/// Whether [host] (an address, IPv6 in brackets or not) is of a private
/// network: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` or
/// `fe80::/10` (SPEC.md § 19.2). A name is not: what it resolves to is not
/// known here. Nor is an address of a link between two devices (§ 19.8,
/// [isLinkAddress]), where plain HTTP is never spoken.
bool isPrivateAddress(String host) {
  final bytes = ipBytes(host);
  if (bytes == null) {
    return false;
  }
  if (bytes.length == 4) {
    return _privateV4(bytes);
  }
  if (_mappedV4(bytes)) {
    return _privateV4(bytes.sublist(12));
  }
  return (bytes[0] & 0xfe) == 0xfc ||
      (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80);
}

/// Whether plain HTTP may go to [host]: a private network's (SPEC.md § 19.2),
/// or loopback (§ 2, for testing).
bool plainHttpToPeer(String host) => isPrivateAddress(host) || isLoopback(host);

/// Where a peer's address stands ([peerAddress]).
enum PeerAddress {
  /// Loopback, which § 2 opens to plain HTTP for testing.
  loopback,

  /// A private network of SPEC.md § 19.2.
  private,

  /// A link between two devices (SPEC.md § 19.8, `169.254.0.0/16`): one of a
  /// device's networks, where a peer speaks HTTPS alone.
  link,

  /// Any other address.
  elsewhere,
}

/// Where a peer's address stands (SPEC.md § 19.2, § 19.8); `null` for what is
/// no address: a name, which a resolver could point anywhere. Test vectors:
/// `vectors/peer-links.json`.
PeerAddress? peerAddress(String host) {
  var bytes = ipBytes(host);
  if (bytes == null) {
    return null;
  }
  // A socket bound to `::` shows an IPv4 client as `::ffff:a.b.c.d`
  if (bytes.length == 16 && _mappedV4(bytes)) {
    bytes = bytes.sublist(12);
  }
  final loopback = bytes.length == 4
      ? bytes[0] == 127
      : bytes[15] == 1 && bytes.take(15).every((b) => b == 0);
  if (loopback) {
    return PeerAddress.loopback;
  }
  if (isPrivateAddress(host)) {
    return PeerAddress.private;
  }
  return bytes.length == 4 && bytes[0] == 169 && bytes[1] == 254
      ? PeerAddress.link
      : PeerAddress.elsewhere;
}

/// Whether [host] is an address of a link between two devices (SPEC.md
/// § 19.8, `169.254.0.0/16`): HTTPS alone.
bool isLinkAddress(String host) => peerAddress(host) == PeerAddress.link;

/// What a client does of a peer before § 19.6's states ([peerOverLink]).
enum PeerOverLink {
  /// Refused, with no question to the user and no pin used or kept.
  refuse,

  /// § 19.6 and § 27.5 as they are.
  states,
}

/// What a client does of a peer at [address] before § 19.6's states (SPEC.md
/// § 19.8): [PeerOverLink.refuse] one that answers plain HTTP on a link
/// between two devices (L-19.8-2), [PeerOverLink.states] otherwise.
PeerOverLink peerOverLink(String address, {required bool tls}) =>
    isLinkAddress(address) && !tls ? PeerOverLink.refuse : PeerOverLink.states;

/// Whether a peer at [address] is one of this device's networks to a client:
/// a private network (or loopback), or, when its user opened or joined a link
/// between two devices ([link], off unless the app says so: L-19.8-3), an
/// address of that link over HTTPS (L-19.8-1, L-19.8-2).
bool nearPeer(String address, {required bool tls, bool link = false}) =>
    plainHttpToPeer(address) || (link && tls && isLinkAddress(address));

/// Whether a client may read a mirror at [address] (SPEC.md § 19.2,
/// L-19.2-1): absolute, `https`, or `http` at an address of a private network
/// (or loopback, as § 2 allows for testing); no credentials, no fragment.
bool mirrorAllowed(String address) {
  if (address.length > _mirrorUrl) {
    return false;
  }
  for (final c in address.codeUnits) {
    if (c <= 0x20 || c == 0x7f || c == 0x5c || c == 0x23) {
      return false;
    }
  }
  final sep = address.indexOf('://');
  if (sep < 0) {
    return false;
  }
  final scheme = address.substring(0, sep).toLowerCase();
  final rest = address.substring(sep + 3);
  final end = rest.indexOf(RegExp(r'[/?]'));
  final authority = end < 0 ? rest : rest.substring(0, end);
  if (authority.isEmpty || authority.contains('@')) {
    return false;
  }
  final Uri parsed;
  try {
    parsed = Uri.parse(address);
  } on FormatException {
    return false;
  }
  if (parsed.userInfo.isNotEmpty || parsed.host.isEmpty) {
    return false;
  }
  return switch (scheme) {
    'https' => true,
    'http' => plainHttpToPeer(parsed.host),
    _ => false,
  };
}

/// The mirrors of a file a client may read, at most 8 (SPEC.md § 19.2); the
/// others are passed by.
List<String> usableMirrors(List<Mirror> mirrors) => [
  for (final m in mirrors.take(mirrorsLimit))
    if (mirrorAllowed(m.url)) m.url,
];

/// A peer found on the network (SPEC.md § 19.5): where it serves, and whose
/// grants it takes.
final class Peer {
  /// Its address, as text (an IPv4 or an IPv6 address, without brackets).
  final String address;

  /// Its port.
  final int port;

  /// Its `base` path.
  final String base;

  /// Whether it speaks HTTPS (with a certificate of its own that nobody
  /// pins, § 19.4).
  final bool tls;

  /// Its own `uid` (SPEC.md § 19.5, L-19.5-4 to L-19.5-6): the one its reply
  /// gives or the `uid=` of its DNS-SD record, never the instance name, its
  /// [name] or its address. `null` when the peer cannot be identified (an
  /// older peer, a `uid` that is not a UUID, or two that disagree): it has no
  /// pin, and only "trust once" or "refuse" (L-19.6-10).
  final String? uid;

  /// Its `name`, bounded and on one line.
  final String name;

  /// The downloads it serves at once, 1 to 8.
  final int slots;

  /// The `uid`s of the servers whose grants it takes.
  final List<String> servers;

  /// `<scheme>://<address>:<port><base>`: where its route is.
  final String url;

  /// The fingerprint of its certificate that it announces (SPEC.md § 19.5):
  /// the SHA-256 of the `SubjectPublicKeyInfo`, 64 lower-case hex digits.
  /// `null` when it speaks plain HTTP or announces none (an older peer).
  final String? spki;

  /// A peer.
  const Peer({
    required this.address,
    required this.port,
    required this.base,
    required this.tls,
    required this.name,
    required this.slots,
    required this.servers,
    required this.url,
    this.uid,
    this.spki,
  });

  @override
  String toString() => 'Peer($name, $url)';
}

/// An address as the host of a URL; an IPv6 link-local address keeps its zone
/// (the interface it is reached on, `eth0`), written `%25eth0` (RFC 6874). A
/// zone on any other address is dropped, and a character outside the
/// unreserved ones of a zone is percent-encoded.
String scopedHost(String address, [String? zone]) {
  final bytes = ipBytes(address);
  if (bytes == null || bytes.length == 4) {
    return address;
  }
  final text = address.replaceAll(RegExp(r'^\[|\]$'), '').split('%').first;
  final linkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
  if (zone == null || zone.isEmpty || !linkLocal) {
    return '[$text]';
  }
  final out = StringBuffer('[$text%25');
  for (final byte in utf8.encode(zone).take(64)) {
    final unreserved =
        (byte >= 0x30 && byte <= 0x39) ||
        (byte >= 0x41 && byte <= 0x5a) ||
        (byte >= 0x61 && byte <= 0x7a) ||
        byte == 0x2d ||
        byte == 0x2e ||
        byte == 0x5f ||
        byte == 0x7e;
    if (unreserved) {
      out.writeCharCode(byte);
    } else {
      out.write('%${byte.toRadixString(16).toUpperCase().padLeft(2, '0')}');
    }
  }
  out.write(']');
  return out.toString();
}

/// A peer's base URL: plain HTTP only at an address of a private network or
/// loopback (L-19.4-6).
///
/// Throws an [InsecureTransportException] for plain HTTP to another address.
String peerUrl(String address, int port, String base, bool tls) =>
    peerUrlZone(address, null, port, base, tls);

/// [peerUrl] for an IPv6 link-local address with its [zone] (`eth0`): the URL
/// carries it as `%25eth0` (RFC 6874).
///
/// Throws an [InsecureTransportException] for plain HTTP to another address.
String peerUrlZone(
  String address,
  String? zone,
  int port,
  String base,
  bool tls,
) {
  if (!tls && !plainHttpToPeer(address)) {
    throw InsecureTransportException(
      '$address: a grant goes over plain HTTP only to a private network '
      '(SPEC.md § 19.4)',
    );
  }
  final scheme = tls ? 'https' : 'http';
  return '$scheme://${scopedHost(address, zone)}:$port'
      '${base.replaceFirst(RegExp(r'/+$'), '')}';
}

/// The address of a file on a peer: `<peer base>/v1/blobs/sha256/<hex>`. The
/// peer's own address is checked again: a grant never goes to an address
/// outside a private network, `https` or not (L-19.4-6, § 19.5). [link]: the
/// user opened or joined a link between two devices (§ 19.8), whose addresses
/// are then a peer's too, over HTTPS alone (L-19.8-2, L-19.8-3).
///
/// Throws a [DocumentException] for a [sha256] that is not 64 lower-case hex
/// digits or an address that is not a peer's; an
/// [InsecureTransportException] for an address that is not of a private
/// network, nor of a link that was opened.
String blobUrl(String peer, String sha256, {bool link = false}) {
  if (!lowerHex(sha256)) {
    throw const DocumentException('64 lower-case hex digits', 'sha256');
  }
  final Uri parsed;
  try {
    parsed = Uri.parse(peer);
  } on FormatException {
    throw const DocumentException("not a peer's address", 'peer');
  }
  if (!parsed.hasAuthority ||
      parsed.host.isEmpty ||
      parsed.userInfo.isNotEmpty ||
      parsed.hasQuery ||
      parsed.hasFragment) {
    throw const DocumentException("not a peer's address", 'peer');
  }
  if (parsed.scheme != 'https' && parsed.scheme != 'http') {
    throw const DocumentException("not a peer's address", 'peer');
  }
  // A peer is on the LAN (SPEC.md § 19.5): the grant goes to no name and no
  // public address, `tls=1` or not; to a link between two devices only once
  // its user opened one, and never in the clear (L-19.8-2, L-19.8-3).
  if (!nearPeer(parsed.host, tls: parsed.scheme == 'https', link: link)) {
    throw InsecureTransportException(
      '${parsed.host}: a grant goes only to an address of a private network '
      '(SPEC.md § 19.5)',
    );
  }
  return '${peer.replaceFirst(RegExp(r'/+$'), '')}/v1/blobs/sha256/$sha256';
}

/// What a client keeps of a peer (SPEC.md § 19.6): `tls` with the fingerprint
/// of its certificate, or `plain`.
final class PeerPin {
  /// Whether the peer was pinned as one that speaks HTTPS.
  final bool tls;

  /// The fingerprint (64 lower-case hex digits) of a `tls` pin, else `null`.
  final String? spki;

  const PeerPin._(this.tls, this.spki);

  /// A peer that speaks plain HTTP.
  const PeerPin.plain() : this._(false, null);

  /// A peer whose certificate has the fingerprint [spki].
  ///
  /// Throws a [DocumentException] for a fingerprint that is not 64 hex digits.
  factory PeerPin.tls(String spki) {
    final lower = spki.toLowerCase();
    if (!lowerHex(lower)) {
      throw const DocumentException('64 hex digits', 'spki');
    }
    return PeerPin._(true, lower);
  }

  @override
  bool operator ==(Object other) =>
      other is PeerPin && other.tls == tls && other.spki == spki;

  @override
  int get hashCode => Object.hash(tls, spki);

  @override
  String toString() => tls ? 'PeerPin(tls, $spki)' : 'PeerPin(plain)';
}

/// The state a peer's connection is in (SPEC.md § 19.6).
enum PeerState {
  /// A pin exists and matches.
  known,

  /// No pin (or a plain one); it speaks HTTPS and shows the certificate it
  /// announces: pinned, and used.
  firstSight,

  /// No pin (or a plain one); it speaks HTTPS and shows no fingerprint, or a
  /// certificate other than the one it announces.
  unpinnable,

  /// A `tls` pin exists and the certificate, or the announcement, is another.
  changed,

  /// A `tls` pin exists and the peer now answers plain HTTP.
  downgraded,

  /// No pin, and the peer speaks plain HTTP.
  unprotected,
}

/// What a user chooses when a peer's state asks (SPEC.md § 19.6, L-19.6-4).
enum PeerChoice {
  /// This transfer only; nothing is kept.
  trustOnce,

  /// Keep what the peer shows now, in place of any former pin.
  pin,

  /// The file comes from its server or another source. The default.
  refuse,
}

/// The choices a state that asks offers, the default last.
const List<PeerChoice> peerChoices = <PeerChoice>[
  PeerChoice.trustOnce,
  PeerChoice.pin,
  PeerChoice.refuse,
];

/// The choices for a peer with no `uid`, which has no pin to keep
/// (L-19.6-10).
const List<PeerChoice> peerChoicesUnidentified = <PeerChoice>[
  PeerChoice.trustOnce,
  PeerChoice.refuse,
];

/// The `uid` of a peer found by DNS-SD (SPEC.md § 19.5, L-19.5-5,
/// L-19.5-6): the TXT key `uid` ([txt]), or when the record has none the `uid`
/// of a reply from the peer's address ([reply], when the client asked it);
/// `null` when the peer cannot be identified: a record whose `uid` is not a
/// UUID in lower case, a record and a reply that disagree, or no `uid` at all.
/// The instance name is a label, and is no argument here. Test vectors:
/// `vectors/peer-pinning.json`, `identity`.
String? peerIdentity(String? txt, [String? reply]) {
  bool uuid(String s) => isUuid(s) && s == s.toLowerCase();
  if (txt == null) {
    return reply != null && uuid(reply) ? reply : null;
  }
  if (!uuid(txt)) {
    return null;
  }
  return reply == null || reply == txt ? txt : null;
}

/// The default choice, taken when there is no one to ask (L-19.6-5).
const PeerChoice peerDefaultChoice = PeerChoice.refuse;

/// What [assessPeer] found.
final class PeerAssessment {
  /// The state.
  final PeerState state;

  /// Whether the user must choose before a grant is sent.
  final bool asks;

  /// In words, what is wrong (L-19.6-3); empty when nothing asks.
  final String reason;

  /// Whether the peer has a `uid`; one without has no pin to keep, and is
  /// offered two choices (L-19.6-10).
  final bool identified;

  const PeerAssessment._(
    this.state,
    this.asks,
    this.reason, [
    this.identified = true,
  ]);

  /// The choices to offer: none when nothing asks.
  List<PeerChoice> get choices => !asks
      ? const <PeerChoice>[]
      : identified
      ? peerChoices
      : peerChoicesUnidentified;

  /// The default choice: `null` when nothing asks.
  PeerChoice? get defaultChoice => asks ? peerDefaultChoice : null;

  @override
  String toString() => 'PeerAssessment($state)';
}

String _short(String? spki) =>
    (spki == null ? null : shortFingerprint(spki)) ?? 'none';

/// The state of a peer's connection (SPEC.md § 19.6).
///
/// [pin] is what the client keeps for this peer's `uid` (`null` for none),
/// [tls] whether the peer answers HTTPS, [announced] the `spki` of its reply
/// (`null` for none) and [presented] the fingerprint of the certificate of the
/// connection that will be used, computed by the client (`null` over plain
/// HTTP).
///
/// A peer with no `uid` ([identified] `false`, SPEC.md § 19.5) has no pin,
/// whatever [pin] says: it is unpinnable (HTTPS) or unprotected (plain HTTP),
/// and its choices are "trust once" and "refuse" (L-19.6-10).
PeerAssessment assessPeer({
  required PeerPin? pin,
  required bool tls,
  required String? announced,
  required String? presented,
  bool identified = true,
}) {
  final a = announced?.toLowerCase();
  final p = presented?.toLowerCase();
  if (!identified) {
    return PeerAssessment._(
      tls ? PeerState.unpinnable : PeerState.unprotected,
      true,
      tls
          ? 'This peer gives no identity of its own, so its certificate '
                '(${_short(p)}) cannot be pinned to it.'
          : 'This peer does not encrypt: the grant and the file would cross '
                'the network in the clear, to anyone who listens.',
      false,
    );
  }
  if (!tls) {
    if (pin == null) {
      return const PeerAssessment._(
        PeerState.unprotected,
        true,
        'This peer does not encrypt: the grant and the file would cross the '
        'network in the clear, to anyone who listens.',
      );
    }
    if (pin.tls) {
      return PeerAssessment._(
        PeerState.downgraded,
        true,
        'This peer used to encrypt (certificate ${_short(pin.spki)}) and now '
        'answers plain HTTP: the grant and the file would cross the network '
        'in the clear.',
      );
    }
    return const PeerAssessment._(PeerState.known, false, '');
  }
  if (p == null) {
    return const PeerAssessment._(
      PeerState.unpinnable,
      true,
      'This peer shows no certificate that could be read.',
    );
  }
  if (pin != null && pin.tls) {
    if (p == pin.spki && (a == null || a == pin.spki)) {
      return const PeerAssessment._(PeerState.known, false, '');
    }
    return PeerAssessment._(
      PeerState.changed,
      true,
      'This peer\'s certificate changed since it was last used: it was '
      '${_short(pin.spki)}, it shows ${_short(p)}'
      '${a == null ? '' : ' and announces ${_short(a)}'}. '
      'A renewed key looks the same as an impostor.',
    );
  }
  if (a != null && a == p) {
    return const PeerAssessment._(PeerState.firstSight, false, '');
  }
  return PeerAssessment._(
    PeerState.unpinnable,
    true,
    a == null
        ? 'This peer announces no certificate fingerprint (an older peer), so '
              'the certificate it shows (${_short(p)}) cannot be checked.'
        : 'The certificate this peer shows (${_short(p)}) is not the one it '
              'announces (${_short(a)}).',
  );
}

/// Where a client keeps its peer pins, per console profile (SPEC.md § 19.6):
/// by the peer's `uid`, never by its address (L-19.6-6).
abstract interface class PeerPins {
  /// The pin of the peer [uid], or `null`.
  PeerPin? read(String uid);

  /// Keeps [pin] for [uid], in place of any former one.
  void write(String uid, PeerPin pin);

  /// Forgets the pin of [uid] (L-19.6-7).
  void forget(String uid);
}

/// Pins kept in memory.
final class MemoryPeerPins implements PeerPins {
  final Map<String, PeerPin> _pins = <String, PeerPin>{};

  @override
  PeerPin? read(String uid) => _pins[uid];

  @override
  void write(String uid, PeerPin pin) => _pins[uid] = pin;

  @override
  void forget(String uid) => _pins.remove(uid);

  /// The pins, for a list of peers the user sees (L-19.6-7).
  Map<String, PeerPin> get all => Map<String, PeerPin>.unmodifiable(_pins);
}

/// What a client shows its user when a peer's state asks.
final class PeerQuestion {
  /// The peer.
  final Peer peer;

  /// What was found, with the words to say.
  final PeerAssessment assessment;

  /// The fingerprint the connection presents (`null` over plain HTTP).
  final String? presented;

  /// A question about [peer].
  const PeerQuestion(this.peer, this.assessment, this.presented);
}

/// How a client trusts peers (SPEC.md § 19.6): its [pins] and whom to [ask].
///
/// With no [ask] (a transfer in the background) a state that asks is refused
/// (L-19.6-5): the client never chooses for its user.
final class PeerTrust {
  /// The pins kept; `null` keeps none (a first sight is used, not remembered).
  final PeerPins? pins;

  /// Asks the user. It gives the choice; a [PeerChoice.refuse] is the default.
  final Future<PeerChoice> Function(PeerQuestion question)? ask;

  /// How a client trusts peers.
  const PeerTrust({this.pins, this.ask});
}

/// A transport that reaches peers over HTTPS with certificates of their own,
/// and shows what a peer presents before anything is sent (SPEC.md § 19.6).
abstract interface class PeerTransport implements Transport {
  /// The fingerprint of the certificate the peer at [url] presents, after the
  /// TLS handshake and nothing more.
  ///
  /// Throws a [TransportException] when it cannot be read.
  Future<String> presentedKey(String url);

  /// Lets requests to [url] go only over a connection whose certificate has
  /// the fingerprint [spki] (the one the user was shown), and so none other.
  void allowKey(String url, String spki);
}
