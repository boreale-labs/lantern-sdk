// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Ed25519 (RFC 8032) in pure Dart, the same code on the VM and on the web, with
/// the strict checks of SPEC.md § 8.4.
///
/// - A public key is accepted in its canonical encoding only, on the curve and
///   not of small order. The keys used last stay decoded
///   ([Ed25519PublicKey.of]).
/// - A signature verifies when the encoding of `S B - h A` is its `R`, byte for
///   byte (without the cofactor): an `R` that is not canonical never does. An
///   `R` of small order and an `S` not below the order are refused first.
///
/// **Where it comes from.** It is not a port of one reviewed library. The
/// methods are published ones: the point formulas and the square root of RFC
/// 8032 § 5.1 (Hisil, Wong, Carter and Dawson, 2008), the fixed-base
/// multiplication by signed digits of 4 bits of "High-speed high-security
/// signatures" (Bernstein, Duif, Lange, Schwabe and Yang, 2011), and the
/// reduction modulo L of TweetNaCl (public domain). The field's arithmetic
/// (`field25519.dart`) is this library's own.
///
/// **What it says of timing.** The code that touches a secret (the scalar and
/// the nonce, in [Ed25519SecretKey]) takes no branch and no table index from
/// it: a table's row is read whole. This is best effort, not constant time:
/// Dart promises nothing of the time an integer operation takes, on any
/// platform, least of all compiled to JavaScript, where integers are doubles. Nor
/// can Dart wipe a secret from memory. Someone who can time many signatures
/// very finely on the same device is not kept out by this code.
library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'bytes.dart';
import 'field25519.dart';

// --- The points of the curve -x^2 + y^2 = 1 + d x^2 y^2 ---

/// d, 2 d and the square root of -1.
final Fe _d = feFromBytes(const [
  0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, //
  0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
  0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c,
  0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
]);
final Fe _d2 = _twice(_d);
final Fe _rootOfMinusOne = feFromBytes(const [
  0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, //
  0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
  0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b,
  0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
]);

Fe _twice(Fe a) {
  final out = feNew();
  feMul(out, a, feSmall(2));
  return out;
}

/// The base point: y = 4/5, x even.
final _Point _base = _Point.decode(
  Uint8List(32)
    ..fillRange(0, 32, 0x66)
    ..[0] = 0x58,
)!;

/// A point in extended coordinates: x = X/Z, y = Y/Z, x y = T/Z. The four are
/// reduced.
final class _Point {
  final Fe x;
  final Fe y;
  final Fe z;
  final Fe t;

  _Point(this.x, this.y, this.z, this.t);

  /// The neutral point.
  _Point.zero() : this(feNew(), feSmall(1), feSmall(1), feNew());

  _Point.copy(_Point p)
    : this(
        Fe.fromList(p.x),
        Fe.fromList(p.y),
        Fe.fromList(p.z),
        Fe.fromList(p.t),
      );

  /// The point of a 32-byte encoding, or `null` when it is not the canonical
  /// one of a point of the curve.
  static _Point? decode(List<int> bytes) {
    final y = feFromBytes(bytes);
    // Canonical: y is below p
    final again = feToBytes(y);
    var diff = again[31] ^ (bytes[31] & 0x7f);
    for (var i = 0; i < 31; i++) {
      diff |= again[i] ^ bytes[i];
    }
    if (diff != 0) {
      return null;
    }
    // x^2 = u / v, u = y^2 - 1, v = d y^2 + 1
    final one = feSmall(1);
    final u = feNew();
    final v = feNew();
    final yy = feNew();
    feSquare(yy, y);
    feSub(u, yy, one);
    feMul(v, yy, _d);
    feAdd(v, v, one);
    feMul(v, v, one); // reduced again
    feMul(u, u, one);
    // x = u v^3 (u v^7)^((p - 5) / 8)
    final v3 = feNew();
    final x = feNew();
    feSquare(v3, v);
    feMul(v3, v3, v);
    feSquare(x, v3);
    feMul(x, x, v);
    feMul(x, x, u);
    fePowP58(x, x);
    feMul(x, x, v3);
    feMul(x, x, u);
    // v x^2 is u, or -u and x lacks a root of -1, or u / v is no square
    final check = feNew();
    feSquare(check, x);
    feMul(check, check, v);
    if (!feEqual(check, u)) {
      feAdd(check, check, u);
      feMul(check, check, one);
      if (!feEqual(check, feNew())) {
        return null;
      }
      feMul(x, x, _rootOfMinusOne);
    }
    final sign = bytes[31] >> 7;
    final canonical = feToBytes(x);
    if (canonical[0] & 1 != sign) {
      if (canonical.every((b) => b == 0)) {
        return null; // -0 is not an encoding
      }
      feSub(x, feNew(), x);
      feMul(x, x, one);
    }
    final t = feNew();
    feMul(t, x, y);
    return _Point(x, y, feSmall(1), t);
  }

  /// The 32-byte encoding.
  Uint8List encode() {
    final inverse = feNew();
    final px = feNew();
    final py = feNew();
    feInvert(inverse, z);
    feMul(px, x, inverse);
    feMul(py, y, inverse);
    final out = feToBytes(py);
    out[31] |= (feToBytes(px)[0] & 1) << 7;
    return out;
  }
}

/// A point ready to be added: Y + X, Y - X, 2 Z and 2 d T.
final class _Addend {
  final Fe plus = feNew();
  final Fe minus = feNew();
  final Fe z2 = feNew();
  final Fe t2d = feNew();

  _Addend(_Point p) {
    feAdd(plus, p.y, p.x);
    feSub(minus, p.y, p.x);
    feAdd(z2, p.z, p.z);
    feMul(t2d, p.t, _d2);
  }
}

/// The operations on points, and their temporaries.
final class _Curve {
  final Fe _a = feNew();
  final Fe _b = feNew();
  final Fe _c = feNew();
  final Fe _e = feNew();
  final Fe _f = feNew();
  final Fe _g = feNew();
  final Fe _h = feNew();

  /// `p = 2 p`. T, which only an addition reads, is computed when [withT].
  void double(_Point p, {bool withT = true}) {
    feSquare(_a, p.x);
    feSquare(_b, p.y);
    feSquare(_c, p.z);
    feAdd(_c, _c, _c);
    feAdd(_e, p.x, p.y);
    feSquare(_e, _e);
    feAdd(_h, _a, _b);
    feSub(_e, _h, _e);
    feSub(_g, _a, _b);
    feAdd(_f, _c, _g);
    _finish(p, _f, _g, withT);
  }

  /// `p = p + q`, or `p - q` when [negate].
  void add(_Point p, _Addend q, {bool negate = false, bool withT = true}) {
    feSub(_a, p.y, p.x);
    feAdd(_b, p.y, p.x);
    feMul(_a, _a, negate ? q.plus : q.minus);
    feMul(_b, _b, negate ? q.minus : q.plus);
    feMul(_c, p.t, q.t2d);
    feMul(_h, p.z, q.z2);
    feSub(_e, _b, _a);
    feSub(_f, _h, _c);
    feAdd(_g, _h, _c);
    feAdd(_h, _b, _a);
    if (negate) {
      _finish(p, _g, _f, withT);
    } else {
      _finish(p, _f, _g, withT);
    }
  }

  void _finish(_Point p, Fe f, Fe g, bool withT) {
    feMul(p.x, _e, f);
    feMul(p.y, g, _h);
    feMul(p.z, f, g);
    if (withT) {
      feMul(p.t, _e, _h);
    }
  }
}

// --- The scalars, modulo the order L of the base point ---

/// L, little-endian.
final Uint8List _order = Uint8List.fromList(const [
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, //
  0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
]);

/// Whether [scalar] (32 bytes, little-endian) is below L.
bool _belowOrder(Uint8List scalar) {
  for (var i = 31; i >= 0; i--) {
    if (scalar[i] != _order[i]) {
      return scalar[i] < _order[i];
    }
  }
  return false;
}

/// `x / 256`, rounded down, for `|x| < 2^40`: the web's `>>` is of 32 bits.
int _floor256(int x) => (x + 0x10000000000) ~/ 256 - 0x100000000;

/// The number of 64 digits in base 256 modulo L, as 32 bytes; [x] is used up.
/// The digits may be above 255 (up to 2^21). No branch depends on them.
Uint8List reduceScalar(List<int> x) {
  for (var i = 63; i >= 32; i--) {
    var carry = 0;
    var j = i - 32;
    final top = x[i];
    for (; j < i - 12; j++) {
      final v = x[j] + carry - 16 * top * _order[j - (i - 32)];
      carry = _floor256(v + 128);
      x[j] = v - carry * 256;
    }
    x[j] += carry;
    x[i] = 0;
  }
  var carry = 0;
  final high = _floor256(x[31] * 16);
  for (var j = 0; j < 32; j++) {
    final v = x[j] + carry - high * _order[j];
    carry = _floor256(v);
    x[j] = v - carry * 256;
  }
  for (var j = 0; j < 32; j++) {
    x[j] -= carry * _order[j];
  }
  final out = Uint8List(32);
  for (var i = 0; i < 32; i++) {
    final c = _floor256(x[i]);
    if (i < 31) {
      x[i + 1] += c;
    }
    out[i] = x[i] - c * 256;
  }
  return out;
}

/// The SHA-512 of [parts], modulo L.
Uint8List _hashScalar(List<List<int>> parts) =>
    reduceScalar(List<int>.of(_sha512(parts)));

/// `(a b + c) mod L`.
Uint8List _multiplyAdd(Uint8List a, Uint8List b, Uint8List c) {
  final x = List<int>.filled(64, 0);
  for (var i = 0; i < 32; i++) {
    x[i] = c[i];
  }
  for (var i = 0; i < 32; i++) {
    for (var j = 0; j < 32; j++) {
      x[i + j] += a[i] * b[j];
    }
  }
  return reduceScalar(x);
}

List<int> _sha512(List<List<int>> parts) {
  final joined = BytesBuilder(copy: false);
  parts.forEach(joined.add);
  return crypto.sha512.convert(joined.takeBytes()).bytes;
}

// --- Multiplying the base point by a secret ---

/// `j 256^i B` for i below 32 and j from 1 to 8, each as y + x, y - x and
/// 2 d x y (Z is 1), 13 limbs apiece.
final Uint32List _baseTable = _makeBaseTable();

const int _entry = 3 * 13;

Uint32List _makeBaseTable() {
  final curve = _Curve();
  final points = <_Point>[];
  final step = _Point.copy(_base);
  for (var i = 0; i < 32; i++) {
    final addend = _Addend(step);
    final p = _Point.copy(step);
    for (var j = 0; j < 8; j++) {
      points.add(_Point.copy(p));
      curve.add(p, addend);
    }
    for (var k = 0; k < 8; k++) {
      curve.double(step);
    }
  }
  // Every Z inverted with one inversion (Montgomery)
  final products = <Fe>[];
  var product = feSmall(1);
  for (final p in points) {
    products.add(product);
    final next = feNew();
    feMul(next, product, p.z);
    product = next;
  }
  final inverse = feNew();
  feInvert(inverse, product);
  final out = Uint32List(points.length * _entry);
  final z = feNew();
  final x = feNew();
  final y = feNew();
  final part = feNew();
  final one = feSmall(1);
  for (var i = points.length - 1; i >= 0; i--) {
    final p = points[i];
    feMul(z, inverse, products[i]);
    feMul(inverse, inverse, p.z);
    feMul(x, p.x, z);
    feMul(y, p.y, z);
    feAdd(part, y, x);
    feMul(part, part, one);
    out.setAll(i * _entry, part);
    feSub(part, y, x);
    feMul(part, part, one);
    out.setAll(i * _entry + 13, part);
    feMul(part, x, y);
    feMul(part, part, _d2);
    out.setAll(i * _entry + 26, part);
  }
  return out;
}

/// `scalar B`, for a secret [scalar] below 2^255: signed digits of 4 bits,
/// each looked up by reading the eight entries of its row.
_Point _timesBase(Uint8List scalar) {
  final size = Uint8List(64);
  final sign = Uint8List(64);
  var carry = 0;
  for (var i = 0; i < 63; i++) {
    final v = ((scalar[i >> 1] >> (4 * (i & 1))) & 15) + carry;
    carry = (v + 8) >> 4;
    // v from 0 to 8, or v - 16
    size[i] = v * (1 - carry) + (16 - v) * carry;
    sign[i] = carry;
  }
  size[63] = (scalar[31] >> 4) + carry;
  final curve = _Curve();
  final p = _Point.zero();
  final found = _Addend(_Point.zero());
  feCopy(found.z2, feSmall(2));
  for (var i = 1; i < 64; i += 2) {
    _select(found, i >> 1, size[i], sign[i]);
    curve.add(p, found);
  }
  for (var k = 0; k < 4; k++) {
    curve.double(p, withT: k == 3);
  }
  for (var i = 0; i < 64; i += 2) {
    _select(found, i >> 1, size[i], sign[i]);
    curve.add(p, found, withT: i < 62);
  }
  return p;
}

/// The encoding of `scalar B`, for a secret [scalar] below 2^255.
Uint8List encodeBaseMultiple(Uint8List scalar) => _timesBase(scalar).encode();

/// `out = size 256^row B`, or its opposite when [sign] is 1.
void _select(_Addend out, int row, int size, int sign) {
  final table = _baseTable;
  final at = row * 8 * _entry;
  // 1 for the entry wanted, 0 for the others; the neutral point for 0
  final none = 1 - ((size + 15) >> 4);
  for (var k = 0; k < 13; k++) {
    var plus = 0;
    var minus = 0;
    var t2d = 0;
    for (var j = 0; j < 8; j++) {
      final hit = 1 - (((size ^ (j + 1)) + 15) >> 4);
      final e = at + j * _entry + k;
      plus += hit * table[e];
      minus += hit * table[e + 13];
      t2d += hit * table[e + 26];
    }
    if (k == 0) {
      plus += none;
      minus += none;
    }
    out.plus[k] = plus * (1 - sign) + minus * sign;
    out.minus[k] = minus * (1 - sign) + plus * sign;
    // The opposite: 128 p less it
    final opposite = (k == 0 ? 0x3ff680 : 0x3ffffc) - t2d;
    out.t2d[k] = t2d * (1 - sign) + opposite * sign;
  }
}

// --- Verifying ---

/// `P, 3 P, 5 P…`, [count] of them.
List<_Addend> _oddMultiples(_Point p, int count) {
  final curve = _Curve();
  final twice = _Point.copy(p);
  curve.double(twice);
  final step = _Addend(twice);
  final at = _Point.copy(p);
  final out = [_Addend(at)];
  while (out.length < count) {
    curve.add(at, step);
    out.add(_Addend(at));
  }
  return out;
}

/// The digits of a public [scalar] below 2^255, in the non-adjacent form of
/// [width] bits: each is 0 or odd, below 2^(width - 1) in size.
Int8List _digits(Uint8List scalar, int width) {
  final out = Int8List(256);
  final bits = Uint8List(256 + 8);
  for (var i = 0; i < 256; i++) {
    bits[i] = (scalar[i >> 3] >> (i & 7)) & 1;
  }
  var carry = 0;
  var i = 0;
  while (i < 256) {
    if (bits[i] == carry) {
      i++;
      continue;
    }
    var window = carry;
    for (var k = 0; k < width; k++) {
      window += bits[i + k] << k;
    }
    carry = window >> (width - 1);
    out[i] = window - (carry << width);
    i += width;
  }
  return out;
}

const int _keyWidth = 5;
const int _baseWidth = 8;

final List<_Addend> _baseOdd = _oddMultiples(_base, 1 << (_baseWidth - 2));

/// The encodings of the eight points of small order.
final List<Uint8List> _smallOrder = [
  for (final hex in const [
    '0100000000000000000000000000000000000000000000000000000000000000',
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    '0000000000000000000000000000000000000000000000000000000000000000',
    '0000000000000000000000000000000000000000000000000000000000000080',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  ])
    fromHex(hex)!,
];

bool _same(List<int> a, List<int> b) {
  for (var i = 0; i < 32; i++) {
    if (a[i] != b[i]) {
      return false;
    }
  }
  return true;
}

/// [values] as bytes; `null` when one is not from 0 to 255, rather than another
/// input that would pass for the same.
Uint8List? _bytesOf(List<int> values) {
  if (values is! Uint8List && values.any((v) => v < 0 || v > 255)) {
    return null;
  }
  return Uint8List.fromList(values);
}

/// A public key decoded, with the multiples of it a verification adds.
final class Ed25519PublicKey {
  final Uint8List _bytes;
  final List<_Addend> _odd;

  Ed25519PublicKey._(this._bytes, this._odd);

  /// How many keys stay decoded, about 2 KiB each.
  static const int kept = 1024;

  // The least recently used first
  static final Map<String, Ed25519PublicKey> _keys = {};

  /// The key of [bytes]; `null` when they are not the canonical encoding (32
  /// bytes) of a point of the curve, or when its order is small. The last
  /// [kept] keys used are decoded once.
  static Ed25519PublicKey? of(List<int> bytes) {
    if (bytes.length != 32) {
      return null;
    }
    final copy = _bytesOf(bytes);
    if (copy == null) {
      return null;
    }
    final name = String.fromCharCodes(copy);
    var key = _keys.remove(name);
    if (key == null) {
      if (_smallOrder.any((point) => _same(point, copy))) {
        return null;
      }
      final point = _Point.decode(copy);
      if (point == null) {
        return null;
      }
      key = Ed25519PublicKey._(
        copy,
        _oddMultiples(point, 1 << (_keyWidth - 2)),
      );
      if (_keys.length >= kept) {
        _keys.remove(_keys.keys.first);
      }
    }
    return _keys[name] = key;
  }

  /// Whether [signature] is one of [message] by this key.
  bool verify(List<int> message, List<int> signature) {
    final both = _bytesOf(signature);
    final signed = _bytesOf(message);
    if (both == null || both.length != 64 || signed == null) {
      return false;
    }
    final r = both.sublist(0, 32);
    final s = both.sublist(32);
    if (!_belowOrder(s) || _smallOrder.any((point) => _same(point, r))) {
      return false;
    }
    // S B - h A, both sums at once
    final h = _digits(_hashScalar([r, _bytes, signed]), _keyWidth);
    final b = _digits(s, _baseWidth);
    final curve = _Curve();
    final p = _Point.zero();
    var i = 255;
    while (i >= 0 && h[i] == 0 && b[i] == 0) {
      i--;
    }
    for (; i >= 0; i--) {
      final dh = h[i];
      final db = b[i];
      curve.double(p, withT: dh != 0 || db != 0);
      if (dh != 0) {
        curve.add(p, _odd[dh.abs() >> 1], negate: dh > 0, withT: db != 0);
      }
      if (db != 0) {
        curve.add(p, _baseOdd[db.abs() >> 1], negate: db < 0, withT: false);
      }
    }
    return _same(p.encode(), r);
  }
}

/// A secret key, from its 32-byte seed.
final class Ed25519SecretKey {
  final Uint8List _scalar;
  final Uint8List _prefix;

  final Uint8List _public;

  Ed25519SecretKey._(this._scalar, this._prefix, this._public);

  /// The public key's 32 bytes, a copy: two signatures of one message made with
  /// two values of it would give the secret away.
  Uint8List get publicKey => Uint8List.fromList(_public);

  /// The key of a seed of 32 bytes.
  factory Ed25519SecretKey(List<int> seed) {
    if (seed.length != 32) {
      throw ArgumentError.value(seed.length, 'seed', 'not 32 bytes');
    }
    final hash = _sha512([seed]);
    final scalar = Uint8List.fromList(hash.sublist(0, 32));
    scalar[0] &= 0xf8;
    scalar[31] = scalar[31] & 0x7f | 0x40;
    return Ed25519SecretKey._(
      scalar,
      Uint8List.fromList(hash.sublist(32)),
      encodeBaseMultiple(scalar),
    );
  }

  /// The signature of [message], 64 bytes.
  Uint8List sign(List<int> message) {
    final nonce = _hashScalar([_prefix, message]);
    final r = encodeBaseMultiple(nonce);
    final h = _hashScalar([r, _public, message]);
    return Uint8List(64)
      ..setAll(0, r)
      ..setAll(32, _multiplyAdd(h, _scalar, nonce));
  }
}
