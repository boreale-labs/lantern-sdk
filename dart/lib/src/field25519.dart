// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The field of Ed25519, the integers modulo p = 2^255 - 19, in pure Dart.
///
/// An element is 13 limbs of 20 bits, little-endian, in a [Uint32List]. The
/// size is what lets one code serve the VM and the web, where an integer is
/// exact up to 2^53 only: with limbs below 2^23, a column of a product stays
/// below 13 * 2^46 < 2^50.
///
/// An element is *reduced* when it comes out of [feMul], [feSquare] or
/// [feFromBytes]: its limbs are at most 2^20 + 2^10. The operations that carry
/// nothing ([feAdd], [feSub]) say what they take, so that every operand of a
/// product stays below 2^23.
///
/// Nothing here branches on a value or indexes by one.
library;

import 'dart:typed_data';

/// An element of the field, 13 limbs of 20 bits.
typedef Fe = Uint32List;

const int _limbs = 13;
const int _bits = 20;
const int _mask = 0xfffff;

/// Compiled to JavaScript, where an integer is a double and `>>` works on 32
/// bits only.
const bool _doubles = identical(0, 0.0);

/// `t / 2^20`, rounded down, for a `t` below 2^50. JavaScript's division takes
/// a shorter path when its operand fits in 32 bits, which would tell small
/// digits of a secret from others: 2^51 is added so that none ever does.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _high(int t) =>
    _doubles ? (t + 0x8000000000000) ~/ 0x100000 - 0x80000000 : t >> _bits;

/// Zero, a new one.
Fe feNew() => Uint32List(_limbs);

/// A small integer (below 2^20).
Fe feSmall(int value) => Uint32List(_limbs)..[0] = value;

/// `out = a`.
void feCopy(Fe out, Fe a) {
  for (var i = 0; i < _limbs; i++) {
    out[i] = a[i];
  }
}

/// `out = a + b`, without a carry.
void feAdd(Fe out, Fe a, Fe b) {
  for (var i = 0; i < _limbs; i++) {
    out[i] = a[i] + b[i];
  }
}

/// `out = a - b`, without a carry: a multiple of p (128 p) is added first, so
/// that no limb is negative. [b] is reduced, or the sum of two that are; each
/// limb of [out] is below that of [a] plus 2^22.
void feSub(Fe out, Fe a, Fe b) {
  out[0] = a[0] + 0x3ff680 - b[0];
  for (var i = 1; i < _limbs; i++) {
    out[i] = a[i] + 0x3ffffc - b[i];
  }
}

/// `out = a b`; every limb of the two is below 2^23.
void feMul(Fe out, Fe a, Fe b) {
  final a0 = a[0],
      a1 = a[1],
      a2 = a[2],
      a3 = a[3],
      a4 = a[4],
      a5 = a[5],
      a6 = a[6],
      a7 = a[7],
      a8 = a[8],
      a9 = a[9],
      a10 = a[10],
      a11 = a[11],
      a12 = a[12];
  final b0 = b[0],
      b1 = b[1],
      b2 = b[2],
      b3 = b[3],
      b4 = b[4],
      b5 = b[5],
      b6 = b[6],
      b7 = b[7],
      b8 = b[8],
      b9 = b[9],
      b10 = b[10],
      b11 = b[11],
      b12 = b[12];
  var t = a0 * b0;
  final r0 = t & _mask;
  t = _high(t) + a0 * b1 + a1 * b0;
  final r1 = t & _mask;
  t = _high(t) + a0 * b2 + a1 * b1 + a2 * b0;
  final r2 = t & _mask;
  t = _high(t) + a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
  final r3 = t & _mask;
  t = _high(t) + a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
  final r4 = t & _mask;
  t = _high(t) + a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0;
  final r5 = t & _mask;
  t =
      _high(t) +
      a0 * b6 +
      a1 * b5 +
      a2 * b4 +
      a3 * b3 +
      a4 * b2 +
      a5 * b1 +
      a6 * b0;
  final r6 = t & _mask;
  t =
      _high(t) +
      a0 * b7 +
      a1 * b6 +
      a2 * b5 +
      a3 * b4 +
      a4 * b3 +
      a5 * b2 +
      a6 * b1 +
      a7 * b0;
  final r7 = t & _mask;
  t =
      _high(t) +
      a0 * b8 +
      a1 * b7 +
      a2 * b6 +
      a3 * b5 +
      a4 * b4 +
      a5 * b3 +
      a6 * b2 +
      a7 * b1 +
      a8 * b0;
  final r8 = t & _mask;
  t =
      _high(t) +
      a0 * b9 +
      a1 * b8 +
      a2 * b7 +
      a3 * b6 +
      a4 * b5 +
      a5 * b4 +
      a6 * b3 +
      a7 * b2 +
      a8 * b1 +
      a9 * b0;
  final r9 = t & _mask;
  t =
      _high(t) +
      a0 * b10 +
      a1 * b9 +
      a2 * b8 +
      a3 * b7 +
      a4 * b6 +
      a5 * b5 +
      a6 * b4 +
      a7 * b3 +
      a8 * b2 +
      a9 * b1 +
      a10 * b0;
  final r10 = t & _mask;
  t =
      _high(t) +
      a0 * b11 +
      a1 * b10 +
      a2 * b9 +
      a3 * b8 +
      a4 * b7 +
      a5 * b6 +
      a6 * b5 +
      a7 * b4 +
      a8 * b3 +
      a9 * b2 +
      a10 * b1 +
      a11 * b0;
  final r11 = t & _mask;
  t =
      _high(t) +
      a0 * b12 +
      a1 * b11 +
      a2 * b10 +
      a3 * b9 +
      a4 * b8 +
      a5 * b7 +
      a6 * b6 +
      a7 * b5 +
      a8 * b4 +
      a9 * b3 +
      a10 * b2 +
      a11 * b1 +
      a12 * b0;
  final r12 = t & _mask;
  t =
      _high(t) +
      a1 * b12 +
      a2 * b11 +
      a3 * b10 +
      a4 * b9 +
      a5 * b8 +
      a6 * b7 +
      a7 * b6 +
      a8 * b5 +
      a9 * b4 +
      a10 * b3 +
      a11 * b2 +
      a12 * b1;
  final r13 = t & _mask;
  t =
      _high(t) +
      a2 * b12 +
      a3 * b11 +
      a4 * b10 +
      a5 * b9 +
      a6 * b8 +
      a7 * b7 +
      a8 * b6 +
      a9 * b5 +
      a10 * b4 +
      a11 * b3 +
      a12 * b2;
  final r14 = t & _mask;
  t =
      _high(t) +
      a3 * b12 +
      a4 * b11 +
      a5 * b10 +
      a6 * b9 +
      a7 * b8 +
      a8 * b7 +
      a9 * b6 +
      a10 * b5 +
      a11 * b4 +
      a12 * b3;
  final r15 = t & _mask;
  t =
      _high(t) +
      a4 * b12 +
      a5 * b11 +
      a6 * b10 +
      a7 * b9 +
      a8 * b8 +
      a9 * b7 +
      a10 * b6 +
      a11 * b5 +
      a12 * b4;
  final r16 = t & _mask;
  t =
      _high(t) +
      a5 * b12 +
      a6 * b11 +
      a7 * b10 +
      a8 * b9 +
      a9 * b8 +
      a10 * b7 +
      a11 * b6 +
      a12 * b5;
  final r17 = t & _mask;
  t =
      _high(t) +
      a6 * b12 +
      a7 * b11 +
      a8 * b10 +
      a9 * b9 +
      a10 * b8 +
      a11 * b7 +
      a12 * b6;
  final r18 = t & _mask;
  t =
      _high(t) +
      a7 * b12 +
      a8 * b11 +
      a9 * b10 +
      a10 * b9 +
      a11 * b8 +
      a12 * b7;
  final r19 = t & _mask;
  t = _high(t) + a8 * b12 + a9 * b11 + a10 * b10 + a11 * b9 + a12 * b8;
  final r20 = t & _mask;
  t = _high(t) + a9 * b12 + a10 * b11 + a11 * b10 + a12 * b9;
  final r21 = t & _mask;
  t = _high(t) + a10 * b12 + a11 * b11 + a12 * b10;
  final r22 = t & _mask;
  t = _high(t) + a11 * b12 + a12 * b11;
  final r23 = t & _mask;
  t = _high(t) + a12 * b12;
  final r24 = t & _mask;
  // 2^260 = 608: the high half comes back on the low one
  final r25 = _high(t);
  t = r0 + 608 * r13;
  final s0 = t & _mask;
  t = _high(t) + r1 + 608 * r14;
  final s1 = t & _mask;
  t = _high(t) + r2 + 608 * r15;
  out[2] = t & _mask;
  t = _high(t) + r3 + 608 * r16;
  out[3] = t & _mask;
  t = _high(t) + r4 + 608 * r17;
  out[4] = t & _mask;
  t = _high(t) + r5 + 608 * r18;
  out[5] = t & _mask;
  t = _high(t) + r6 + 608 * r19;
  out[6] = t & _mask;
  t = _high(t) + r7 + 608 * r20;
  out[7] = t & _mask;
  t = _high(t) + r8 + 608 * r21;
  out[8] = t & _mask;
  t = _high(t) + r9 + 608 * r22;
  out[9] = t & _mask;
  t = _high(t) + r10 + 608 * r23;
  out[10] = t & _mask;
  t = _high(t) + r11 + 608 * r24;
  out[11] = t & _mask;
  t = _high(t) + r12 + 608 * r25;
  out[12] = t & _mask;
  t = s0 + 608 * _high(t);
  out[0] = t & _mask;
  out[1] = s1 + _high(t);
}

/// `out = a^2`; every limb of [a] is below 2^23.
void feSquare(Fe out, Fe a) {
  final a0 = a[0],
      a1 = a[1],
      a2 = a[2],
      a3 = a[3],
      a4 = a[4],
      a5 = a[5],
      a6 = a[6],
      a7 = a[7],
      a8 = a[8],
      a9 = a[9],
      a10 = a[10],
      a11 = a[11],
      a12 = a[12];
  var t = a0 * a0;
  final r0 = t & _mask;
  t = _high(t) + 2 * a0 * a1;
  final r1 = t & _mask;
  t = _high(t) + 2 * a0 * a2 + a1 * a1;
  final r2 = t & _mask;
  t = _high(t) + 2 * (a0 * a3 + a1 * a2);
  final r3 = t & _mask;
  t = _high(t) + 2 * (a0 * a4 + a1 * a3) + a2 * a2;
  final r4 = t & _mask;
  t = _high(t) + 2 * (a0 * a5 + a1 * a4 + a2 * a3);
  final r5 = t & _mask;
  t = _high(t) + 2 * (a0 * a6 + a1 * a5 + a2 * a4) + a3 * a3;
  final r6 = t & _mask;
  t = _high(t) + 2 * (a0 * a7 + a1 * a6 + a2 * a5 + a3 * a4);
  final r7 = t & _mask;
  t = _high(t) + 2 * (a0 * a8 + a1 * a7 + a2 * a6 + a3 * a5) + a4 * a4;
  final r8 = t & _mask;
  t = _high(t) + 2 * (a0 * a9 + a1 * a8 + a2 * a7 + a3 * a6 + a4 * a5);
  final r9 = t & _mask;
  t =
      _high(t) +
      2 * (a0 * a10 + a1 * a9 + a2 * a8 + a3 * a7 + a4 * a6) +
      a5 * a5;
  final r10 = t & _mask;
  t =
      _high(t) +
      2 * (a0 * a11 + a1 * a10 + a2 * a9 + a3 * a8 + a4 * a7 + a5 * a6);
  final r11 = t & _mask;
  t =
      _high(t) +
      2 * (a0 * a12 + a1 * a11 + a2 * a10 + a3 * a9 + a4 * a8 + a5 * a7) +
      a6 * a6;
  final r12 = t & _mask;
  t =
      _high(t) +
      2 * (a1 * a12 + a2 * a11 + a3 * a10 + a4 * a9 + a5 * a8 + a6 * a7);
  final r13 = t & _mask;
  t =
      _high(t) +
      2 * (a2 * a12 + a3 * a11 + a4 * a10 + a5 * a9 + a6 * a8) +
      a7 * a7;
  final r14 = t & _mask;
  t = _high(t) + 2 * (a3 * a12 + a4 * a11 + a5 * a10 + a6 * a9 + a7 * a8);
  final r15 = t & _mask;
  t = _high(t) + 2 * (a4 * a12 + a5 * a11 + a6 * a10 + a7 * a9) + a8 * a8;
  final r16 = t & _mask;
  t = _high(t) + 2 * (a5 * a12 + a6 * a11 + a7 * a10 + a8 * a9);
  final r17 = t & _mask;
  t = _high(t) + 2 * (a6 * a12 + a7 * a11 + a8 * a10) + a9 * a9;
  final r18 = t & _mask;
  t = _high(t) + 2 * (a7 * a12 + a8 * a11 + a9 * a10);
  final r19 = t & _mask;
  t = _high(t) + 2 * (a8 * a12 + a9 * a11) + a10 * a10;
  final r20 = t & _mask;
  t = _high(t) + 2 * (a9 * a12 + a10 * a11);
  final r21 = t & _mask;
  t = _high(t) + 2 * a10 * a12 + a11 * a11;
  final r22 = t & _mask;
  t = _high(t) + 2 * a11 * a12;
  final r23 = t & _mask;
  t = _high(t) + a12 * a12;
  final r24 = t & _mask;
  // 2^260 = 608: the high half comes back on the low one
  final r25 = _high(t);
  t = r0 + 608 * r13;
  final s0 = t & _mask;
  t = _high(t) + r1 + 608 * r14;
  final s1 = t & _mask;
  t = _high(t) + r2 + 608 * r15;
  out[2] = t & _mask;
  t = _high(t) + r3 + 608 * r16;
  out[3] = t & _mask;
  t = _high(t) + r4 + 608 * r17;
  out[4] = t & _mask;
  t = _high(t) + r5 + 608 * r18;
  out[5] = t & _mask;
  t = _high(t) + r6 + 608 * r19;
  out[6] = t & _mask;
  t = _high(t) + r7 + 608 * r20;
  out[7] = t & _mask;
  t = _high(t) + r8 + 608 * r21;
  out[8] = t & _mask;
  t = _high(t) + r9 + 608 * r22;
  out[9] = t & _mask;
  t = _high(t) + r10 + 608 * r23;
  out[10] = t & _mask;
  t = _high(t) + r11 + 608 * r24;
  out[11] = t & _mask;
  t = _high(t) + r12 + 608 * r25;
  out[12] = t & _mask;
  t = s0 + 608 * _high(t);
  out[0] = t & _mask;
  out[1] = s1 + _high(t);
}

/// `out = a^(2^n)`.
void _squares(Fe out, Fe a, int n) {
  feSquare(out, a);
  for (var i = 1; i < n; i++) {
    feSquare(out, out);
  }
}

/// `out = a^(2^250 - 1)`, and a^11 in [eleven].
void _pow250(Fe out, Fe eleven, Fe a) {
  final t = feNew();
  final u = feNew();
  final two = feNew();
  feSquare(two, a); // 2
  _squares(t, two, 2); // 8
  feMul(t, t, a); // 9
  feMul(eleven, t, two); // 11
  feSquare(u, eleven); // 22
  feMul(t, u, t); // 2^5 - 1
  _squares(u, t, 5);
  feMul(t, u, t); // 2^10 - 1
  _squares(u, t, 10);
  feMul(u, u, t); // 2^20 - 1
  final v = feNew();
  _squares(v, u, 20);
  feMul(u, v, u); // 2^40 - 1
  _squares(u, u, 10);
  feMul(t, u, t); // 2^50 - 1
  _squares(u, t, 50);
  feMul(u, u, t); // 2^100 - 1
  _squares(v, u, 100);
  feMul(u, v, u); // 2^200 - 1
  _squares(u, u, 50);
  feMul(out, u, t); // 2^250 - 1
}

/// `out = 1 / a` (a^(p - 2)); zero gives zero.
void feInvert(Fe out, Fe a) {
  final eleven = feNew();
  final t = feNew();
  _pow250(t, eleven, a);
  _squares(t, t, 5);
  feMul(out, t, eleven); // 2^255 - 21
}

/// `out = a^((p - 5) / 8)`, for a square root.
void fePowP58(Fe out, Fe a) {
  final t = feNew();
  _pow250(t, feNew(), a);
  _squares(t, t, 2);
  feMul(out, t, a); // 2^252 - 3
}

/// The element of 32 bytes, little-endian; the highest bit is ignored. Whether
/// they are its canonical form is the caller's to check.
Fe feFromBytes(List<int> bytes) {
  final out = feNew();
  // Two limbs in five bytes
  for (var i = 0; i < 6; i++) {
    final b = 5 * i;
    out[2 * i] = bytes[b] | bytes[b + 1] << 8 | (bytes[b + 2] & 15) << 16;
    out[2 * i + 1] = bytes[b + 2] >> 4 | bytes[b + 3] << 4 | bytes[b + 4] << 12;
  }
  out[12] = bytes[30] | (bytes[31] & 0x7f) << 8;
  return out;
}

/// The canonical form of a reduced element: 32 bytes, little-endian, below p.
Uint8List feToBytes(Fe a) {
  final t = Uint32List.fromList(a);
  // Twice: the first may leave a carry in the last limb
  for (var pass = 0; pass < 2; pass++) {
    var c = 19 * (t[12] >> 15);
    t[12] &= 0x7fff;
    for (var i = 0; i < _limbs; i++) {
      c += t[i];
      t[i] = c & _mask;
      c >>= _bits;
    }
  }
  // Now below 2^255. q is 1 when t is p or more: t + 19 then has bit 255
  var q = 19;
  for (var i = 0; i < 12; i++) {
    q = (q + t[i]) >> _bits;
  }
  q = (q + t[12]) >> 15;
  var c = 19 * q;
  for (var i = 0; i < _limbs; i++) {
    c += t[i];
    t[i] = c & _mask;
    c >>= _bits;
  }
  t[12] &= 0x7fff;
  final out = Uint8List(32);
  for (var i = 0; i < 6; i++) {
    final low = t[2 * i];
    final high = t[2 * i + 1];
    final b = 5 * i;
    out[b] = low & 0xff;
    out[b + 1] = (low >> 8) & 0xff;
    out[b + 2] = low >> 16 | (high & 15) << 4;
    out[b + 3] = (high >> 4) & 0xff;
    out[b + 4] = high >> 12;
  }
  out[30] = t[12] & 0xff;
  out[31] = t[12] >> 8;
  return out;
}

/// Whether two reduced elements are equal.
bool feEqual(Fe a, Fe b) {
  final x = feToBytes(a);
  final y = feToBytes(b);
  var diff = 0;
  for (var i = 0; i < 32; i++) {
    diff |= x[i] ^ y[i];
  }
  return diff == 0;
}
