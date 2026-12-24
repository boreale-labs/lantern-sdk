// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The library's own Ed25519 (lib/src/ed25519.dart): the vectors of RFC 8032,
// another implementation's keys and signatures, the encodings refused, and the
// field's arithmetic at the largest limbs it takes, against BigInt. Nothing of
// dart:io: CI runs this file on the VM and compiled to JavaScript.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as other;
import 'package:cryptography/dart.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/src/ed25519.dart';
import 'package:lantern_protocol/src/field25519.dart';
import 'package:test/test.dart';

import 'support/wycheproof_ed25519.dart';

final BigInt p = (BigInt.one << 255) - BigInt.from(19);

BigInt number(List<int> limbs, int bits) {
  var out = BigInt.zero;
  for (final limb in limbs.reversed) {
    out = (out << bits) + BigInt.from(limb);
  }
  return out;
}

final BigInt l =
    (BigInt.one << 252) +
    BigInt.parse('27742317777372353535851937790883648493');

BigInt power(BigInt base, BigInt exponent) {
  var out = BigInt.one;
  var square = base % p;
  for (var rest = exponent; rest > BigInt.zero; rest >>= 1) {
    if (rest.isOdd) {
      out = out * square % p;
    }
    square = square * square % p;
  }
  return out;
}

BigInt inverse(BigInt value) => power(value, p - BigInt.two);

final BigInt d = -BigInt.from(121665) * inverse(BigInt.from(121666)) % p;

typedef Point = (BigInt, BigInt);

/// The curve's addition as RFC 8032 § 5.1 writes it, in affine coordinates.
Point sum(Point a, Point b) {
  final (x1, y1) = a;
  final (x2, y2) = b;
  final k = d * x1 * x2 * y1 * y2 % p;
  return (
    (x1 * y2 + x2 * y1) * inverse(BigInt.one + k) % p,
    (y1 * y2 + x1 * x2) * inverse(BigInt.one - k) % p,
  );
}

final Point base = (
  BigInt.parse(
    '151122213495354007725011514095885315114540126930418572060461132839498477'
    '62202',
  ),
  BigInt.from(4) * inverse(BigInt.from(5)) % p,
);

/// `scalar B`, bit by bit.
Uint8List multiple(BigInt scalar) {
  var out = (BigInt.zero, BigInt.one);
  var step = base;
  for (var rest = scalar; rest > BigInt.zero; rest >>= 1) {
    if (rest.isOdd) {
      out = sum(out, step);
    }
    step = sum(step, step);
  }
  final (x, y) = out;
  return little(y | (x & BigInt.one) << 255);
}

Uint8List little(BigInt value, [int length = 32]) => Uint8List.fromList([
  for (var i = 0; i < length; i++)
    ((value >> (8 * i)) & BigInt.from(255)).toInt(),
]);

void main() {
  final random = Random(8032);
  Uint8List draw(int count) =>
      Uint8List.fromList([for (var i = 0; i < count; i++) random.nextInt(256)]);

  // RFC 8032 § 7.1, tests 1 to 3 and SHA(abc)
  test('the vectors of RFC 8032', () {
    const vectors = [
      (
        '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
        'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
        '',
        'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
            '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
      ),
      (
        '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
        '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
        '72',
        '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
            '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
      ),
      (
        'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
        'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
        'af82',
        '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac'
            '18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
      ),
      (
        '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42',
        'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf',
        'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
            '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
        'dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589'
            '09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704',
      ),
    ];
    for (final (seed, public, message, signature) in vectors) {
      final key = Ed25519SecretKey(fromHex(seed)!);
      final bytes = fromHex(message)!;
      expect(toHex(key.publicKey), public);
      expect(toHex(key.sign(bytes)), signature);
      final verifier = Ed25519PublicKey.of(fromHex(public)!)!;
      expect(verifier.verify(bytes, fromHex(signature)!), isTrue);
    }
  });

  test('the keys and signatures of another implementation', () async {
    final theirs = DartEd25519(sha512: const DartSha512());
    for (var i = 0; i < 30; i++) {
      final seed = draw(32);
      final message = draw(i * 11);
      final pair = await theirs.newKeyPairFromSeed(seed);
      final signed = await theirs.sign(message, keyPair: pair);
      final public = (signed.publicKey as other.SimplePublicKey).bytes;
      final key = Ed25519SecretKey(seed);
      expect(key.publicKey, public);
      expect(key.sign(message), signed.bytes);
      expect(await ed25519Verify(public, message, signed.bytes), isTrue);
      final wrong = [...signed.bytes];
      wrong[random.nextInt(64)] ^= 1 << random.nextInt(8);
      expect(await ed25519Verify(public, message, wrong), isFalse);
      if (message.isNotEmpty) {
        message[random.nextInt(message.length)] ^= 1 << random.nextInt(8);
        expect(await ed25519Verify(public, message, signed.bytes), isFalse);
      }
    }
  });

  test('the vectors of Project Wycheproof', () async {
    expect(wycheproof, hasLength(210));
    for (final (number, taken, key, message, signature) in wycheproof) {
      expect(
        await ed25519Verify(
          fromHex(key)!,
          fromHex(message)!,
          fromHex(signature)!,
        ),
        taken,
        reason: 'test $number',
      );
    }
  });

  group('the scalars', () {
    Uint8List filled(int byte, int last) => Uint8List(32)
      ..fillRange(0, 32, byte)
      ..[31] = last;

    test('multiples of the base point, at the edges of the digits', () {
      final top = (BigInt.one << 255) - BigInt.one;
      for (final scalar in [
        for (var i = 0; i <= 17; i++) little(BigInt.from(i)),
        for (var i = -2; i <= 2; i++) little(l + BigInt.from(i)),
        little(top),
        little(BigInt.one << 254),
        // Digits of 7, 8 and 15: no carry, one at each, one all along
        filled(0x77, 0x77),
        filled(0x78, 0x78),
        filled(0x87, 0x07),
        filled(0x88, 0x08),
        filled(0xf0, 0x7f),
        filled(0xff, 0x0f),
        for (var i = 0; i < 6; i++) draw(32)..[31] &= 0x7f,
      ]) {
        expect(
          toHex(encodeBaseMultiple(scalar)),
          toHex(multiple(number(scalar, 8))),
          reason: toHex(scalar),
        );
      }
    });

    test('the reduction modulo L, up to the largest digits', () {
      void check(List<int> digits) => expect(
        toHex(reduceScalar([...digits])),
        toHex(little(number(digits, 8) % l)),
      );
      check(List<int>.filled(64, 0));
      check(List<int>.filled(64, 255));
      // A product's largest: 32 times 255 squared, and a carry in
      check([
        for (var i = 0; i < 64; i++)
          i < 63 ? 65025 * (i < 32 ? i + 1 : 63 - i) + 255 : 0,
      ]);
      for (var k = 0; k < 256; k += 15) {
        for (var i = -1; i <= 1; i++) {
          check(little((l << k) + BigInt.from(i), 64));
        }
      }
      for (var i = 0; i < 200; i++) {
        check(draw(64));
      }
    });
  });

  // S B - h A is (x, -y) where R is (x, y): made with the secret key, it
  // passed a check that compared x alone (package:cryptography 2.9.0's)
  test('a point with the right x and the wrong y is refused', () async {
    expect(
      await ed25519Verify(
        fromHex(
          '03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8',
        )!,
        utf8.encode('Lantern'),
        fromHex(
          '76985cdbd2364a744397b773ed9a33933a0d9390c3775a2aa16fe4f8cb235a8d'
          '454b66ba58d0d467d77c01a4880530f996486e39956b6d06669a132a6c35b00b',
        )!,
      ),
      isFalse,
    );
  });

  test('the public key handed out is a copy', () {
    final key = Ed25519SecretKey(draw(32));
    final before = key.sign([1, 2, 3]);
    key.publicKey[0] ^= 1;
    expect(key.sign([1, 2, 3]), before);
  });

  test('a seed of another size, or values that are no bytes, are refused', () {
    expect(() => Ed25519SecretKey(Uint8List(0)), throwsArgumentError);
    expect(() => Ed25519SecretKey(Uint8List(64)), throwsArgumentError);
    final secret = Ed25519SecretKey(draw(32));
    final signature = secret.sign([1, 2, 3]);
    final key = Ed25519PublicKey.of(secret.publicKey)!;
    expect(key.verify([1, 2, 3], signature), isTrue);
    expect(key.verify([257, -254, 3], signature), isFalse);
    expect(
      key.verify([1, 2, 3], [signature[0] + 256, ...signature.skip(1)]),
      isFalse,
    );
    expect(
      Ed25519PublicKey.of([
        secret.publicKey[0] - 256,
        ...secret.publicKey.skip(1),
      ]),
      isNull,
    );
  });

  test('a key not canonical, off the curve or of small order is refused', () {
    Uint8List near(int first, int last) => Uint8List(32)
      ..fillRange(1, 31, 0xff)
      ..[0] = first
      ..[31] = last;
    // y from p to 2^255 - 1, with either sign
    for (var first = 0xed; first <= 0xff; first++) {
      expect(acceptableDeviceKey(near(first, 0x7f)), isFalse);
      expect(acceptableDeviceKey(near(first, 0xff)), isFalse);
    }
    // x = 0 with the sign bit set: y = 1 and y = -1
    expect(
      acceptableDeviceKey(
        Uint8List(32)
          ..[0] = 1
          ..[31] = 0x80,
      ),
      isFalse,
    );
    expect(acceptableDeviceKey(near(0xec, 0xff)), isFalse);
    // y = 2 is the ordinate of no point
    expect(acceptableDeviceKey(Uint8List(32)..[0] = 2), isFalse);
    expect(acceptableDeviceKey(Uint8List(31)), isFalse);
    expect(acceptableDeviceKey(Ed25519SecretKey(draw(32)).publicKey), isTrue);
  });

  test('a key stays decoded, and the oldest leaves', () {
    final first = Ed25519SecretKey(draw(32)).publicKey;
    final decoded = Ed25519PublicKey.of(first);
    expect(identical(Ed25519PublicKey.of([...first]), decoded), isTrue);
    // A key changed by the caller afterwards is another key
    final again = Uint8List.fromList(first);
    Ed25519PublicKey.of(again);
    again[0] ^= 1;
    expect(identical(Ed25519PublicKey.of(first), decoded), isTrue);
    for (var i = 0; i < Ed25519PublicKey.kept; i++) {
      Ed25519PublicKey.of(Ed25519SecretKey(draw(32)).publicKey);
    }
    final anew = Ed25519PublicKey.of(first);
    expect(anew, isNotNull);
    expect(identical(anew, decoded), isFalse);
  });

  group('the field', () {
    // What a product takes at most: every limb just below 2^23
    final largest = Uint32List(13)..fillRange(0, 13, 0x7fffff);
    Uint32List limbs() => Uint32List.fromList([
      for (var i = 0; i < 13; i++)
        random.nextInt(4) == 0 ? 0x7fffff : random.nextInt(0x800000),
    ]);

    test('products and squares, up to the largest limbs', () {
      final out = feNew();
      for (var i = 0; i < 300; i++) {
        final a = i == 0 ? largest : limbs();
        final b = i <= 1 ? largest : limbs();
        feMul(out, a, b);
        expect(number(out, 20) % p, number(a, 20) * number(b, 20) % p);
        expect(out.every((limb) => limb <= 0x100000 + 0x400), isTrue);
        feSquare(out, a);
        expect(number(out, 20) % p, number(a, 20) * number(a, 20) % p);
        expect(out.every((limb) => limb <= 0x100000 + 0x400), isTrue);
      }
    });

    test('a difference, at the bounds it states', () {
      final out = feNew();
      final sum = Uint32List(13)..fillRange(0, 13, 2 * (0x100000 + 0x400));
      feSub(out, feNew(), sum);
      expect(number(out, 20) % p, -number(sum, 20) % p);
      expect(out.every((limb) => limb < 0x400000), isTrue);
    });

    test('the canonical bytes, around p and at the largest limbs', () {
      Uint32List split(BigInt value) => Uint32List.fromList([
        for (var i = 0; i < 13; i++)
          ((value >> (20 * i)) & BigInt.from(0xfffff)).toInt(),
      ]);
      final values = [
        for (var i = -40; i <= 40; i++) ...[
          p + BigInt.from(i),
          p * BigInt.two + BigInt.from(i),
          p * BigInt.from(31) + BigInt.from(i),
          if (i >= 0) BigInt.from(i),
        ],
      ];
      for (final value in values) {
        expect(number(feToBytes(split(value)), 8), value % p);
      }
      final full = Uint32List(13)..fillRange(0, 13, 0x100000 + 0x400);
      expect(number(feToBytes(full), 8), number(full, 20) % p);
    });

    test('inverses', () {
      final out = feNew();
      for (var i = 0; i < 10; i++) {
        final a = feFromBytes(draw(32));
        feInvert(out, a);
        feMul(out, out, a);
        expect(number(feToBytes(out), 8), BigInt.one);
      }
    });
  });
}
