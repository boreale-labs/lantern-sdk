// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A server's icon (SPEC.md § 4.2, `about.icon`), checked from its bytes
/// without decoding it, by the server that gives it (L-4.2-13) and by the
/// client that shows it (L-4.2-15).
///
/// `Client.serverIcon` reads and checks it. An icon proves nothing about the
/// server: a client never shows it as a verification (L-4.2-16).
library;

import 'digest.dart' show sha256Hex;
import 'generated/models.dart' show ServerIcon;

/// An icon, in bytes, at most.
const int iconLimit = 256 * 1024;

/// An icon's side, in pixels, at least.
const int iconSideMin = 64;

/// An icon's side, in pixels, at most.
const int iconSideMax = 512;

/// What is wrong with an icon's bytes.
enum IconProblem {
  /// Not the size the handshake gives, or above [iconLimit].
  size,

  /// Not the SHA-256 the handshake gives.
  sha256,

  /// Not an image of the type the handshake gives (a PNG or a JPEG).
  type,

  /// An animated PNG.
  animated,

  /// Not square, not as wide as the handshake says, or beyond 64 to 512 pixels.
  dimensions,
}

/// What an image's first bytes say of it.
final class ImageShape {
  /// `image/png` or `image/jpeg`.
  final String type;

  /// Its width, in pixels.
  final int width;

  /// Its height, in pixels.
  final int height;

  /// Whether it is animated (an APNG).
  final bool animated;

  /// A shape.
  const ImageShape(this.type, this.width, this.height, {this.animated = false});
}

int _u16(List<int> data, int at) => data[at] << 8 | data[at + 1];

int _u32(List<int> data, int at) =>
    data[at] * 0x1000000 + (data[at + 1] << 16 | _u16(data, at + 2));

bool _starts(List<int> data, int at, List<int> bytes) {
  if (at + bytes.length > data.length) {
    return false;
  }
  for (var i = 0; i < bytes.length; i++) {
    if (data[at + i] != bytes[i]) {
      return false;
    }
  }
  return true;
}

const List<int> _pngMagic = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const List<int> _header = [0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]; // 13, IHDR
const List<int> _pixels = [0x49, 0x44, 0x41, 0x54]; // IDAT
const List<int> _end = [0x49, 0x45, 0x4e, 0x44]; // IEND
const List<int> _animation = [0x61, 0x63, 0x54, 0x4c]; // acTL

ImageShape? _png(List<int> data) {
  if (data.length < 24 || !_starts(data, 8, _header)) {
    return null;
  }
  // An APNG's acTL comes before its pixels
  var animated = false;
  for (
    var at = 8;
    at + 8 <= data.length &&
        !_starts(data, at + 4, _pixels) &&
        !_starts(data, at + 4, _end);
    at += 12 + _u32(data, at)
  ) {
    animated = animated || _starts(data, at + 4, _animation);
  }
  return ImageShape(
    'image/png',
    _u32(data, 16),
    _u32(data, 20),
    animated: animated,
  );
}

ImageShape? _jpeg(List<int> data) {
  var at = 2;
  while (at + 9 <= data.length && data[at] == 0xff) {
    final marker = data[at + 1];
    if (marker == 0xff) {
      at++; // a fill byte
      continue;
    }
    // The frame's header
    if (marker >= 0xc0 &&
        marker <= 0xcf &&
        marker != 0xc4 &&
        marker != 0xc8 &&
        marker != 0xcc) {
      return ImageShape('image/jpeg', _u16(data, at + 7), _u16(data, at + 5));
    }
    at += 2 + _u16(data, at + 2);
  }
  return null;
}

/// The type and size of an image, read from its headers; `null` when it is
/// neither a PNG nor a JPEG.
ImageShape? imageShape(List<int> data) => _starts(data, 0, _pngMagic)
    ? _png(data)
    : _starts(data, 0, const [0xff, 0xd8, 0xff])
    ? _jpeg(data)
    : null;

/// The first thing wrong with the bytes [data] an icon's address gave, before
/// anything decodes them; `null` when a client may show it. With a problem it
/// shows something of its own, and no error.
IconProblem? iconProblem(ServerIcon icon, List<int> data) {
  if (data.length != icon.size || data.length > iconLimit) {
    return IconProblem.size;
  }
  if (sha256Hex(data) != icon.sha256) {
    return IconProblem.sha256;
  }
  final shape = imageShape(data);
  if (shape == null || shape.type != icon.type) {
    return IconProblem.type;
  }
  if (shape.animated) {
    return IconProblem.animated;
  }
  if (shape.width != shape.height ||
      shape.width != icon.width ||
      shape.width < iconSideMin ||
      shape.width > iconSideMax) {
    return IconProblem.dimensions;
  }
  return null;
}
