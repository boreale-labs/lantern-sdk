// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Differential updates (SPEC.md § 22): the chunkers `lantern-cdc-1` (§ 22.2)
/// and `lantern-fixed-1` (§ 22.4), a file's chunk index (§ 22.1), the checks a
/// client makes before it uses one (§ 22.3, L-22.3-1), the plan of what to take
/// from the bytes the client holds (its seeds) and what to read, and
/// [checkedChunks], which gives a file chunk by chunk as it comes (§ 22.5).
///
/// The library does no input or output: a client reads the ranges through
/// `Client.downloadWithSeeds`, or through its own `read` callback to
/// [assemble] (a mirror, a peer).
///
/// ```dart
/// final (list, raw) = buildChunkIndex(file);                       // a server's
/// final index = readChunkIndex(raw, appChunks, app.sha256, size);  // a client's
/// final plan = deltaPlan(index, [oldFile]);
/// ```
///
/// The gear hash is a 64-bit one; it is computed on two 32-bit halves so that
/// the cuts are the same on the web, where an integer is not 64 bits wide.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math' show min;
import 'dart:typed_data';

import 'canonical.dart';
import 'digest.dart';
import 'documents.dart';
import 'error.dart';
import 'generated/models.dart' show ChunksRef;
import 'limits.dart' as limits;
import 'vocabulary.dart' show isLowerSha256;

/// The chunker that cuts a file by its content (SPEC.md § 22.2), so that two
/// versions share chunks.
const String chunkerAlgorithm = 'lantern-cdc-1';

/// The fixed chunker of SPEC.md § 22.4: every chunk is of its size but the
/// last.
const String fixedChunkerAlgorithm = 'lantern-fixed-1';

/// The size the fixed chunker is best given (SPEC.md § 22.4): 4 MiB.
const int fixedChunkSize = 4 << 20;

/// The `schema` of the chunk indexes this library reads and writes.
const int chunkIndexSchema = 1;

/// The sizes a chunker may have: the powers of two from 64 KiB to 4 MiB.
const List<int> chunkerSizes = <int>[
  1 << 16,
  1 << 17,
  1 << 18,
  1 << 19,
  1 << 20,
  1 << 21,
  1 << 22,
];

/// The most a client joins into one range, in bytes: a range is held in memory
/// while its chunks are checked.
const int rangeLimit = 8 << 20;

DocumentException _unusable(String message) =>
    DocumentException('a chunk index that cannot be used: $message', 'chunks');

IntegrityException _refused(String message) => IntegrityException(
  'a chunk or a file that does not match its index: $message',
);

/// The gear table G of SPEC.md § 22.2, as (high, low) 32-bit halves: for each
/// byte value, the first 8 bytes, big-endian, of the SHA-256 of
/// `lantern-cdc-1` followed by the byte.
final List<(int, int)> _gear = List<(int, int)>.generate(256, (value) {
  final input = Uint8List.fromList([...utf8.encode(chunkerAlgorithm), value]);
  final sum = sha256(input);
  int word(int at) =>
      sum[at] * 0x1000000 +
      (sum[at + 1] << 16) +
      (sum[at + 2] << 8) +
      sum[at + 3];
  return (word(0), word(4));
}, growable: false);

/// The gear table G of SPEC.md § 22.2 as 16 lower-case hex digits per byte
/// value (for the vectors).
String gearHex(int value) {
  final (high, low) = _gear[value];
  return high.toRadixString(16).padLeft(8, '0') +
      low.toRadixString(16).padLeft(8, '0');
}

/// Whether [size] is one a chunker may have.
bool validChunkerSize(int size) => chunkerSizes.contains(size);

/// A chunker's least and most chunk, and the bits of its mask (SPEC.md
/// § 22.2).
///
/// Throws a [DocumentException] for a size that is not a power of two from
/// 65,536 to 4,194,304.
({int min, int max, int bits}) chunkBounds(int size) {
  if (!validChunkerSize(size)) {
    throw DocumentException(
      'a power of two from 65536 to 4194304, not $size',
      'size',
    );
  }
  return (min: size ~/ 4, max: size * 4, bits: size.bitLength - 1);
}

/// A chunk of a file: where it starts and how long it is.
final class Cut {
  /// Its first byte.
  final int offset;

  /// Its length.
  final int length;

  /// A cut.
  const Cut(this.offset, this.length);

  @override
  bool operator ==(Object other) =>
      other is Cut && other.offset == offset && other.length == length;

  @override
  int get hashCode => Object.hash(offset, length);

  @override
  String toString() => 'Cut($offset, $length)';
}

/// The bytes `offset .. offset + length` of [data], when they are there.
Uint8List? _span(Uint8List data, int offset, int length) {
  if (offset < 0 || length < 0 || offset + length > data.length) {
    return null;
  }
  return Uint8List.sublistView(data, offset, offset + length);
}

/// The chunks of [data] for a chunker of [size], as `lantern-cdc-1` cuts it
/// (SPEC.md § 22.2): a chunk ends at the end of the data, after the first byte
/// from its `min`-th on whose gear hash has its top bits clear, or at its
/// `max`-th.
///
/// Throws a [DocumentException] for a [size] the chunker does not have.
List<Cut> cutFile(Uint8List data, int size) {
  final bounds = chunkBounds(size);
  final min = bounds.min;
  final max = bounds.max;
  // The mask's top `bits` bits are all in the high half (bits is 16 to 22).
  final maskHigh = 0x100000000 - (1 << (32 - bounds.bits));
  final out = <Cut>[];
  var start = 0;
  while (start < data.length) {
    final left = data.length - start;
    if (left <= min) {
      out.add(Cut(start, left));
      break;
    }
    final end = start + (max < left ? max : left);
    var at = end;
    var high = 0;
    var low = 0;
    for (var i = start + min; i < end; i++) {
      // h = (h << 1) + G[byte], modulo 2^64.
      final (gearHigh, gearLow) = _gear[data[i]];
      final shiftedLow = (low * 2) % 0x100000000;
      final shiftedHigh =
          (high * 2 + (low >= 0x80000000 ? 1 : 0)) % 0x100000000;
      final sumLow = shiftedLow + gearLow;
      low = sumLow % 0x100000000;
      high =
          (shiftedHigh + gearHigh + (sumLow >= 0x100000000 ? 1 : 0)) %
          0x100000000;
      if ((high & maskHigh) == 0) {
        at = i + 1;
        break;
      }
    }
    out.add(Cut(start, at - start));
    start = at;
  }
  return out;
}

/// The chunks of [data] for the fixed chunker of [size] (SPEC.md § 22.4).
List<Cut> _cutFixed(Uint8List data, int size) => [
  for (var at = 0; at < data.length; at += size)
    Cut(at, min(size, data.length - at)),
];

List<Cut> _cut(Uint8List data, String alg, int size) => switch (alg) {
  chunkerAlgorithm => cutFile(data, size),
  fixedChunkerAlgorithm when validChunkerSize(size) => _cutFixed(data, size),
  _ => throw _unusable('a chunker this client does not know'),
};

/// The chunker's size a server may choose for a file of [length] bytes (SPEC.md
/// § 22.1): the smallest from 64 KiB whose chunks stay about 16,384 and,
/// whatever the bytes, within the limit of 100,000; `null` for a file too large
/// for any.
int? chunkSizeFor(int length) {
  bool fits(int size) => length ~/ (size ~/ 4 + 1) < limits.chunks;
  for (final size in chunkerSizes) {
    if (fits(size) && length <= size * 16384) {
      return size;
    }
  }
  final last = chunkerSizes.last;
  return fits(last) ? last : null;
}

/// A chunk of an index: its size and the SHA-256 of its bytes.
final class ChunkEntry {
  /// Its size in bytes.
  final int size;

  /// The SHA-256 of its bytes, lower-case hex.
  final String sha256;

  /// A chunk.
  const ChunkEntry(this.size, this.sha256);

  @override
  bool operator ==(Object other) =>
      other is ChunkEntry && other.size == size && other.sha256 == sha256;

  @override
  int get hashCode => Object.hash(size, sha256);
}

/// A chunk index (SPEC.md § 22.1), its chunks typed.
final class ChunkList {
  /// The SHA-256 of the whole file.
  final String sha256;

  /// The file's size.
  final int size;

  /// The chunker: [chunkerAlgorithm] or [fixedChunkerAlgorithm].
  final String alg;

  /// The chunker's size.
  final int chunkerSize;

  /// The chunks, in the file's order.
  final List<ChunkEntry> chunks;

  /// A chunk list.
  const ChunkList({
    required this.sha256,
    required this.size,
    required this.chunkerSize,
    required this.chunks,
    this.alg = chunkerAlgorithm,
  });

  /// Its canonical bytes (SPEC.md § 2.3).
  Uint8List _bytes() => canonicalBytes(<String, Object?>{
    'schema': chunkIndexSchema,
    'sha256': sha256,
    'size': size,
    'chunker': <String, Object?>{'alg': alg, 'size': chunkerSize},
    'chunks': [
      for (final c in chunks) <Object?>[c.size, c.sha256],
    ],
  });
}

/// A file's chunk index (SPEC.md § 22.1): its document and its canonical bytes
/// (§ 2.3), those whose size and SHA-256 the app's or package's `chunks`
/// gives. [size] is the chunker's, [chunkSizeFor]'s when `null`.
///
/// Throws a [DocumentException] for a file too large for an index, or a [size]
/// the chunker does not have.
(ChunkList, Uint8List) buildChunkIndex(Uint8List data, [int? size]) {
  final chosen =
      size ??
      chunkSizeFor(data.length) ??
      (throw const DocumentException('a file too large for a chunk index'));
  final entries = <ChunkEntry>[
    for (final cut in cutFile(data, chosen))
      ChunkEntry(
        cut.length,
        sha256Hex(
          Uint8List.sublistView(data, cut.offset, cut.offset + cut.length),
        ),
      ),
  ];
  final list = ChunkList(
    sha256: sha256Hex(data),
    size: data.length,
    chunkerSize: chosen,
    chunks: entries,
  );
  return (list, list._bytes());
}

/// The chunk index of a file cut by the fixed chunker (SPEC.md § 22.4), and its
/// canonical bytes, as [buildChunkIndex] gives them. [file] is read once, a
/// chunk held at a time: it costs no more than the file's SHA-256, which the
/// index gives too. It is the index of a file whose versions share nothing (an
/// installer checks it as it comes, § 22.5): an update saves nothing by it.
///
/// Throws a [DocumentException] for a [size] a chunker does not have, or a file
/// of more than 100,000 chunks; any error of [file].
Future<(ChunkList, Uint8List)> buildFixedIndex(
  Stream<List<int>> file, [
  int size = fixedChunkSize,
]) async {
  chunkBounds(size);
  final entries = <ChunkEntry>[];
  final whole = Sha256Sink();
  var total = 0;
  var chunk = Sha256Sink();
  var held = 0;
  void close() {
    if (entries.length == limits.chunks) {
      throw const DocumentException('a file too large for a chunk index');
    }
    entries.add(ChunkEntry(held, chunk.closeHex()));
    chunk = Sha256Sink();
    held = 0;
  }

  await for (final data in file) {
    whole.add(data);
    total += data.length;
    for (var at = 0; at < data.length;) {
      final n = min(size - held, data.length - at);
      chunk.add(data.sublist(at, at + n));
      held += n;
      at += n;
      if (held == size) {
        close();
      }
    }
  }
  if (held > 0) {
    close();
  }
  final list = ChunkList(
    sha256: whole.closeHex(),
    size: total,
    alg: fixedChunkerAlgorithm,
    chunkerSize: size,
    chunks: entries,
  );
  return (list, list._bytes());
}

/// An app's or package's `chunks`: where the index is, and its size and
/// SHA-256.
ChunksRef chunksRefFor(String url, Uint8List index) =>
    ChunksRef(url: url, size: index.length, sha256: sha256Hex(index));

/// The index a client may use for the file of [sha256] and [size], from the
/// bytes [raw] it read at `reference.url` (SPEC.md § 22.3, L-22.3-1): their
/// size and SHA-256 those of [reference], a document of `schema` 1 (above it:
/// absent), naming that file, by a chunker it knows, with chunks of 1 byte to
/// the chunker's `max` (with `lantern-fixed-1`, of its very size but the last,
/// § 22.4) whose sizes add up to the file's, 100,000 at most, their
/// SHA-256 in lower case.
///
/// Throws a [DocumentException] for an index a client cannot use: it reads the
/// whole file instead (L-22.3-4).
ChunkList readChunkIndex(
  Uint8List raw,
  ChunksRef reference,
  String sha256,
  int size,
) {
  if (!isLowerSha256(reference.sha256)) {
    throw _unusable('no SHA-256 to compare it with');
  }
  if (reference.size != raw.length || raw.length > limits.chunkIndex) {
    throw _unusable(
      '${raw.length} bytes, not the ${reference.size} the document gives '
      '(or above ${limits.chunkIndex})',
    );
  }
  if (sha256Hex(raw) != reference.sha256) {
    throw _unusable('its SHA-256 is not the one the document gives');
  }
  final doc = limits.loadJson(raw, limits.chunkIndex, 'chunk index');
  final int found;
  try {
    found = schemaOf(doc, 'chunk index');
  } on DocumentException {
    throw _unusable('not a document');
  }
  if (found != chunkIndexSchema) {
    throw _unusable('schema $found, which this client does not read');
  }
  if (doc is! Map<Object?, Object?>) {
    throw _unusable('not a document');
  }
  final chunker = doc['chunker'];
  final alg = chunker is Map<Object?, Object?> ? chunker['alg'] : null;
  final chunkerSizeValue = chunker is Map<Object?, Object?>
      ? chunker['size']
      : null;
  if ((alg != chunkerAlgorithm && alg != fixedChunkerAlgorithm) ||
      chunkerSizeValue is! int ||
      !validChunkerSize(chunkerSizeValue)) {
    throw _unusable('a chunker this client does not know');
  }
  if (doc['sha256'] != sha256 || doc['size'] != size) {
    throw _unusable('the index of another file');
  }
  final entries = doc['chunks'];
  if (entries is! List<Object?> || entries.length > limits.chunks) {
    throw _unusable('chunks: a list of ${limits.chunks} at most');
  }
  final fixed = alg == fixedChunkerAlgorithm;
  final max = fixed ? chunkerSizeValue : chunkBounds(chunkerSizeValue).max;
  final chunks = <ChunkEntry>[];
  var total = 0;
  for (final entry in entries) {
    if (entry is! List<Object?> || entry.length != 2) {
      throw _unusable('a chunk of another form');
    }
    final n = entry[0];
    final hash = entry[1];
    if (n is! int || hash is! String) {
      throw _unusable('a chunk of another form');
    }
    if (n < 1 || n > max || !isLowerSha256(hash)) {
      throw _unusable('a chunk of another form');
    }
    if (fixed && n != max && chunks.length != entries.length - 1) {
      throw _unusable("a chunk that is not of the fixed chunker's size");
    }
    total += n;
    chunks.add(ChunkEntry(n, hash));
  }
  if (total != size) {
    throw _unusable("its chunks add up to $total bytes, not the file's $size");
  }
  return ChunkList(
    sha256: sha256,
    size: size,
    alg: fixed ? fixedChunkerAlgorithm : chunkerAlgorithm,
    chunkerSize: chunkerSizeValue,
    chunks: chunks,
  );
}

/// Where a chunk's bytes come from: a seed, at an offset in it, or a range of
/// the file to read.
final class Piece {
  /// The seed's place in the list; `null` for a chunk to read.
  final int? seed;

  /// The offset of the chunk in the seed (0 for a chunk to read).
  final int at;

  /// From a seed, at [at] in it.
  const Piece.seed(int this.seed, this.at);

  /// From a range of the file to read.
  const Piece.read() : seed = null, at = 0;

  /// Whether the bytes come from a seed.
  bool get fromSeed => seed != null;

  @override
  bool operator ==(Object other) =>
      other is Piece && other.seed == seed && other.at == at;

  @override
  int get hashCode => Object.hash(seed, at);
}

/// A chunk of the index: where its bytes are in the file, and where to take
/// them from.
final class PlanEntry {
  /// Its first byte in the file.
  final int offset;

  /// Its length.
  final int length;

  /// The SHA-256 of its bytes.
  final String sha256;

  /// Where its bytes come from.
  final Piece piece;

  /// A plan's entry.
  const PlanEntry(this.offset, this.length, this.sha256, this.piece);
}

/// Where each chunk of a seed is, cut by the chunker [alg] of [size]: SHA-256 to
/// the first place of those bytes.
///
/// Throws a [DocumentException] for a [size] the chunker does not have.
Map<String, Cut> seedChunks(
  Uint8List seed,
  int size, [
  String alg = chunkerAlgorithm,
]) {
  final out = <String, Cut>{};
  for (final cut in _cut(seed, alg, size)) {
    final hash = sha256Hex(
      Uint8List.sublistView(seed, cut.offset, cut.offset + cut.length),
    );
    out.putIfAbsent(hash, () => cut);
  }
  return out;
}

/// What a client takes from where (SPEC.md § 22.3): each chunk of the index,
/// from the first seed that has a chunk of the same size and SHA-256 (cut by
/// the index's chunker), or to read.
///
/// Throws a [DocumentException] for a chunker size the library does not have.
List<PlanEntry> deltaPlan(ChunkList index, List<Uint8List> seeds) {
  final found = [
    for (final seed in seeds) seedChunks(seed, index.chunkerSize, index.alg),
  ];
  final plan = <PlanEntry>[];
  var offset = 0;
  for (final chunk in index.chunks) {
    var piece = const Piece.read();
    for (var n = 0; n < found.length; n++) {
      final hit = found[n][chunk.sha256];
      if (hit != null && hit.length == chunk.size) {
        piece = Piece.seed(n, hit.offset);
        break;
      }
    }
    plan.add(PlanEntry(offset, chunk.size, chunk.sha256, piece));
    offset += chunk.size;
  }
  return plan;
}

/// A range to read: the file's bytes [start] to [end], inclusive.
final class ByteRange {
  /// The first byte.
  final int start;

  /// The last byte.
  final int end;

  /// A range.
  const ByteRange(this.start, this.end);

  /// The `Range` header's value: `bytes=start-end`.
  String get header => 'bytes=$start-$end';

  @override
  bool operator ==(Object other) =>
      other is ByteRange && other.start == start && other.end == end;

  @override
  int get hashCode => Object.hash(start, end);

  @override
  String toString() => header;
}

/// The ranges a client asks for: the chunks to read, neighbours that touch
/// joined, a range at most [limit] bytes long (0: no limit).
List<ByteRange> rangesOf(List<PlanEntry> plan, [int limit = 0]) {
  final out = <ByteRange>[];
  for (final entry in plan) {
    if (entry.piece.fromSeed) {
      continue;
    }
    final end = entry.offset + entry.length - 1;
    if (out.isNotEmpty) {
      final last = out.last;
      if (entry.offset == last.end + 1 &&
          (limit == 0 || end + 1 - last.start <= limit)) {
        out[out.length - 1] = ByteRange(last.start, end);
        continue;
      }
    }
    out.add(ByteRange(entry.offset, end));
  }
  return out;
}

/// The bytes of the range `start..end` (inclusive) of the file, exactly those.
typedef ReadRange = Future<Uint8List> Function(int start, int end);

/// Gives [write] the file an index describes, piece by piece in order: each
/// chunk from a seed or from a range [read] gives, its SHA-256 checked as it
/// comes (L-22.3-2); then the whole file's size and SHA-256, checked against
/// [sha256] and [size]. [write] receives nothing past the file's size
/// (L-22.3-3). [plan] is [deltaPlan]'s when `null`.
///
/// The file is trusted only when this returns.
///
/// Throws an [IntegrityException] when a range, a chunk or the file does not
/// match: what was written is to be dropped and the file read whole
/// (L-22.3-4); any error of [read] or [write].
Future<void> assemble(
  ChunkList index,
  List<Uint8List> seeds,
  List<PlanEntry>? plan,
  ReadRange read,
  Future<void> Function(Uint8List piece) write,
  String sha256,
  int size,
) async {
  if (index.size != size || index.sha256 != sha256) {
    throw _refused('the index of another file');
  }
  final steps = plan ?? deltaPlan(index, seeds);
  final ranges = rangesOf(steps, rangeLimit);
  var nextRange = 0;
  final whole = Sha256Sink();
  var written = 0;
  ({int start, Uint8List data})? held;
  for (final entry in steps) {
    final Uint8List? piece;
    final seed = entry.piece.seed;
    if (seed != null) {
      piece = seed < seeds.length
          ? _span(seeds[seed], entry.piece.at, entry.length)
          : null;
      if (piece == null) {
        throw _refused('a chunk outside its seed');
      }
    } else {
      var current = held;
      final inside =
          current != null &&
          entry.offset >= current.start &&
          entry.offset < current.start + current.data.length;
      if (!inside) {
        if (nextRange >= ranges.length ||
            ranges[nextRange].start != entry.offset) {
          throw _refused("a range that is not the plan's");
        }
        final range = ranges[nextRange++];
        final data = await read(range.start, range.end);
        if (data.length != range.end - range.start + 1) {
          throw _refused(
            'the range ${range.start}-${range.end} gave ${data.length} bytes',
          );
        }
        current = (start: range.start, data: data);
        held = current;
      }
      piece = _span(current.data, entry.offset - current.start, entry.length);
      if (piece == null) {
        throw _refused('a chunk outside its range');
      }
    }
    if (piece.length != entry.length || sha256Hex(piece) != entry.sha256) {
      throw _refused('the chunk at ${entry.offset} does not match its SHA-256');
    }
    if (written + entry.length > size) {
      throw _refused("more bytes than the file's size");
    }
    whole.add(piece);
    await write(piece);
    written += entry.length;
  }
  if (written != size || whole.closeHex() != sha256.toLowerCase()) {
    throw _refused(
      'the file put together ($written bytes) does not match its sha256',
    );
  }
}

/// A file checked chunk by chunk as it comes (SPEC.md § 22.5): it gives a chunk
/// once it holds the whole of it and its SHA-256 is right, never before
/// (L-22.5-1, L-22.5-2). [checkedChunks] does it of a stream.
final class CheckedChunks {
  final List<ChunkEntry> _chunks;
  final String? _sha256;

  // The chunk that comes, what is held of it, and what was given before it.
  int _at = 0;
  Uint8List? _held;
  int _filled = 0;
  int _offset;
  final Sha256Sink _whole = Sha256Sink();

  /// A check of the file [index] describes.
  CheckedChunks(ChunkList index)
    : _chunks = index.chunks,
      _sha256 = index.sha256,
      _offset = 0;

  /// A check of the chunks of [index] that start from [start] on and before
  /// [end]: those of a part of the file, [start] a chunk's first byte.
  CheckedChunks.part(ChunkList index, int start, int end)
    : _chunks = _between(index.chunks, start, end),
      _sha256 = null,
      _offset = start;

  static List<ChunkEntry> _between(List<ChunkEntry> all, int start, int end) {
    final out = <ChunkEntry>[];
    var at = 0;
    for (final chunk in all) {
      if (at >= start && at < end) {
        out.add(chunk);
      }
      at += chunk.size;
    }
    return out;
  }

  /// Where the bytes given so far end, each checked: where to read on after a
  /// source failed.
  int get offset => _offset;

  /// Takes from [data], from [at] on, what the chunk that comes lacks: the
  /// chunk once it is whole and right, else `null`, and where to go on in
  /// [data].
  ///
  /// Throws an [IntegrityException] for a chunk that does not match, of which
  /// nothing is given (L-22.5-4), and for more bytes than the file's: read on
  /// from [offset], elsewhere.
  (Uint8List?, int) take(List<int> data, int at) {
    if (_at == _chunks.length) {
      throw _refused("more bytes than the file's size");
    }
    final entry = _chunks[_at];
    final held = _held ??= Uint8List(entry.size);
    final n = min(entry.size - _filled, data.length - at);
    held.setRange(_filled, _filled + n, data, at);
    _filled += n;
    if (_filled < entry.size) {
      return (null, at + n);
    }
    forget();
    if (sha256Hex(held) != entry.sha256) {
      throw _refused('the chunk at $_offset does not match its SHA-256');
    }
    _whole.add(held);
    _offset += entry.size;
    _at++;
    return (held, at + n);
  }

  /// Forgets what is held of a chunk that did not come whole.
  void forget() {
    _held = null;
    _filled = 0;
  }

  /// Where the chunks that hold the next [limit] bytes end, one chunk at least.
  int endOf(int limit) {
    var end = _offset;
    for (var i = _at; i < _chunks.length && end - _offset < limit; i++) {
      end += _chunks[i].size;
    }
    return end;
  }

  /// Checks that the whole file came and is the index's; once.
  ///
  /// Throws an [IntegrityException] when it is not: what was installed of it is
  /// to be undone (L-22.5-3).
  void finish() {
    if (_at < _chunks.length || _filled > 0) {
      throw _refused('the file stops after $_offset bytes');
    }
    if (_sha256 != null && _whole.closeHex() != _sha256) {
      throw _refused('the file its chunks make does not match its sha256');
    }
  }
}

/// The file [index] describes, from the bytes [file] gives of it, a checked
/// chunk at a time, for an installer that takes it as it comes (SPEC.md
/// § 22.5). Nothing is final before the stream is done: only then was the whole
/// file checked too (L-22.5-3).
///
/// The stream ends with an [IntegrityException] for a chunk that does not match,
/// of which nothing is given (L-22.5-4), for a file of another size, and at the
/// end for one that is not its document's; with any error of [file].
/// `Client.readChecked` reads on from another source instead.
Stream<Uint8List> checkedChunks(
  ChunkList index,
  Stream<List<int>> file,
) async* {
  final check = CheckedChunks(index);
  await for (final data in file) {
    for (var at = 0; at < data.length;) {
      final (chunk, next) = check.take(data, at);
      at = next;
      if (chunk != null) {
        yield chunk;
      }
    }
  }
  check.finish();
}
