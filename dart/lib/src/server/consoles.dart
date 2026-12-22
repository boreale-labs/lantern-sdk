// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a server gives as a homebrew package's `consoles` (SPEC.md § 6.1,
/// § 8.2): what its file states, and nothing else (L-6.1-10).
library;

import 'dart:io' show RawZLibFilter;
import 'dart:typed_data';

import '../consoles.dart' show programConsole, programHead;
import '../profiles.dart' show profile;

const List<String> _programs = ['nro', 'ovl'];

/// The entries of an archive read at most.
const int _entriesMax = 65535;

final class _Member {
  final int method;
  final int packed;
  final int at;
  const _Member(this.method, this.packed, this.at);
}

/// The programs of a zip archive, from its central directory; `null` when it
/// is not one this reads (Zip64 included).
List<_Member>? _members(Uint8List zip) {
  final data = ByteData.sublistView(zip);
  int u16(int at) => data.getUint16(at, Endian.little);
  int u32(int at) => data.getUint32(at, Endian.little);
  var end = zip.length - 22;
  final first = end - 0xffff;
  while (end >= 0 && end >= first && u32(end) != 0x06054b50) {
    end--;
  }
  if (end < 0 || end < first) {
    return null;
  }
  final count = u16(end + 10);
  var at = u32(end + 16);
  if (count == _entriesMax) {
    return null;
  }
  final found = <_Member>[];
  for (var i = 0; i < count; i++) {
    if (at + 46 > zip.length || u32(at) != 0x02014b50) {
      return null;
    }
    final length = u16(at + 28);
    if (at + 46 + length > zip.length) {
      return null;
    }
    final name = String.fromCharCodes(
      zip,
      at + 46,
      at + 46 + length,
    ).toLowerCase();
    if (_programs.any((p) => name.endsWith('.$p'))) {
      found.add(_Member(u16(at + 10), u32(at + 20), u32(at + 42)));
    }
    at += 46 + length + u16(at + 30) + u16(at + 32);
  }
  return found;
}

/// The first [programHead] bytes of a member, or `null` when it cannot be
/// read.
List<int>? _head(Uint8List zip, _Member member) {
  final data = ByteData.sublistView(zip);
  if (member.at + 30 > zip.length ||
      data.getUint32(member.at, Endian.little) != 0x04034b50) {
    return null;
  }
  final start =
      member.at +
      30 +
      data.getUint16(member.at + 26, Endian.little) +
      data.getUint16(member.at + 28, Endian.little);
  final end = start + member.packed;
  if (end > zip.length) {
    return null;
  }
  if (member.method == 0) {
    return Uint8List.sublistView(
      zip,
      start,
      member.packed > programHead ? start + programHead : end,
    );
  }
  if (member.method != 8) {
    return null;
  }
  // Inflated as far as the head only: the whole may be anything
  final out = <int>[];
  final filter = RawZLibFilter.inflateFilter(raw: true);
  try {
    for (var at = start; at < end && out.length < programHead; at += 1024) {
      filter.process(zip, at, at + 1024 < end ? at + 1024 : end);
      while (out.length < programHead) {
        final chunk = filter.processed();
        if (chunk == null || chunk.isEmpty) {
          break;
        }
        out.addAll(chunk);
      }
    }
  } on FormatException {
    return null;
  }
  return out.length > programHead ? out.sublist(0, programHead) : out;
}

/// The console every program of a zip archive states; `null` when it holds
/// none, when one states nothing, or when they differ (L-8.2-10), and for what
/// is not an archive.
String? archiveConsole(List<int> data) {
  final zip = data is Uint8List ? data : Uint8List.fromList(data);
  final members = _members(zip);
  if (members == null || members.isEmpty) {
    return null;
  }
  final found = <String?>{};
  for (final member in members) {
    final head = _head(zip, member);
    found.add(head == null ? null : programConsole(head));
  }
  return found.length == 1 ? found.first : null;
}

/// The `consoles` of a homebrew's package of [platform] in [format], from the
/// bytes [data] of its file; `null` when the file states none, and on a
/// platform whose profile names no consoles (L-6.1-11). An application gives
/// it to the package it lists.
List<String>? packageConsoles(String platform, String format, List<int> data) {
  final known = profile(platform)?.consoles ?? const <String>[];
  if (known.isEmpty) {
    return null;
  }
  final stated = _programs.contains(format)
      ? programConsole(data)
      : format == 'zip'
      ? archiveConsole(data)
      : null;
  return stated != null && known.contains(stated) ? [stated] : null;
}
