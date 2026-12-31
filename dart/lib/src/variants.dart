// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Packages a device cannot use, and variants of one game (SPEC.md § 6.1, Annex
/// A.1 and B.15): whether a client installs an app, the update an installed app
/// already includes, which variant it prefers by default, and the `requires`
/// of a Switch `.nsp` stored with the firmware's compression layer.
library;

import 'dart:convert' show utf8;

import 'consoles.dart' show ConsoleCheck, consoleCheck;
import 'generated/models.dart' show App;

/// At most this many tokens in an app's `requires` (§ 6.1).
const int requiresMax = 8;

/// At most this many entries in an app's `includes` (§ 6.1).
const int includesMax = 16;

/// At most this many words in a missing request's `formats` or `satisfies` (§ 6.3).
const int wordsMax = 16;

/// What a Switch `.nsp` stored with the firmware's compression layer takes (Annex A.1).
const List<String> switchLz4Requires = <String>['fs-compression', 'sigpatch'];

/// A package format (SPEC.md § 6.1): the words of `formats`, and of the listing's `format` filter.
final RegExp formatWord = RegExp(r'^[a-z0-9]{1,16}$');

/// A token of an app's `requires` (SPEC.md § 6.1), and of a request's `satisfies`.
final RegExp requiresToken = RegExp(r'^[a-z0-9][a-z0-9-]{0,31}$');

/// Whether a client installs an app, and if not why.
sealed class InstallDecision {
  const InstallDecision();
}

/// The client installs it.
final class Install extends InstallDecision {
  /// The client installs it.
  const Install();
}

/// The client cannot: the reasons are those of the reference client.
final class Unavailable extends InstallDecision {
  /// Why not.
  final List<String> reasons;

  /// The client cannot install it, for [reasons].
  const Unavailable(this.reasons);
}

/// Whether an update that an installed app `includes`, at its version or above,
/// is [app] (L-6.1-5): only an app of type `update` is ever one.
bool included(App app, List<App> installed) =>
    app.type == 'update' &&
    installed.any(
      (other) => (other.includes ?? const []).any(
        (i) => i.appId == app.appId && i.versionCode >= app.versionCode,
      ),
    );

/// Whether a client installs [app] (SPEC.md § 6.1). [formats]: the package
/// formats the client knows; [satisfies]: the `requires` tokens it knows and the
/// device provides; [installed]: the apps the device has installed. A format or
/// a token the client does not know is refused as one it cannot satisfy
/// (L-6.1-3, L-6.1-4), and so is an update that an installed app includes
/// (L-6.1-5).
InstallDecision installDecision(
  App app,
  Iterable<String> formats,
  Iterable<String> satisfies,
  List<App> installed,
) {
  final known = formats.toSet();
  final provided = satisfies.toSet();
  final reasons = <String>[];
  if (!known.contains(app.format)) {
    reasons.add("format '${app.format}'");
  }
  for (final token in app.requires ?? const <String>[]) {
    if (!provided.contains(token)) {
      reasons.add("requires '$token'");
    }
  }
  if (included(app, installed)) {
    reasons.add('already included by an installed app');
  }
  return reasons.isEmpty ? const Install() : Unavailable(reasons);
}

/// The variant a client installs by default among apps that share an `app_id`
/// and a `version_code` (Annex B.15): on the device's [console] (`switch2`;
/// `null` when the client cannot tell), one whose `consoles` lists it, then one
/// without `consoles`, then the others (which [consoleCheck] warns of); among
/// those, the fewest `requires`, then the smallest `size`, then the smaller
/// `id`, so that two clients agree. `null` for no variant.
App? preferVariant(List<App> variants, {String? console}) {
  App? best;
  for (final app in variants) {
    if (best == null || _before(app, best, console)) {
      best = app;
    }
  }
  return best;
}

int _consoleRank(App app, String? console) =>
    switch (consoleCheck(app.consoles, console)) {
      ConsoleCheck.listed => 0,
      ConsoleCheck.unsaid => 1,
      ConsoleCheck.other => 2,
    };

bool _before(App a, App b, String? console) {
  final byConsole = _consoleRank(
    a,
    console,
  ).compareTo(_consoleRank(b, console));
  if (byConsole != 0) return byConsole < 0;
  final byRequires = (a.requires?.length ?? 0).compareTo(
    b.requires?.length ?? 0,
  );
  if (byRequires != 0) return byRequires < 0;
  final bySize = a.size.compareTo(b.size);
  if (bySize != 0) return bySize < 0;
  return _compareBytes(a.id, b.id) < 0;
}

// Ids are compared as UTF-8 bytes (code points), as the other languages do
int _compareBytes(String a, String b) {
  final x = a.runes.toList(), y = b.runes.toList();
  final n = x.length < y.length ? x.length : y.length;
  for (var i = 0; i < n; i++) {
    if (x[i] != y[i]) return x[i] - y[i];
  }
  return x.length - y.length;
}

/// The `requires` of a package a toolkit finds by its file name (Annex A.1): a
/// Switch `.nsp` whose name holds `[LZ4]` (any case) is stored with the
/// firmware's compression layer and takes fs-compression and sigpatch; `null`
/// for any other file.
List<String>? requiresOfName(String platform, String fileName) {
  final slash = fileName.lastIndexOf('/');
  final name = (slash < 0 ? fileName : fileName.substring(slash + 1))
      .toLowerCase();
  if (platform == 'switch' && name.endsWith('.nsp') && name.contains('[lz4]')) {
    return List<String>.of(switchLz4Requires);
  }
  return null;
}

/// `requires` without duplicates, in order (§ 6.1).
List<String> uniqueTokens(List<String> tokens) {
  final seen = <String>{};
  return [
    for (final t in tokens)
      if (seen.add(t)) t,
  ];
}

/// A file on FAT32 holds 4 GiB - 1 bytes at most (Annex A.1, L-A.1-4).
const int nupPart = 4294967295;

/// A file a client writes for a `nup`: its path on the card and its size.
final class NupFile {
  /// A file of [size] bytes at [path].
  const NupFile(this.path, this.size);

  /// Where the file goes on the card.
  final String path;

  /// How many bytes it holds.
  final int size;

  @override
  bool operator ==(Object other) =>
      other is NupFile && other.path == path && other.size == size;

  @override
  int get hashCode => Object.hash(path, size);

  @override
  String toString() => 'NupFile($path, $size)';
}

// What a file system forbids in a name (L-A.1-2): / \ : " * ? < > | and control characters.
final RegExp _nupForbidden = RegExp(r'[/\\:"*?<>|\x00-\x1f\x7f]');

String _trimDotsAndSpaces(String text) =>
    text.replaceAll(RegExp(r'^[ .]+|[ .]+$'), '');

/// The formats a client may place for a launcher (L-A.1-7).
const List<String> launcherFormats = <String>['nsp', 'nsz', 'xci', 'xcz'];

// [title] as a file name of [budget] bytes at most (L-A.1-2): `game` when
// nothing is left.
String _fileName(String title, int budget) {
  final name = _trimDotsAndSpaces(
    title.replaceAll(_nupForbidden, ''),
  ).runes.toList();
  while (name.isNotEmpty &&
      utf8.encode(String.fromCharCodes(name)).length > budget) {
    name.removeLast();
  }
  final clean = _trimDotsAndSpaces(String.fromCharCodes(name));
  return clean.isEmpty ? 'game' : clean;
}

// [base], or when [split] its parts: `base.001`, `.002`…, or `base/00`, `01`…
// ([asFolder]).
List<NupFile> _placed(String base, int size, bool split, bool asFolder) {
  if (!split) return [NupFile(base, size)];
  final parts = <NupFile>[];
  var left = size;
  for (var n = 0; left > 0; n++) {
    final take = left < nupPart ? left : nupPart;
    final path = asFolder
        ? '$base/${n.toString().padLeft(2, '0')}'
        : '$base.${(n + 1).toString().padLeft(3, '0')}';
    parts.add(NupFile(path, take));
    left -= take;
  }
  return parts;
}

/// Where a client writes a `nup` and in which parts (Annex A.1): one file
/// `/Games/<name> [<app_id>][v<version_code>].nup`, or on FAT32 ([fat32]) a
/// file over [nupPart] bytes in parts of at most that many bytes, `….nup.001`,
/// `….nup.002` and so on, in order (L-A.1-2, L-A.1-4). With [asFolder] the
/// parts are `….nup/00`, `01` and so on, in a folder of that name, for a
/// launcher that reads no `.001`. `<name>` is [title] without the characters
/// the file systems forbid, the spaces and dots at its ends trimmed, and cut so
/// that every name stays under 255 bytes (`game` when nothing is left). The
/// file is written as `<path>.part` first (the folder itself, in that form) and
/// renamed once its SHA-256 is checked (L-A.1-3, not in this list).
List<NupFile> nupFiles(
  String title,
  String appId,
  int versionCode,
  int size, {
  required bool fat32,
  bool asFolder = false,
}) {
  final suffix = ' [$appId][v$versionCode].nup';
  final split = fat32 && size > nupPart;
  final extra = split ? (asFolder ? '.part' : '.001').length : 0;
  final name = _fileName(title, 255 - utf8.encode(suffix).length - extra);
  return _placed('/Games/$name$suffix', size, split, asFolder);
}

/// Whether a client may place [app] in a launcher's folder instead of
/// installing it (Annex A.1, L-A.1-7): only where it cannot install
/// ([canInstall] false), an `nsp`, `nsz`, `xci` or `xcz` of the first Switch
/// with no `requires`.
bool launcherPlaceable(App app, {required bool canInstall}) {
  final consoles = app.consoles;
  return !canInstall &&
      launcherFormats.contains(app.format) &&
      (app.requires?.isEmpty ?? true) &&
      app.appId.startsWith('01') &&
      (consoles == null || consoles.isEmpty || consoles.contains('switch1'));
}

/// Where a client places a package for a launcher (Annex A.1, L-A.1-8 to
/// L-A.1-11): one file `<folder>/<name> [<app_id>][v<version_code>].<format>`,
/// or on FAT32 a file over [nupPart] bytes in parts, `….001`, `….002` and so
/// on, or with [asFolder] `00`, `01`… in a folder of that name, whichever the
/// launcher reads. [folder] is the one the user agreed to, [title] the base
/// game's, for its updates and add-ons too. What is written keeps `.part` until
/// the SHA-256 of the whole file is checked, which these paths do not show.
List<NupFile> launcherFiles({
  required String folder,
  required String title,
  required String appId,
  required int versionCode,
  required String format,
  required int size,
  required bool fat32,
  bool asFolder = false,
}) {
  final suffix = ' [$appId][v$versionCode].$format';
  final split = fat32 && size > nupPart;
  final extra = '.part'.length + (split && !asFolder ? '.001'.length : 0);
  final name = _fileName(title, 255 - utf8.encode(suffix).length - extra);
  var end = folder.length;
  while (end > 0 && folder[end - 1] == '/') {
    end--;
  }
  final base = '${folder.substring(0, end)}/$name$suffix';
  return _placed(base, size, split, asFolder);
}
