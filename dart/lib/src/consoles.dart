// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The console a package is made for, where a platform has several (SPEC.md
/// § 6.1 `consoles`, § 8.2 `console_packages`, Annex A.1: `switch1` and
/// `switch2`).
///
/// A client that knows its own console asks before it downloads, and again
/// once it holds the file, which has the last word (L-6.1-14, L-6.1-15):
///
/// ```dart
/// final package = pickForConsole(entry, 'switch2');
/// if (consoleCheck(package.consoles, 'switch2') == ConsoleCheck.other) {
///   // say so, then refuse or let the user choose
/// }
/// await client.downloadPackage(entry, package, sink);
/// final stated = programConsole(head); // the file's first bytes
/// if (consoleCheck(package.consoles, 'switch2', stated: stated) ==
///     ConsoleCheck.other) {
///   // say so before it installs
/// }
/// ```
///
/// A package that names no console is one whose console is not known: nothing
/// is said, and it installs as before (L-6.1-12). A name this library does not
/// know is another console's (L-6.1-13).
library;

import 'generated/models.dart' show Homebrew, Package;
import 'limits.dart' as limits;

/// A console's name (SPEC.md § 6.1).
final RegExp consoleName = RegExp(r'^[a-z0-9][a-z0-9-]{0,31}$');

/// The first bytes of a program [programConsole] reads.
const int programHead = 4096;

/// What a client says of a package before it installs it.
enum ConsoleCheck {
  /// Nothing: the package names no console, or the client cannot tell its own.
  unsaid,

  /// It is made for this console.
  listed,

  /// It is made for another console: the client says so.
  other,
}

int _word(List<int> data, int at) =>
    data[at] |
    data[at + 1] << 8 |
    data[at + 2] << 16 |
    data[at + 3] * 0x1000000;

bool _tag(List<int> data, int at, String tag) {
  if (at + tag.length > data.length) {
    return false;
  }
  for (var i = 0; i < tag.length; i++) {
    if (data[at + i] != tag.codeUnitAt(i)) {
      return false;
    }
  }
  return true;
}

/// The console a Switch program (`.nro`, `.ovl`) states, from its first
/// [programHead] bytes: `switch1`, `switch2`, or `null` when it states none, as
/// most programs of the first Switch do (Annex A.1): never read `null` as
/// `switch1`.
String? programConsole(List<int> head) {
  final data = head.length > programHead ? head.sublist(0, programHead) : head;
  if (data.length < 0x80 || !_tag(data, 0x10, 'NRO0')) {
    return null;
  }
  final mod = _word(data, 4);
  if (!_tag(data, mod, 'MOD0')) {
    return null;
  }
  for (var i = 0; i < 8; i++) {
    final at = mod + 0x1c + i * 12;
    if (at + 12 <= data.length && _tag(data, at, 'OUN0')) {
      return switch (_word(data, at + 4)) {
        1 => 'switch1',
        2 => 'switch2',
        _ => null,
      };
    }
    if (!_tag(data, at, 'LNY')) {
      return null;
    }
  }
  return null;
}

/// The [consoles] an app or a package gives, or `null` when it gives none that
/// a client can read (absent, empty, too many, or a name not of its form): not
/// known, never the platform's first console (L-6.1-12).
List<String>? consolesOf(List<String>? consoles) =>
    consoles == null ||
        consoles.isEmpty ||
        consoles.length > limits.consoles ||
        !consoles.every(consoleName.hasMatch)
    ? null
    : consoles;

/// What a client on the console [mine] says of an app or a homebrew's package
/// whose `consoles` are [consoles]. [mine] `null`: it cannot tell its own
/// console, and says nothing. [stated]: what the file it received states
/// ([programConsole]), which holds over the field (L-6.1-15); `null` before the
/// download, or when the file states nothing.
ConsoleCheck consoleCheck(
  List<String>? consoles,
  String? mine, {
  String? stated,
}) {
  final named = stated == null ? consolesOf(consoles) : [stated];
  if (mine == null || named == null) {
    return ConsoleCheck.unsaid;
  }
  return named.contains(mine) ? ConsoleCheck.listed : ConsoleCheck.other;
}

/// The package of a homebrew that a client on the console [mine] takes
/// (L-8.2-13): of `package` and `console_packages`, the one that lists it, else
/// `package`, which [consoleCheck] then speaks of.
Package pickForConsole(Homebrew entry, String? mine) {
  if (mine != null) {
    for (final p in [entry.package, ...?entry.consolePackages]) {
      if (consolesOf(p.consoles)?.contains(mine) ?? false) {
        return p;
      }
    }
  }
  return entry.package;
}
