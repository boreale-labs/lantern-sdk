// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The SQLite file the stores share the handling of: private on creation,
/// versioned by `user_version`, one write transaction at a time.
library;

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:sqlite3/sqlite3.dart';

/// Thrown for a file written by a newer version, whose schema this one does
/// not know: it is left as it is.
final class StoreSchemaException implements Exception {
  /// What the file keeps: `activity`, `messages` or `telemetry`.
  final String what;

  /// The file's schema.
  final int found;

  /// The newest schema this version knows.
  final int known;

  /// A file of schema [found], where [known] is the newest known.
  const StoreSchemaException(this.what, {required this.found, this.known = 1});

  @override
  String toString() =>
      'StoreSchemaException: this $what file is of schema $found, newer than '
      'the $known this version knows: it is left as it is';
}

/// How long an opening or a write waits for another one.
const Duration _patience = Duration(seconds: 5);

/// One SQLite file of a store, over one connection.
final class StoreFile {
  final Database _db;

  StoreFile._(this._db);

  /// Opens [path], and makes [tables] in a file that has none, then each of
  /// [added], by the last table it makes, in one without that table: those came
  /// after, and an older version does not know and does not read them, so that
  /// the schema stays.
  factory StoreFile.open(
    String path, {
    required String what,
    required int schema,
    required String tables,
    Map<String, String> added = const {},
  }) {
    if (path.contains('\u0000')) {
      throw ArgumentError.value(path, 'path', 'a name with a null character');
    }
    // Absolute: SQLite reads `:memory:` and `file:…` otherwise than as names
    final name = File(path).absolute.path;
    _createPrivate(name);
    final file = StoreFile._(sqlite3.open(name, mode: OpenMode.readWrite));
    try {
      file._prepare(what, schema, tables, added);
    } on Object {
      file.close();
      rethrow;
    }
    return file;
  }

  void _prepare(
    String what,
    int schema,
    String tables,
    Map<String, String> added,
  ) {
    int version() {
      final found = _db.userVersion;
      if (found > schema) {
        throw StoreSchemaException(what, found: found, known: schema);
      }
      return found;
    }

    // None of these writes: a file of a newer version is still as it was when
    // it is refused. In WAL, NORMAL syncs at checkpoints, not at each commit: a
    // crash may lose the last commits but never corrupts the file.
    _db
      ..execute('PRAGMA busy_timeout = ${_patience.inMilliseconds}')
      ..execute('PRAGMA synchronous = NORMAL')
      ..execute('PRAGMA foreign_keys = ON');
    version();
    _writeAhead();
    write(() {
      // Read again under the lock: another process may just have made them
      if (version() == 0) {
        _db
          ..execute(tables)
          ..userVersion = schema;
      }
      for (final MapEntry(key: last, value: sql) in added.entries) {
        if (select('SELECT 1 FROM sqlite_master WHERE name = ?', [
          last,
        ]).isEmpty) {
          _db.execute(sql);
        }
      }
    });
  }

  /// Turns the write-ahead log on. SQLite refuses at once, whatever the busy
  /// timeout, when another connection turns it on or makes its tables at the
  /// same moment: it is tried again.
  void _writeAhead() {
    final waited = Stopwatch()..start();
    while (true) {
      try {
        _db.execute('PRAGMA journal_mode = WAL');
        return;
      } on SqliteException catch (e) {
        if (e.resultCode != SqlError.SQLITE_BUSY ||
            waited.elapsed > _patience) {
          rethrow;
        }
      }
      sleep(const Duration(milliseconds: 10));
    }
  }

  /// Everything [change] does, or nothing: a write transaction taken at once.
  T write<T>(T Function() change) {
    _db.execute('BEGIN IMMEDIATE');
    try {
      final result = change();
      _db.execute('COMMIT');
      return result;
    } on Object {
      // Some failures (a full disk) have already undone it
      if (!_db.autocommit) {
        _db.execute('ROLLBACK');
      }
      rethrow;
    }
  }

  /// Runs one statement.
  void execute(String sql, [List<Object?> parameters = const []]) =>
      _db.execute(sql, parameters);

  /// The rows of a query.
  List<StoreRow> select(String sql, [List<Object?> parameters = const []]) => [
    for (final row in _db.select(sql, parameters)) StoreRow._(row.values),
  ];

  /// Runs one statement, and says how many rows it changed.
  int change(String sql, [List<Object?> parameters = const []]) {
    _db.execute(sql, parameters);
    return _db.updatedRows;
  }

  /// The `seq` of the row just inserted.
  int get lastSeq => _db.lastInsertRowId;

  /// Closes the file. Closing it again does nothing.
  void close() => _db.close();
}

/// A row, whose columns are read by their place and checked: the file may
/// have been written by something else.
extension type StoreRow._(List<Object?> _values) {
  /// A text, or `null` for anything else.
  String? textOrNull(int at) => switch (_values[at]) {
    final String text => text,
    _ => null,
  };

  /// A text.
  String text(int at) =>
      textOrNull(at) ?? (throw FormatException('column $at is not a text'));

  /// Bytes.
  Uint8List bytes(int at) => switch (_values[at]) {
    final Uint8List bytes => bytes,
    _ => throw FormatException('column $at is not bytes'),
  };

  /// An integer.
  int integer(int at) => switch (_values[at]) {
    final int value => value,
    _ => throw FormatException('column $at is not an integer'),
  };

  /// An integer, or `null` when there is none.
  int? integerOrNull(int at) => _values[at] == null ? null : integer(at);

  /// Words, a space between them.
  List<String> words(int at) => [
    for (final word in text(at).split(' '))
      if (word.isNotEmpty) word,
  ];

  /// A date as Unix seconds, or `null` when there is none.
  int? timeOrNull(int at) => switch (textOrNull(at)) {
    final String text => readTime(text),
    _ => null,
  };

  /// A date as Unix seconds.
  int time(int at) => readTime(text(at));
}

/// Unix seconds as the files write them (`2026-10-10T12:00:00Z`), which sort
/// as the dates do.
String writeTime(int unix) {
  final text = DateTime.fromMillisecondsSinceEpoch(
    unix * 1000,
    isUtc: true,
  ).toIso8601String();
  return '${text.substring(0, text.length - '.000Z'.length)}Z';
}

/// A date of a file as Unix seconds.
int readTime(String text) =>
    (DateTime.parse(text).millisecondsSinceEpoch / 1000).floor();

/// Makes the file when it is not there, readable by its owner alone. A link in
/// its place is refused: SQLite would open, or make, what it points to.
void _createPrivate(String path) {
  if (Platform.isWindows) {
    try {
      File(path).createSync(exclusive: true);
      return;
    } on PathExistsException {
      // Looked at below
    }
  } else if (_createExclusive(path)) {
    return;
  }
  switch (FileSystemEntity.typeSync(path, followLinks: false)) {
    case FileSystemEntityType.file:
      return;
    case FileSystemEntityType.notFound:
      throw FileSystemException('The store cannot be created', path);
    default:
      throw FileSystemException(
        'It is a link or not a file: a store is not opened there',
        path,
      );
  }
}

/// `open(2)` with the mode 0600, which `dart:io` has no way to ask for;
/// `false` when it did not make the file. It follows no link.
///
/// The descriptor stays open, one for each file made: on Unix, closing it would
/// drop the locks that another isolate of this process has just taken on the
/// file.
bool _createExclusive(String path) {
  final open = DynamicLibrary.process()
      .lookupFunction<
        Int Function(Pointer<Utf8>, Int, VarArgs<(UnsignedInt,)>),
        int Function(Pointer<Utf8>, int, int)
      >('open');
  // O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, which Darwin numbers otherwise
  final flags = Platform.isMacOS || Platform.isIOS
      ? 0x1 | 0x200 | 0x800 | 0x1000000
      : 0x1 | 0x40 | 0x80 | 0x80000;
  return using(
    (arena) =>
        open(path.toNativeUtf8(allocator: arena), flags, 384 /* 0600 */) >= 0,
  );
}
