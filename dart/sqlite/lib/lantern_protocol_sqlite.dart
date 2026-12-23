// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a Lantern server keeps in SQLite files: [SqliteActivity] is the
/// `ActivityStore`, [SqliteMessages] the `MessageStore` and [SqliteTelemetry]
/// the `TelemetryStore` that survive a restart. The files are those of the Python, TypeScript, Rust and Go
/// libraries: a server may be written again in another language and keep its
/// own.
///
/// A file is made readable by its owner alone (but on Windows, where it takes
/// the folder's rights), and carries the schema it was written with
/// (`user_version`): one of a newer version is refused
/// ([StoreSchemaException]) and left as it is.
///
/// A package of its own, so that an application that keeps nothing in SQLite
/// neither downloads nor contains it.
library;

export 'src/activity.dart';
export 'src/file.dart' show StoreSchemaException;
export 'src/messages.dart';
export 'src/telemetry.dart';
