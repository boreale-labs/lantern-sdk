// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a Lantern server keeps in files that survive a restart, in SQLite:
/// [SqliteAccounts] is the `Accounts`, the `AccountAdmin` and the `Tokens`,
/// [SqliteRequests] the `RequestStore`, [SqliteSync] the `SyncStore`,
/// [SqliteActivity] the `ActivityStore`, [SqliteMessages] the `MessageStore` and
/// [SqliteTelemetry] the `TelemetryStore`, [SqliteEvents] the `EventStore`,
/// [SqliteJournal] the `ChangeLog` of a library, [SqliteOffline] the
/// `OfflineStore`, [SqliteGroups] the `GroupStore`.
/// [FileSaves], the `SaveStore`, and [FileAppBackups], the `AppBackupStore`, are
/// folders. They are those of the Python library, and of
/// the others that have them: a server may be written again in another language
/// and keep its own.
///
/// A file is made readable by its owner alone (but on Windows, where it takes
/// the folder's rights), and carries the schema it was written with
/// (`user_version`): one of a newer version is refused
/// ([StoreSchemaException]) and left as it is.
///
/// A package of its own, so that an application that keeps nothing in SQLite
/// neither downloads nor contains it.
library;

export 'src/accounts.dart';
export 'src/activity.dart';
export 'src/app_backups.dart';
export 'src/events.dart';
export 'src/file.dart' show StoreSchemaException;
export 'src/groups.dart';
export 'src/journal.dart';
export 'src/messages.dart';
export 'src/offline.dart';
export 'src/requests.dart';
export 'src/saves.dart';
export 'src/sync.dart';
export 'src/telemetry.dart';
