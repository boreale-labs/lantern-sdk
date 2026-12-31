# lantern_protocol_sqlite (Dart)

What a [Lantern](https://lantern.boreale.dev/) server keeps across a restart, for
the server of [`lantern_protocol`](../README.md):

| Store | What it keeps | SPEC.md |
| --- | --- | --- |
| `SqliteAccounts` | the accounts, their devices (a token's hash, never the token) and their invitations | § 5.1, § 5.5, § 5.7, § 5.11 |
| `SqliteRequests` | the requests for games | § 11 |
| `SqliteSync` | the sync data | § 20 |
| `SqliteEvents` | the events, for the clients that come back | § 18 |
| `SqliteJournal` | the changes of a library, for the clients that come back | § 6.4, § 7.3 |
| `FileSaves` | the save backups, what each was made from, and the uploads under way: a folder, not a SQLite file | § 9, § 9.6 |
| `FileAppBackups` | the apps' own backups, encrypted by the devices: a folder, not a SQLite file | § 9.5 |
| `SqliteOffline` | the permits it signed, and what it took back | § 27 |
| `SqliteGroups` | the sealed documents one account's devices leave each other | § 28 |
| `SqliteActivity` | what the accounts' devices did | § 5.8 |
| `SqliteMessages` | their messages with the administrators | § 5.9 |
| `SqliteTelemetry` | what their consoles say of themselves | § 5.10 |

```dart
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';

final accounts = SqliteAccounts.open('accounts.sqlite3');
final requests = SqliteRequests.open('requests.sqlite3');
final sync = SqliteSync.open('sync.sqlite3');
final events = SqliteEvents.open('events.sqlite3');
final journal = SqliteJournal.open('journal.sqlite3');
final activity = SqliteActivity.open('activity.sqlite3');
final messages = SqliteMessages.open('messages.sqlite3');
final telemetry = SqliteTelemetry.open('telemetry.sqlite3');
final offline = SqliteOffline.open('offline.sqlite3');
final groups = SqliteGroups.open('groups.sqlite3');
final library = MemoryLibrary('/api/lantern', log: journal);
final server = LanternServer(
  library,
  ServerOptions(
    uid: uid,
    name: 'Lea\'s shelf',
    // The accounts, the tokens and the administration, in one file
    auth: ServerAuth(accounts, accounts, admin: accounts),
    requests: requests,
    sync: sync,
    // The secret seals the events' ids: 32 random bytes, kept with the files
    events: EventOptions(store: events),
    secret: secret,
    saves: SaveOptions(await FileSaves.open('saves')),
    appBackups: AppBackupOptions(
      await FileAppBackups.open('app-backups'),
      mode: AppBackupsMode.open,
    ),
    peers: PeersOptions(seed: seed), // its key signs the permits too
    offline: OfflineOptions(store: offline),
    groups: groups,
    activity: activity,
    messages: messages,
    telemetry: telemetry,
    telemetrySettings: const TelemetrySettings(uses: ['view']),
  ),
);
// Once the server has stopped; the folders have nothing to close
for (final close in [
  accounts.close,
  requests.close,
  sync.close,
  events.close,
  offline.close,
  journal.close,
  activity.close,
  messages.close,
  telemetry.close,
  groups.close,
]) {
  close();
}
```

- **The same files as Python's**, and as those of the other languages that have
  such a store. A server may be written again in another language and keep its
  own.
- **One file for the accounts**: a device belongs to an account of the same file.
  Deleting the account takes its devices and invitations, and cutting its scopes
  back cuts theirs, for good. `setRatingCap` gives an account a rating cap, and
  `setSuspended` holds one device back without unpairing it; one that another
  library held back stays so. A held device that signs out leaves its key in
  the file (`Holds`: `holds()`, `releaseHold()`), which is not paired again
  until released or the account deleted. Why an account (`suspendUser`) or a
  device (`setSuspended`) is suspended stays in the file too, and a hold ends
  with its suspension's `until`: the columns are added at the next open of a
  file without them, without a new schema. A revocation is on the disk before the
  call returns.
- **Private**: a file is made readable by its owner alone (on Windows, it takes
  the folder's rights). A link in its place is refused, or replaced in the folders
  of `FileSaves` and `FileAppBackups`, never followed.
- **Versioned**: a file written by a newer version is refused
  (`StoreSchemaException`) and left as it is. A file of `SqliteMessages` from before
  the messages' blocks, images, buttons and chosen consoles gains their tables and
  keeps its schema, so an older version still opens it; so does one of
  `SqliteTelemetry` from before the rankings; one of `SqliteAccounts` of
  schema 1 becomes one of schema 2. An `index.json` of a newer
  schema, in a folder, reads as no backup, is never written over, and every write answers 503.
- **Erased for good**: `SqliteTelemetry` and `SqliteEvents` overwrite what they
  erase, in their file and in its journal. Keep their files out of backups: a copy
  would hold what its user erased.
- **Events that outlive the server**: a client that comes back with the last id it
  read gets what it missed, as long as `EventOptions.keep` events have not come
  since. Give `ServerOptions.secret` the same bytes each time, or its ids are
  refused; servers over one file each send what the others write, within
  `poll` (200 ms).
- **Changes that outlive the server**: with `SqliteJournal` as the `log` of a
  `MemoryLibrary`, a client's `since` token stays good after a restart (the same
  `ServerOptions.secret` each time). Give each app the same `id` at each start,
  and `record` as `removed` those that went while the server was stopped. Each
  start records its apps again: `keep` (10,000 changes) has to be more than a few
  times their number, or an older token answers 410 and the client reads the
  library again. A library of your own answers `Journal` from the same store.
- **Uploads that outlive the server**: one that was under way goes on from where it
  stood, until it expires.
- **Shared**: several processes, and several isolates, may open the same SQLite
  file, and make it at the same moment (a folder is one server's at a time). A call works at once on the isolate that makes
  it, and waits up to five seconds for another one that writes.

SQLite comes with [`sqlite3`](https://pub.dev/packages/sqlite3), whose build hook
brings the library for the system the program is built for (its documentation
says how to use the system's own). It is a package apart so that an application
that does not use it neither downloads nor contains SQLite.

It is not on pub.dev yet. Take it from this repository, with
`lantern_protocol` at the same commit:

```yaml
dependencies:
  lantern_protocol:
    git:
      url: https://github.com/boreale-labs/lantern-sdk
      ref: <commit>
      path: dart
  lantern_protocol_sqlite:
    git:
      url: https://github.com/boreale-labs/lantern-sdk
      ref: <commit>
      path: dart/sqlite
```
