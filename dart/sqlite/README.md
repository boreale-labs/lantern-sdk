# lantern_protocol_sqlite (Dart)

What a [Lantern](https://lantern.boreale.dev/) server keeps across a restart,
in SQLite files: `SqliteActivity`, what the accounts' devices did (SPEC.md
§ 5.8), `SqliteMessages`, their messages with the administrators (§ 5.9), and
`SqliteTelemetry`, what their consoles say of themselves (§ 5.10), for the server of [`lantern_protocol`](../README.md).

```dart
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';

final activity = SqliteActivity.open('activity.sqlite3');
final messages = SqliteMessages.open('messages.sqlite3');
final telemetry = SqliteTelemetry.open('telemetry.sqlite3');
final server = LanternServer(
  library,
  ServerOptions(
    uid: uid,
    name: 'Lea\'s shelf',
    auth: auth,
    activity: activity,
    messages: messages,
    telemetry: telemetry,
    telemetrySettings: const TelemetrySettings(uses: ['view']),
  ),
);
// Once the server has stopped
activity.close();
messages.close();
telemetry.close();
```

- **The same files as the other languages'**: those of the Python, TypeScript,
  Rust and Go stores. A server may be written again in another language and
  keep its own.
- **Private**: a file is made readable by its owner alone (on Windows, it takes
  the folder's rights). A link in its place is refused.
- **Versioned**: a file written by a newer version is refused
  (`StoreSchemaException`) and left as it is. A file of `SqliteMessages` from before
  the messages' blocks, images, buttons and chosen consoles gains their tables and
  keeps its schema, so an older version still opens it.
- **Erased for good**: `SqliteTelemetry` overwrites what it erases, in its file
  and in its journal. Keep its file out of backups: a copy would hold what its
  user erased.
- **Shared**: several processes, and several isolates, may open the same file,
  and make it at the same moment. A call works at once on the isolate that makes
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

Accounts, tokens, requests, saves and sync have no SQLite store in Dart yet: the
application implements their interfaces over its own database.
