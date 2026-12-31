// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The Lantern server toolkit: a [LanternServer] over a [LanternLibrary] the
/// application implements (or a [MemoryLibrary]), which answers the requests
/// whatever listens hands it. It needs `dart:io` (the answers are compressed
/// with its gzip, and with `package:libcompress`'s Brotli and Zstandard), so it
/// is not for the web; the client is.
///
/// What listens is `server_io.dart` (`dart:io`'s `HttpServer`) or `shelf.dart`
/// (a `shelf` handler).
library;

export 'src/documents.dart' show AppBackupParts;
export 'src/release.dart' show lanternVersion;
export 'src/server/about.dart' show ServerAbout;
export 'src/server/activity.dart';
export 'src/server/app_backups.dart';
export 'src/server/auth.dart';
export 'src/server/body.dart' show readLimited, readRequestBody;
export 'src/server/consoles.dart' show archiveConsole, packageConsoles;
export 'src/server/events.dart'
    show
        EventAudience,
        EventOptions,
        EventStore,
        HubEvent,
        MemoryEvents,
        eventScopes;
export 'src/server/groups.dart';
export 'src/server/holder.dart' hide awakeAndAsleep;
export 'src/server/library.dart';
export 'src/server/maintenance.dart' show PlannedMaintenance, ServerMaintenance;
export 'src/server/message.dart';
export 'src/server/message_parts.dart' show MessageParts;
export 'src/server/messages.dart'
    show
        MemoryMessages,
        MessageLimits,
        MessageStore,
        Recipient,
        StoredImage,
        StoredMessage,
        Subject,
        Target,
        UnknownImageException;
export 'src/server/offline_store.dart';
export 'src/server/problem.dart';
export 'src/server/proxies.dart' show TrustedProxies;
export 'src/server/queue.dart';
export 'src/server/rankings.dart';
export 'src/server/requests.dart';
export 'src/server/saves.dart';
export 'src/server/server.dart'
    show
        AccountAdministration,
        AccountMessages,
        AppBackupsAdministration,
        Caller,
        CallerState,
        ErrorHook,
        LanternServer,
        MessageCounts,
        PaceQuery,
        Pacer,
        PeersOptions,
        PendingPairing,
        ServerOptions,
        SourceNamer,
        SourceQuery,
        bodyLimit,
        spread,
        wellKnown;
export 'src/server/services.dart' show ServiceLevel;
export 'src/server/sync.dart';
export 'src/server/telemetry.dart';
export 'src/transfers.dart' show Pace, PaceOn, PaceWord, paceHeader;
