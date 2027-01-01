// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A library served over Lantern (SPEC.md): a [LanternServer] that answers a
/// [ServerRequest] with a [ServerReply], over a [LanternLibrary] the
/// application implements.
///
/// The server listens to nothing itself: whatever listens (`server_io.dart`'s
/// [serve] over `dart:io`, `shelf.dart`'s handler, or a few lines over any
/// HTTP server) hands it requests.
///
/// This version serves the family `library` (the handshake, the apps, what a
/// device is missing, the files with ranges and their digest), the families
/// that read the library besides it (`titles`, `changes`, `sections`,
/// `homebrew`, `cheats`, which a [LanternLibrary] offers), the way to a
/// token: pairing (SPEC.md § 5.2), invitations (§ 5.5) and signed requests
/// (§ 5.4), and what belongs to accounts: save backups (`saves`,
/// `encrypted_saves`, § 9, in [ServerOptions.saves]), the apps' own backups
/// (`app_backups`, § 9.5, in [ServerOptions.appBackups]), `requests` (§ 11, in
/// [ServerOptions.requests]), the account itself (`account`, § 5.8, its
/// activity in [ServerOptions.activity]), its messages with the administrators
/// (`messages`, § 5.9, in [ServerOptions.messages]), one account's devices
/// together (`groups`, § 28, in [ServerOptions.groups]) and the administration
/// (`admin`, § 5.7, given [ServerAuth.admin]). Given no
/// [ServerOptions.auth], it serves the library to everyone, the scope `library`
/// for each, and refuses a request that carries a token with 401, as § 4.2
/// says of a token the server does not know. Given a [ServerAuth] (the accounts
/// and the tokens the application keeps), it pairs devices, takes tokens bound
/// to a device key and checks the signature of each request they carry, and
/// answers an anonymous call as the library is public or private. TLS is the
/// application's (SPEC.md § 2): the server does not check that a plain request
/// comes from a loopback address, whatever listens does.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io' as io;
import 'dart:math' show max, min;
import 'dart:typed_data';

import 'package:libcompress/libcompress.dart' show BrotliCodec, ZstdCodec;

import '../asks.dart' show requirableServices;
import '../bytes.dart' show fromBase64, fromHex, toBase64, toHex;
import '../client.dart' show Entropy, secureEntropy;
import '../digest.dart' show digestSha256, formatDigest, sha256Hex;
import '../documents.dart' show e2eAppScheme;
import '../documents.dart' show AppBackupParts;
import '../documents.dart' as docs show schema, schemaOf;
import '../e2e.dart' show e2eHeader, e2eTag, keyIdOf;
import '../error.dart';
import '../generated/models.dart' hide scopes;
import '../generated/models.dart' as gen show scopes;
import '../groups.dart'
    show
        groupKeyIdOf,
        groupMagic,
        groupNamesLimit,
        groupSealedLimit,
        groupSeqLimit,
        isGroupName;
import '../homebrew.dart' show caselessKey, packagesOf;
import '../limits.dart' as limits;
import '../maintenance.dart' show familyOfRoute;
import '../messages.dart' show seenAtOnce;
import '../missing.dart' show missingApps;
import '../offline.dart';
import '../peers.dart' show mirrorsLimit, plainHttpToPeer, signGrant;
import '../profiles.dart' show profile, titleIdOk;
import '../queue.dart';
import '../ratings.dart' show capProblem, hiddenByCap, stricterCap;
import '../save_lineage.dart' show saveParentsMax, saveSealedChars;
import '../signatures.dart';
import '../sources.dart' show sourceUsable, sourcesLimit;
import '../sync.dart' show parseSyncTime, syncCollections, syncWriteLimit;
import '../telemetry.dart'
    show
        isConsoleId,
        rankingKinds,
        rankingOf,
        readTelemetry,
        telemetrySections,
        telemetryUses;
import '../transfers.dart' show Pace, paceHeader;
import '../transport.dart' show Headers;
import '../variants.dart' show formatWord, requiresToken, wordsMax;
import '../vocabulary.dart' as vocabulary;
import '../vocabulary.dart' show isHomebrewId;
import 'about.dart';
import 'activity.dart';
import 'app_backups.dart';
import 'auth.dart';
import 'compression_cache.dart';
import 'events.dart';
import 'groups.dart';
import 'library.dart';
import 'maintenance.dart';
import 'message.dart';
import 'message_parts.dart';
import 'messages.dart';
import 'offline_store.dart';
import 'permits.dart';
import 'problem.dart';
import 'queue.dart';
import 'rankings.dart';
import 'requests.dart';
import 'saves.dart';
import 'seal.dart';
import 'services.dart';
import 'sync.dart';
import 'telemetry.dart';
import 'time.dart';

part 'account_routes.dart';
part 'app_backups_routes.dart';
part 'cors.dart';
part 'events_routes.dart';
part 'groups_routes.dart';
part 'maintenance_routes.dart';
part 'messages_routes.dart';
part 'offline_routes.dart';
part 'peers_routes.dart';
part 'queue_routes.dart';
part 'sync_routes.dart';
part 'telemetry_routes.dart';
part 'families.dart';
part 'files.dart';
part 'pace.dart';
part 'pairing.dart';
part 'respond.dart';
part 'saves_routes.dart';
part 'requests_routes.dart';
part 'admin_routes.dart';

/// A request body above this many bytes is a 413 here, well within SPEC.md
/// § 13's 32 MiB.
const int bodyLimit = 3 << 20;

const int _documentLimit = 1 << 20;

/// The path of the handshake at the root of an origin (SPEC.md § 4.2).
const String wellKnown = '/.well-known/lantern';

const int _hstsMin = 15552000;

/// What is told of a failure in the server: the request, and what failed.
typedef ErrorHook = void Function(ServerRequest request, Object error);

/// What a [LanternServer] is made with.
final class ServerOptions {
  /// The server's `uid`, a random UUID of version 4 or 7 that never changes
  /// (SPEC.md § 4.2).
  final String uid;

  /// The server's name.
  final String name;

  /// The path every route lives under (`/api/lantern` by default).
  final String base;

  /// The application's name, as the handshake says it; empty is left out.
  final String softwareName;

  /// Its version; empty is left out.
  final String softwareVersion;

  /// A message for people (SPEC.md § 4.2), in [language]; empty is none.
  final String motd;

  /// The message by language (`{'en': …, 'fr': …}`), instead of [motd]: each
  /// caller gets the one its `Accept-Language` asks for.
  final Map<String, String>? motds;

  /// What the server says of itself (SPEC.md § 4.2, `about`); `null` says
  /// nothing.
  final ServerAbout? about;

  /// The language of [motd] and of [ServerAbout.text] (`en` by default).
  final String language;

  /// The most items on a page, 1 to 1000 (500 by default).
  final int pageLimit;

  /// What a request without `page_size` gets (100 by default).
  final int defaultPageSize;

  /// The secret that seals cursors and the ids of events; random bytes by default, so a cursor given
  /// before a restart is then refused as one the server never gave. Keep one
  /// for cursors that survive restarts.
  final Uint8List secret;

  /// How long a cursor is good, seconds (one hour by default).
  final int cursorLifetime;

  /// Fixes the handshake's list of platforms; by default, those of the
  /// library's apps.
  final List<String>? platforms;

  /// The origins whose pages may read the server (`https://app.example.org`),
  /// or `*`; none until named (SPEC.md § 2.5).
  final List<String> corsOrigins;

  /// Sends `Strict-Transport-Security` on every answer, over TLS or not (behind
  /// a proxy that ends it); an answer over TLS always carries it.
  final bool hsts;

  /// Its `max-age` in seconds (31536000 by default, six months at least).
  final int hstsMaxAge;

  /// How long a request body may take in all before the server gives up on
  /// it (408), however slowly it drips: 5 minutes by default.
  final Duration bodyTimeout;

  /// How long a request body may stall, with no byte coming, before the
  /// server gives up on it (408): 30 seconds by default.
  final Duration bodyIdleTimeout;

  /// Told of what fails in the server (a library's error), before it answers
  /// 500.
  final ErrorHook? onError;

  /// How the server knows who calls and pairs devices (SPEC.md § 5); `null`,
  /// the default, serves the library to everyone and takes no token.
  final ServerAuth? auth;

  /// Save backups the server keeps (SPEC.md § 9); `null` offers none. They
  /// belong to accounts: it needs [auth].
  final SaveOptions? saves;

  /// The apps' own backups (SPEC.md § 9.5), which this server cannot read: it
  /// takes none in clear, and asks for no key. `null` offers none, and so does
  /// their [AppBackupOptions.mode] until the server's owner changes it. They
  /// belong to the accounts that hold the scope `app_backups`: it needs [auth].
  final AppBackupOptions? appBackups;

  /// What the server's owner proposes or requires of `app_backups`, `saves` and
  /// `groups` (SPEC.md § 5.12); a service left out is [ServiceLevel.optional]. A
  /// level other than it needs the service's store, and `groups` is never
  /// required. [LanternServer.services] changes it while the server runs.
  final Map<String, ServiceLevel> services;

  /// Where the sealed documents that one account's devices leave each other are
  /// kept (SPEC.md § 28); `null` offers none. The server has no key. Offered to
  /// the accounts with the scope `groups`, to a token bound to a key, and only
  /// with encrypted saves. It needs [auth].
  final GroupStore? groups;

  /// The owner's switch of [groups] ([LanternServer.setGroupsOn]): turned off,
  /// everything kept there is erased (L-28-12).
  final bool groupsOn;

  /// Whether [groups] takes devices that keep nothing there yet (L-28-5).
  /// [LanternServer.groupsNew] changes it while the server runs.
  final bool groupsNew;

  /// Where the requests of the accounts are kept (SPEC.md § 11); `null` offers
  /// none. They belong to accounts: it needs [auth].
  final RequestStore? requests;

  /// Where what the accounts' devices did is kept, for each account to read
  /// (SPEC.md § 5.8); `null` keeps none. It needs [auth].
  final ActivityStore? activity;

  /// How many days it is kept, 0 (none is) to 90; 30 by default.
  final int activityDays;

  /// Where the messages between the accounts and the administrators are kept
  /// (SPEC.md § 5.9); `null` offers none. They need [auth].
  final MessageStore? messages;

  /// What is allowed of messages.
  final MessageLimits messageLimits;

  /// What the administrators' messages may hold beyond a text, and whether the
  /// accounts may say which they saw (SPEC.md § 5.9): a text alone by default,
  /// everything with `MessageParts()`. [LanternServer.setMessageParts] changes
  /// it while the server runs.
  final MessageParts messageParts;

  /// Where what the consoles say of themselves is kept, for the accounts that
  /// agreed (SPEC.md § 5.10); `null` offers none. It needs [auth], and a use
  /// named in [telemetrySettings].
  final TelemetryStore? telemetry;

  /// What the server's owner decides of telemetry; off by default, until it
  /// names a use. [TelemetryRecords.setSettings] changes it while the server
  /// runs.
  final TelemetrySettings telemetrySettings;

  /// What the rankings are called, by kind (`rankingKinds`) then by language:
  /// `{'most-played': {'fr': 'Les plus joués'}}`; in English for those left out
  /// ([defaultRankingTitles]). A title says neither who nor how many.
  final Map<String, Map<String, String>> rankingTitles;

  /// Where the random bytes of the server's own come from: the cursors' secret
  /// when none is given, the epoch of the events.
  final Entropy entropy;

  /// Sync (SPEC.md § 20): where the accounts' collections are kept; `null`
  /// offers none. It belongs to accounts: it needs [auth].
  final SyncStore? sync;

  /// `limits.sync_items`: the items a collection holds at most (10000 by
  /// default, 1 to 100000).
  final int syncItems;

  /// Grants (SPEC.md § 19.3), with these options; `null` offers none: the
  /// family `peers` needs them.
  final PeersOptions? peers;

  /// Says of the bytes a caller gets that the server holds them back, is busy or
  /// reads them from a slower place (`Lantern-Pace`, SPEC.md § 6.7); `null` says
  /// nothing.
  final Pacer? pace;

  /// What the server's owner plans, starts and ends (SPEC.md § 4.4),
  /// [LanternServer.maintenance] in any case. While it lasts, the handshake says
  /// so, the routes it closes answer 503 `maintenance`, and the files begun go on
  /// for a while; every stream hears when it begins, changes and ends. An
  /// application that adds routes of its own asks [LanternServer.checkOpen]
  /// first.
  final ServerMaintenance? maintenance;

  /// The application's line for the files of the library, which offers `queue`
  /// (SPEC.md § 25): asked before the bytes of an app or of a homebrew are sent,
  /// it says who waits. [LanternServer.turnCame] tells a device that its turn has
  /// come, and [LanternServer.queue] changes the line while the server runs. A
  /// server without one sends the files as they are asked.
  final FileLine? queue;

  /// What the server signs for when it is away, which offers `offline` (SPEC.md
  /// § 27) to paired devices whose token is bound to a key. It needs [auth], and
  /// [peers], whose grant key signs: keep its [PeersOptions.seed], or a restart
  /// voids every permit. [LanternServer.offlineSettings] changes the settings
  /// while the server runs.
  final OfflineOptions? offline;

  /// Events (SPEC.md § 18): the stream and the long poll, with these limits;
  /// `null`, the default, offers none.
  final EventOptions? events;

  /// The clock, in Unix seconds, for the cursors, the signatures and the
  /// pairings; the system's by default.
  final int Function() clock;

  /// Options with the given [uid] and [name]. [entropy] draws the cursors'
  /// secret when none is given.
  ServerOptions({
    required this.uid,
    required this.name,
    this.base = '/api/lantern',
    this.softwareName = '',
    this.softwareVersion = '',
    this.motd = '',
    this.motds,
    this.about,
    this.language = 'en',
    this.pageLimit = 500,
    this.defaultPageSize = 100,
    Uint8List? secret,
    this.cursorLifetime = 3600,
    this.platforms,
    this.corsOrigins = const <String>[],
    this.hsts = false,
    this.hstsMaxAge = 31536000,
    this.bodyTimeout = const Duration(minutes: 5),
    this.bodyIdleTimeout = const Duration(seconds: 30),
    this.onError,
    this.auth,
    this.saves,
    this.appBackups,
    this.services = const <String, ServiceLevel>{},
    this.requests,
    this.groups,
    this.groupsOn = true,
    this.groupsNew = true,
    this.activity,
    this.activityDays = 30,
    this.messages,
    this.messageLimits = const MessageLimits(),
    this.messageParts = const MessageParts.none(),
    this.telemetry,
    this.telemetrySettings = const TelemetrySettings(),
    this.rankingTitles = const <String, Map<String, String>>{},
    this.events,
    this.sync,
    this.syncItems = 10000,
    this.peers,
    this.pace,
    this.maintenance,
    this.queue,
    this.offline,
    int Function()? clock,
    this.entropy = secureEntropy,
  }) : secret = secret ?? _drawSecret(entropy),
       clock = clock ?? _systemClock;
}

Uint8List _drawSecret(Entropy entropy) {
  final secret = Uint8List(32);
  entropy(secret);
  return secret;
}

int _systemClock() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

/// A random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one
/// from a hardware address.
bool _validUid(String uid) => RegExp(
  r'^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
).hasMatch(uid);

/// Who calls, as the request says.
enum CallerState {
  /// No token.
  anonymous('anonymous'),

  /// A token of an account that works.
  active('active'),

  /// A token of a suspended access: a frozen account, or a suspended device.
  frozen('frozen');

  /// The word the handshake says.
  final String word;
  const CallerState(this.word);
}

/// Who calls and what they may do.
final class Caller {
  /// Anonymous, active or frozen.
  final CallerState state;

  /// The account's name, when there is a token.
  final String? name;

  /// The scopes the call holds.
  final List<String> scopes;

  /// Whether the token is bound to a device key.
  final bool bound;

  /// The cap on what is rated.
  final RatingCap? ratingCap;

  /// The device's name.
  final String? device;

  /// The device's id.
  final String? deviceId;

  /// When the device paired, Unix seconds: a device is held to what its server
  /// requires by it (SPEC.md § 5.10).
  final int? paired;

  /// Why the call is suspended (SPEC.md § 5.11), with what is suspended;
  /// `null` for an active one.
  final AccessSuspension? suspension;

  /// The 32 bytes of the key the token is bound to, when it is.
  final Uint8List? _key;

  /// A caller.
  const Caller({
    required this.state,
    this.name,
    required this.scopes,
    this.bound = false,
    this.ratingCap,
    this.device,
    this.deviceId,
    this.paired,
    this.suspension,
  }) : _key = null;

  const Caller._ofToken({
    required Uint8List? key,
    required this.state,
    this.name,
    required this.scopes,
    this.ratingCap,
    this.device,
    this.deviceId,
    this.paired,
    this.suspension,
  }) : bound = key != null,
       _key = key;
}

bool _hasAKey(Caller caller) =>
    caller.name != null && caller.deviceId != null && caller._key != null;

typedef _Handler =
    Future<ServerReply> Function(
      ServerRequest request,
      Caller caller,
      List<String> segments,
    );

final class _Route {
  final String family;
  final List<String> methods;
  final _Handler handler;
  const _Route(this.family, this.methods, this.handler);
}

/// What the parts of the server share.
abstract class _Core {
  String get base;
  Sealer get _forms;
  Set<String> get _origins;
  bool get _hsts;
  int get _hstsAge;
  _Gate? get _gate;

  /// The handshake's `asks` (SPEC.md § 5.10), or `null`.
  Asks? get _asks;
  ServerMaintenance get maintenance;
  int get _bodyMax;
  int _now();
  ServerProblem _failed(ServerRequest request, Object error);

  /// A device got its token: its account's activity says so.
  Future<void> _signedIn(String user, String deviceId, String device);
  void _record(
    String event,
    Map<String, Object?> data, [
    // ignore: unused_element_parameter
    EventAudience audience = const EventAudience(),
  ]);
}

/// The server: an answer for each [ServerRequest].
final class LanternServer extends _Core
    with _CorsPart, _FilesPart, _PacePart, _AuthPart, _PairingPart {
  final LanternLibrary _lib;
  final String _uid;
  final String _name;

  /// The server's `uid` (SPEC.md § 4.2).
  String get uid => _uid;

  /// The server's name.
  String get name => _name;

  /// What the server's owner plans, starts and ends (SPEC.md § 4.4).
  @override
  final ServerMaintenance maintenance;
  void Function()? _unwatched;

  /// The line for the files, [ServerOptions.queue] at first: it may be changed,
  /// or removed with `null`, while the server runs.
  FileLine? queue;

  /// The settings of the permits (SPEC.md § 27), which may change while the
  /// server runs; `off` without [ServerOptions.offline]. The permits given
  /// already stay good until they end: a shorter lifetime is for the next ones.
  ///
  /// Throws a [DocumentException] when set to a lifetime out of
  /// [permitLifetimeRange], or on a server without [ServerOptions.offline].
  OfflineSettings get offlineSettings =>
      _permits?.settings ?? const OfflineSettings(off: true);

  set offlineSettings(OfflineSettings settings) {
    final permits = _permits;
    if (permits == null) {
      throw const DocumentException('this server signs no permit', 'offline');
    }
    settings.check();
    permits.settings = settings;
  }

  /// Whether new saves are taken ([SaveOptions.savesNew] at first). `false`:
  /// those kept are listed, given and erased, a new one gets `403`
  /// `forbidden`, and the handshake says `limits.saves_new` (SPEC.md § 9.1).
  /// Nothing kept is erased by it.
  bool savesNew;

  /// Whether one account's groups take devices that keep nothing there yet
  /// ([ServerOptions.groupsNew] at first). `false`: those that take part go on,
  /// a first document gets `403` `forbidden`, and the handshake says
  /// `limits.groups_new` (L-28-5).
  bool groupsNew;

  /// The owner's switch of one account's devices together (SPEC.md § 28).
  bool get groupsOn => _groupsOn;

  /// Turns [groups][ServerOptions.groups] on or off; turned off, everything the
  /// devices left there is erased (L-28-12).
  Future<void> setGroupsOn(bool on) {
    _groupsOn = on;
    return _groupsLock.run(() async {
      if (!on) {
        await _groups?.clear();
      }
    });
  }

  /// What the server's owner proposes or requires of `app_backups`, `saves` and
  /// `groups` (SPEC.md § 5.12); a service left out is optional. A level is said in the
  /// handshake's `asks` only while the service is offered and takes new ones
  /// (L-5.12-1). A required one is asked at pairing alone: no paired device is
  /// held for it (L-5.12-10). It may be set while the server runs.
  ///
  /// Throws a [DocumentException] for a service that admits no requirement
  /// (telemetry says its own in its settings, messages admit no level), or a
  /// level above optional of a service without its store.
  Map<String, ServiceLevel> get services => Map.unmodifiable(_services);

  set services(Map<String, ServiceLevel> levels) {
    for (final MapEntry(key: name, value: level) in levels.entries) {
      final grouped = name == 'groups';
      if (!requirableServices.contains(name) && !grouped) {
        throw DocumentException(
          'levels are of ${requirableServices.join(', ')} and groups',
          'services',
        );
      }
      if (grouped && level == ServiceLevel.required) {
        throw const DocumentException(
          'groups is never required (SPEC.md § 5.12)',
          'services',
        );
      }
      final kept = switch (name) {
        'saves' => _saves != null,
        'groups' => _groups != null,
        _ => _appBackups != null,
      };
      if (level != ServiceLevel.optional && !kept) {
        throw DocumentException(
          '$name is ${level.name} and has no store',
          'services',
        );
      }
    }
    _services = {
      for (final MapEntry(:key, :value) in levels.entries)
        if (value != ServiceLevel.optional) key: value,
    };
  }

  /// The path every route lives under.
  @override
  final String base;
  final (String, String?)? _software;
  final String? _motd;
  final Map<String, String>? _motds;
  final String _language;
  final ServerAbout? _about;
  final int _limit;
  final int _size;
  final List<String>? _fixed;
  final Cursors _cursors;
  @override
  final Sealer _forms;
  @override
  final Set<String> _origins;
  @override
  final bool _hsts;
  @override
  final int _hstsAge;
  final ErrorHook? _onError;
  final Duration _bodyTimeout;
  final Duration _bodyIdle;
  @override
  final _Gate? _gate;
  final int Function() _clock;
  Future<void> _cheatsTail = Future<void>.value();
  final SaveOptions? _saves;
  final AppBackupOptions? _appBackups;
  AppBackupsMode _appBackupsMode;
  AppBackupParts? _appBackupParts;
  // Whether what was said of backups is still to be erased, the server asking none
  bool _partsToErase;
  Map<String, ServiceLevel> _services = const <String, ServiceLevel>{};
  final RequestStore? _requests;
  final GroupStore? _groups;
  bool _groupsOn;
  final _Serial _groupsLock = _Serial();
  int? _groupsSwept;
  final SyncStore? _sync;
  final int _syncItems;
  final _Serial _syncLock = _Serial();
  final Future<SigningKey>? _grantKey;
  final int _grantLifetime;
  final Permits? _permits;
  final SourceNamer? _sourceNamer;
  @override
  final Pacer? _pacer;
  final EventHub? _hub;
  final EventOptions? _eventOptions;
  final Map<String, int> _openStreams = <String, int>{};
  final _Serial _savesLock = _Serial();
  final _Serial _appBackupsLock = _Serial();
  final _Serial _requestsLock = _Serial();
  final ActivityStore? _activity;
  final int _activityDays;
  int? _activityPurged;
  final Map<String, _FileOf> _fileOf = <String, _FileOf>{};
  final MessageStore? _messages;
  final MessageLimits _messageLimits;
  final _Limiter _messageMinute;
  final _Limiter _messageDay;
  final _Serial _messagesLock = _Serial();
  final _Underway _underway = _Underway();
  int? _messagesPurged;
  MessageParts _parts;
  // Whether the views kept are still to be erased, the server taking none
  bool _viewsToErase;
  // Whether the consoles messages were chosen for are, it having no telemetry
  bool _targetsToErase;
  final Map<String, Map<String, String>> _rankingTitles;

  /// What the consoles say of themselves (SPEC.md § 5.10), for the server's own
  /// pages; `null` without [ServerOptions.telemetry]. Call its
  /// [TelemetryRecords.sweep] once a day.
  late final TelemetryRecords? telemetry;

  LanternServer._(this._lib, ServerOptions o, this._fixed, this._origins)
    : _uid = o.uid,
      _name = limits.clip(o.name, limits.nameBytes),
      base = o.base,
      _software = o.softwareName.isEmpty
          ? null
          : (
              o.softwareName,
              o.softwareVersion.isEmpty ? null : o.softwareVersion,
            ),
      _motd = o.motd.isEmpty ? null : o.motd,
      _motds = o.motds,
      _language = o.language,
      _about = o.about,
      _limit = o.pageLimit,
      _size = o.defaultPageSize,
      _cursors = Cursors(Sealer(o.secret), o.cursorLifetime, o.clock),
      _forms = Sealer(o.secret),
      _hsts = o.hsts,
      _hstsAge = o.hstsMaxAge,
      _onError = o.onError,
      _bodyTimeout = o.bodyTimeout,
      _bodyIdle = o.bodyIdleTimeout,
      _gate = o.auth == null ? null : _Gate(o.auth!),
      _saves = o.saves,
      _appBackups = o.appBackups,
      _appBackupsMode = o.appBackups?.mode ?? AppBackupsMode.off,
      _appBackupParts = o.appBackups?.parts,
      _partsToErase = o.appBackups != null && o.appBackups?.parts == null,
      savesNew = o.saves?.savesNew ?? true,
      _requests = o.requests,
      _groups = o.groups,
      _groupsOn = o.groupsOn,
      groupsNew = o.groupsNew,
      _activity = o.activityDays > 0 ? o.activity : null,
      _activityDays = o.activity == null ? 0 : o.activityDays,
      _messages = o.messages,
      _messageLimits = o.messageLimits,
      _parts = o.messageParts,
      _viewsToErase = o.messages != null && !o.messageParts.views,
      _targetsToErase = o.messages != null && o.telemetry == null,
      _rankingTitles = {...defaultRankingTitles, ...o.rankingTitles},
      _messageMinute = _Limiter(o.messageLimits.perMinute, 60),
      _messageDay = _Limiter(o.messageLimits.perDay, 86400),
      _sync = o.sync,
      _syncItems = o.syncItems,
      _grantKey = o.peers == null
          ? null
          : o.peers!.seed == null
          ? SigningKey.fromSeed(_drawSecret(o.entropy))
          : SigningKey.fromSeed(o.peers!.seed!),
      _grantLifetime = o.peers?.lifetime ?? 600,
      _permits = o.offline == null ? null : Permits(o.offline!),
      _sourceNamer = o.peers?.sources,
      _pacer = o.pace,
      _hub = o.events == null
          ? null
          : EventHub(
              o.events!.store ?? MemoryEvents(entropy: o.entropy),
              keep: o.events!.keep,
            ),
      _eventOptions = o.events,
      maintenance =
          o.maintenance ??
          ServerMaintenance(
            clock: identical(o.clock, _systemClock)
                ? null
                : () => DateTime.fromMillisecondsSinceEpoch(
                    o.clock() * 1000,
                    isUtc: true,
                  ),
          ),
      queue = o.queue,
      _clock = o.clock {
    services = o.services;
    if (_hub != null) {
      _unwatched = maintenance.listen(_announceMaintenance);
    }
    final kept = o.telemetry;
    telemetry = kept == null
        ? null
        : TelemetryRecords(
            kept,
            devices: _deviceIds,
            exists: (user) async =>
                await _pairingGate().auth.accounts.account(user) != null,
            clock: _now,
            unchosen: _unchosen,
            settings: o.telemetrySettings,
          );
    if (_viewsToErase || _targetsToErase) {
      // At once; what fails is tried again with the next message
      unawaited(_messagesLock.run(_eraseUnshared).catchError((Object _) {}));
    }
    if (!_groupsOn) {
      unawaited(setGroupsOn(false).catchError((Object _) {}));
    }
    if (_partsToErase) {
      // At once; what fails is tried again with the next request of the family
      unawaited(_appBackupsLock.run(_eraseUntold).catchError((Object _) {}));
    }
    final hub = _hub;
    if (hub != null || _requests != null) {
      _lib.subscribe((List<LibraryChange> changes) {
        unawaited(
          _libraryChanged(changes).catchError((Object error) {
            _onError?.call(
              ServerRequest(method: 'EVENT', path: '$base/v1/events'),
              error,
            );
          }),
        );
      });
    }
  }

  /// A server over [library].
  ///
  /// Throws a [DocumentException] when an option is not what SPEC.md allows:
  /// a `uid` that is not a random UUID, a `base` that is not a path, a page
  /// limit beyond 1000, a platform or an origin that is not one.
  factory LanternServer(LanternLibrary library, ServerOptions options) {
    if (!_validUid(options.uid)) {
      throw const DocumentException(
        'a random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), '
            'never one from a hardware address',
        'uid',
      );
    }
    if (options.name.isEmpty) {
      throw const DocumentException('a server needs a name', 'name');
    }
    if (!options.base.startsWith('/') || options.base.endsWith('/')) {
      throw const DocumentException('a path such as /api/lantern', 'base');
    }
    if (options.pageLimit < 1 || options.pageLimit > limits.pageItems) {
      throw DocumentException(
        '1 to ${limits.pageItems} (SPEC.md § 13)',
        'page_limit',
      );
    }
    if (options.defaultPageSize < 1) {
      throw const DocumentException('a positive integer', 'default_page_size');
    }
    if (options.hstsMaxAge < _hstsMin) {
      throw const DocumentException(
        '15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)',
        'hsts_max_age',
      );
    }
    if (options.secret.isEmpty) {
      throw const DocumentException('no secret for the cursors', 'secret');
    }
    if (options.cursorLifetime < 1) {
      throw const DocumentException('a lifetime above zero', 'cursor_lifetime');
    }
    final auth = options.auth;
    if (auth != null) {
      final problem = _validAuth(auth);
      if (problem != null) {
        throw DocumentException(problem.$2, problem.$1);
      }
    }
    final events = options.events;
    if (events != null) {
      final problem = events.problem;
      if (problem != null) {
        throw DocumentException(problem.$2, problem.$1);
      }
    }
    final peers = options.peers;
    if (peers != null) {
      if (peers.lifetime < 1 || peers.lifetime > 900) {
        throw const DocumentException(
          'a grant lives 900 seconds at most (SPEC.md § 19.3)',
          'peers.lifetime',
        );
      }
      final seed = peers.seed;
      if (seed != null && seed.length != 32) {
        throw const DocumentException('a 32-byte seed', 'peers.seed');
      }
    }
    final offline = options.offline;
    if (offline != null) {
      offline.settings.check();
      if (auth == null || peers == null) {
        throw const DocumentException(
          'permits are for paired devices, and signed by the grant key: give '
              'auth and peers',
          'offline',
        );
      }
    }
    if (options.syncItems < 1 || options.syncItems > 100000) {
      throw const DocumentException('1 to 100000 (SPEC.md § 13)', 'sync_items');
    }
    final saves = options.saves;
    if (auth == null &&
        (saves != null ||
            options.appBackups != null ||
            options.requests != null ||
            options.groups != null ||
            options.sync != null ||
            options.activity != null ||
            options.messages != null ||
            options.telemetry != null)) {
      throw const DocumentException(
        "backups, the apps' own ones, requests, sync, activity, messages, "
            'telemetry and groups belong to accounts: give auth',
        'auth',
      );
    }
    if (options.activityDays < 0 || options.activityDays > activityDaysLimit) {
      throw const DocumentException(
        '0 to $activityDaysLimit (SPEC.md § 5.8)',
        'activity_days',
      );
    }
    final messageProblem = options.messageLimits.problem;
    if (messageProblem != null) {
      throw DocumentException(messageProblem.$2, messageProblem.$1);
    }
    _checkParts(options.messageParts);
    if (options.telemetry == null &&
        options.telemetrySettings.uses.isNotEmpty) {
      throw const DocumentException(
        'uses of telemetry need a store: give telemetry',
        'telemetry',
      );
    }
    for (final MapEntry(key: kind, value: titles)
        in options.rankingTitles.entries) {
      if (!rankingKinds.contains(kind)) {
        throw DocumentException(
          'of ${rankingKinds.join(', ')}',
          'ranking_titles',
        );
      }
      if (titles.isEmpty || titles.values.any((t) => t.isEmpty)) {
        throw const DocumentException(
          'a title by language for each',
          'ranking_titles',
        );
      }
    }
    final motds = options.motds;
    if (motds != null &&
        (motds.isEmpty ||
            options.motd.isNotEmpty ||
            motds.values.any((t) => t.isEmpty))) {
      throw const DocumentException(
        'motds is a text by language, instead of motd',
        'motds',
      );
    }
    if (saves != null) {
      final problem = saves.limits.problem;
      if (problem != null) {
        throw DocumentException(problem.$2, problem.$1);
      }
      final room = saves.limits.body > bodyLimit
          ? saves.limits.body
          : bodyLimit;
      if (saves.limits.chunk > room) {
        throw DocumentException(
          'at most $room bytes: a chunk is a request body',
          'saves.limits.chunk',
        );
      }
    }
    final appProblem = options.appBackups?.limits.problem;
    if (appProblem != null) {
      throw DocumentException(appProblem.$2, appProblem.$1);
    }
    List<String>? fixed;
    final platforms = options.platforms;
    if (platforms != null) {
      for (final p in platforms) {
        if (!vocabulary.isPlatform(p)) {
          throw DocumentException(
            '"$p" is not a platform\'s name',
            'platforms',
          );
        }
      }
      fixed = (platforms.toSet().toList())..sort();
    }
    final origins = <String>{};
    for (final origin in options.corsOrigins) {
      if (origin != '*' && !_originForm.hasMatch(origin)) {
        throw DocumentException(
          '"$origin" is not an origin (https://app.example.org) or *',
          'cors_origins',
        );
      }
      origins.add(origin);
    }
    return LanternServer._(library, options, fixed, origins);
  }

  /// Records an event of the application's own: each caller gets it when its
  /// scopes, account and platform allow (SPEC.md § 18.2), the scope being its
  /// type's unless the [audience] says. Nothing without [ServerOptions.events].
  @override
  void _record(
    String event,
    Map<String, Object?> data, [
    EventAudience audience = const EventAudience(),
  ]) => _hub?.emit(event, data, _token, audience: audience);

  /// Tells the streams something of the application's own happened (an event
  /// of [type], with [data]); [audience] says who may see it.
  void emit(
    String type,
    Map<String, Object?> data, {
    EventAudience audience = const EventAudience(),
  }) => _record(type, data, audience);

  /// Says that a turn has come for a device, the [LineCaller.key] of its caller,
  /// and waits [hold] seconds for it (10 to 600): it learns it by the event
  /// `turn` (SPEC.md § 18.2), when it listens, and asks for its file again
  /// without waiting. Nothing without [ServerOptions.events].
  void turnCame(String key, int hold) {
    RangeError.checkValueInInterval(
      hold,
      queueHoldLeast,
      queueHoldMost,
      'hold',
    );
    _record('turn', {'schema': docs.schema, 'hold': hold, 'key': key});
  }

  /// The rankings of the week (SPEC.md § 5.10), whole, for the server's own
  /// pages: a caller of `GET /sections` gets of each what it may see. `null`
  /// without the use `rankings` of [telemetry].
  ///
  /// The first call of a week counts them: make one each Monday (UTC), or the
  /// activity, kept for [ServerOptions.activityDays], may no longer hold the
  /// four weeks that `most-downloaded` needs.
  Future<Rankings?> rankings() async => (await _ranked()).$1;

  /// The server stops: every stream gets `shutdown`, then ends (SPEC.md § 18.2,
  /// L-18.2-2). A client connects again after [retry] seconds at least.
  void shutdown({int retry = 30}) {
    _unwatched?.call(); // no timer of its maintenance keeps the program alive
    _hub?.shutdown(retry);
  }

  /// For the routes an application adds beside the server's, once it checked the
  /// caller and before it answers: `null` when [family] (one of the handshake's
  /// features) goes on, else the answer to give, the 503 of a maintenance
  /// (L-4.4-3) or the 401 of a token the server does not know. The server does it
  /// for its own routes.
  ///
  /// [file] is the id of the file about to be sent, if any, and [length] how many
  /// of its bytes: it goes on when it was begun before the maintenance
  /// (L-4.4-10).
  Future<ServerReply?> checkOpen(
    ServerRequest request,
    String family, {
    String? file,
    int length = 0,
  }) async {
    maintenance.follow();
    ServerReply reply;
    try {
      final caller = await _caller(request, signed: false);
      _checkFamily(request, caller, family, file, length);
      return null;
    } on ServerProblem catch (problem) {
      reply = _problemReply(request, problem);
    } on Object catch (error) {
      reply = _problemReply(request, _failed(request, error));
    }
    _decorate(request, reply);
    return reply;
  }

  /// The most a request body may be: a longer one is a 413. Save backups sent
  /// in one request, the apps' own ones and telemetry may make it longer than
  /// [bodyLimit].
  int get requestBodyLimit => _bodyMax;

  /// The most a request body may take in all ([ServerOptions.bodyTimeout]).
  Duration get requestBodyTimeout => _bodyTimeout;

  /// The most a request body may stall ([ServerOptions.bodyIdleTimeout]).
  Duration get requestBodyIdleTimeout => _bodyIdle;

  @override
  int get _bodyMax {
    // The settings of telemetry and the mode of the apps' own backups may
    // change while the server runs
    return [
      telemetry == null ? bodyLimit : telemetrySizeLimit,
      _saves?.limits.body ?? 0,
      _appBackups?.limits.size ?? 0,
    ].reduce(max);
  }

  /// Whether [path] is one of the server's: the handshake, or below its base.
  bool owns(String path) =>
      path == wellKnown ||
      _corsRoute(path) ||
      (_gate != null && _gate.auth.pairPath == path);

  @override
  int _now() => _clock();

  @override
  Future<void> _signedIn(String user, String deviceId, String device) =>
      _noteActivity(user, deviceId, device, 'signed_in');

  /// The answer to [request]. It never throws: a failure of the server answers
  /// 500 `internal` (SPEC.md § 12).
  Future<ServerReply> handle(ServerRequest request) async {
    ServerReply reply;
    try {
      reply = await _dispatch(request);
    } on Object catch (error) {
      reply = _problemReply(request, _failed(request, error));
    }
    _decorate(request, reply);
    return reply;
  }

  /// Told of a failure: it answers 500.
  @override
  ServerProblem _failed(ServerRequest request, Object error) {
    try {
      _onError?.call(request, error);
    } on Object {
      // A hook that fails changes nothing for the caller
    }
    return ServerProblem.internal();
  }

  Future<ServerReply> _dispatch(ServerRequest request) async {
    if (request.method == 'OPTIONS' && _corsRoute(request.path)) {
      return _preflight(request);
    }
    try {
      final fault = request.bodyFault;
      if (fault != null && owns(request.path)) {
        throw switch (fault) {
          BodyFault.tooLarge => ServerProblem(
            413,
            'too_large',
            'At most $_bodyMax bytes in a request.',
          ),
          BodyFault.timedOut => ServerProblem(
            408,
            'bad_request',
            'The request body did not arrive in time.',
            title: 'Request timeout',
          ),
        };
      }
      return await _route(request);
    } on ServerProblem catch (problem) {
      return _problemReply(request, problem);
    }
  }

  Future<ServerReply> _route(ServerRequest request) async {
    // What it tells is told before any answer says it (L-4.4-13)
    maintenance.follow();
    final path = request.path;
    final notFound = ServerProblem.notFound('No such route on this server.');
    final gate = _gate;
    if (gate != null && path == gate.auth.pairPath) {
      return _pairPage(request);
    }
    final v1 = '$base/v1';
    if (path == wellKnown || path == v1 || path == '$v1/') {
      final caller = await _caller(request);
      if (request.method != 'GET' && request.method != 'HEAD') {
        throw ServerProblem.methodNotAllowed(['GET', 'HEAD']);
      }
      _query(request);
      return _handshake(request, caller);
    }
    if (!path.startsWith('$v1/')) {
      throw notFound;
    }
    final segments = <String>[];
    for (final part in path.substring(v1.length + 1).split('/')) {
      final decoded = _percentDecode(part);
      if (decoded == null) {
        throw notFound;
      }
      segments.add(decoded);
    }
    if (segments.length == 3 &&
        segments[0] == 'server' &&
        segments[1] == 'icon') {
      return _serverIcon(request, segments[2]);
    }
    if (gate != null) {
      // Pairing is for whoever reaches the server (SPEC.md § 4.2): it takes no token.
      if (segments.length == 1 && segments[0] == 'pairing') {
        if (request.method != 'POST') {
          throw ServerProblem.methodNotAllowed(['POST']);
        }
        _checkFamily(request, _anonymous(gate.auth.public), 'pairing');
        return _pairStart(request);
      }
      if (segments.length == 2 &&
          segments[0] == 'pairing' &&
          segments[1].isNotEmpty) {
        if (request.method != 'GET') {
          throw ServerProblem.methodNotAllowed(['GET']);
        }
        _checkFamily(request, _anonymous(gate.auth.public), 'pairing');
        return _pairPoll(request, segments[1]);
      }
    }
    final routes = <_Route>[
      if (segments.length == 1 && segments[0] == 'apps')
        _Route('library', ['GET', 'HEAD'], (r, c, s) async => _apps(r, c)),
      if (segments.length == 2 &&
          segments[0] == 'apps' &&
          segments[1] == 'missing')
        _Route('library', ['POST'], (r, c, s) async => _missing(r, c)),
      if (segments.length == 2 &&
          segments[0] == 'files' &&
          segments[1].isNotEmpty)
        _Route('files', ['GET', 'HEAD'], (r, c, s) => _file(r, c, s[1])),
      ..._familyRoutes(segments),
    ];
    if (segments.first == 'telemetry') {
      await telemetry?.refresh();
    }
    // A route of a family the server does not have is not one; so a method of
    // a family it has not (writing cheat sets) is one the route does not take.
    routes.removeWhere((r) => !_offers(r.family));
    if (routes.isEmpty) {
      throw notFound;
    }
    // A long poll waits, and writes nothing; deleting an account waits for the
    // others
    final waits =
        segments[0] == 'events' ||
        segments[0] == 'changes' ||
        (request.method == 'DELETE' &&
            segments.length == 3 &&
            segments[0] == 'admin' &&
            segments[1] == 'users');
    Future<ServerReply> answer() => _answer(request, routes, segments);
    return waits ? answer() : _underway.run(answer);
  }

  /// The answer of the route of [routes] that takes [request], for the caller
  /// its token says.
  Future<ServerReply> _answer(
    ServerRequest request,
    List<_Route> routes,
    List<String> segments,
  ) async {
    final caller = await _caller(request);
    final route = routes.where((r) => r.methods.contains(request.method));
    if (route.isEmpty) {
      final allowed = <String>{for (final r in routes) ...r.methods}.toList();
      throw ServerProblem.methodNotAllowed(allowed);
    }
    _allow(caller, _scopeHere(route.first.family));
    await _hold(caller, segments.first);
    // A file begun before the maintenance goes on: _file looks
    if (segments.first != 'files') {
      final waits =
          segments.length == 1 &&
          segments.first == 'changes' &&
          _query(request).containsKey('wait');
      _checkFamily(
        request,
        caller,
        familyOfRoute(segments.first, waits: waits) ?? route.first.family,
      );
    }
    return route.first.handler(request, caller, segments);
  }

  // The handshake's `asks`, the same for every caller (L-4.2-19): what
  // telemetry asks and the services that are proposed or required
  @override
  Asks? get _asks {
    if (_gate == null) {
      return null;
    }
    final asked = telemetry?.asks;
    final required = _servicesAt(ServiceLevel.required);
    final proposed = _servicesAt(ServiceLevel.proposed);
    if (required.isEmpty && proposed.isEmpty) {
      return asked;
    }
    return Asks(
      telemetry: asked?.telemetry,
      services: ServicesAsks(required: required, proposed: proposed),
    );
  }

  // The services of [level] that are offered and take new ones (L-5.12-1)
  List<String> _servicesAt(ServiceLevel level) => [
    for (final name in [...requirableServices, 'groups'])
      if (_services[name] == level &&
          switch (name) {
            'saves' => _saves != null && savesNew,
            'groups' => _offers('groups') && groupsNew,
            _ => _appBackupsMode == AppBackupsMode.open,
          })
        name,
  ];

  /// Whether the device of [caller] is held to what the server requires
  /// (L-5.10-75): it no longer meets it, and is past what L-5.10-77,
  /// L-5.10-82 and L-5.10-83 give it.
  Future<bool> held(Caller caller) async {
    final name = caller.name;
    final device = caller.deviceId;
    final paired = caller.paired;
    final records = telemetry;
    if (records == null || name == null || device == null || paired == null) {
      return false;
    }
    return records.holds(
      name,
      device,
      paired,
      account: caller.scopes.contains('account'),
    );
  }

  /// Throws the `403` of a held device, for every route but the handshake's,
  /// the account's (SPEC.md § 5.8) and telemetry's, which are below [first]:
  /// there its user sees what the server has, agrees again, erases it or signs
  /// out.
  Future<void> _hold(Caller caller, String first) async {
    final asked = _asks;
    if (asked == null ||
        first == 'account' ||
        first == 'telemetry' ||
        !await held(caller)) {
      return;
    }
    throw ServerProblem.agreementRequired(
      'This device no longer shares what this server requires.',
      asked,
    );
  }

  /// The devices, of the account [user] or of every one, that the server holds
  /// now: for its own pages.
  Future<List<TokenRecord>> heldDevices({String? user}) async {
    final gate = _gate;
    final records = telemetry;
    if (gate == null || records == null || records.settings.required.isEmpty) {
      return const [];
    }
    final now = _now();
    final found = <TokenRecord>[];
    for (final (_, r) in await gate.auth.tokens.list()) {
      if ((user != null && r.account != user) ||
          (r.expires ?? now + 1) <= now) {
        continue;
      }
      final owner = await gate.auth.accounts.account(r.account);
      final account =
          owner != null &&
          r.scopes.contains('account') &&
          owner.scopes.contains('account');
      if (await records.holds(r.account, r.id, r.created, account: account)) {
        found.add(r);
      }
    }
    return found;
  }

  Future<List<String>> _platforms(List<App> apps) async {
    final fixed = _fixed;
    if (fixed != null) {
      return fixed;
    }
    final found = <String>{for (final a in apps) a.platform};
    if (_lib.offers('titles')) {
      found.addAll([for (final t in await _lib.titles(const [])) t.platform]);
    }
    if (_lib.offers('homebrew')) {
      found.addAll([for (final h in await _lib.homebrew(const [])) h.platform]);
    }
    if (_lib.offers('cheats')) {
      found.addAll([for (final c in await _lib.cheats()) c.platform]);
    }
    return (found..remove('web')).toList()..sort();
  }

  App _complete(App app) {
    if (app.file.contains('/')) {
      return app;
    }
    return App(
      id: app.id,
      platform: app.platform,
      titleId: app.titleId,
      appId: app.appId,
      type: app.type,
      versionCode: app.versionCode,
      versionName: app.versionName,
      name: app.name,
      size: app.size,
      format: app.format,
      requires: app.requires,
      minSystem: app.minSystem,
      consoles: app.consoles,
      includes: app.includes,
      sha256: app.sha256,
      added: app.added,
      file: filePath(base, app.file),
      atlas: app.atlas,
      installedSize: app.installedSize,
      mirrors: app.mirrors,
      chunks: app.chunks,
      extra: app.extra,
    );
  }

  // A server with no library holds no game (SPEC.md § 6).
  Future<List<App>> _allApps() async => [
    for (final a in _lib.hasLibrary ? await _lib.apps() : const <App>[])
      if (a.platform != 'web') _complete(a), // nothing is of `web` (Annex A.7)
  ];

  /// The handshake (SPEC.md § 4.2): the same at `/.well-known/lantern` and at
  /// `<base>/v1/`, for every caller.
  Future<ServerReply> _handshake(ServerRequest request, Caller caller) async {
    await telemetry?.refresh();
    await _sweepGroups();
    final apps = await _allApps();
    final features = _featuresOf(caller);
    final gate = _gate;
    final about = _about;
    final texts = _motds ?? (_motd == null ? about?.texts : null);
    final chosen = texts == null
        ? _language
        : languageOf(texts, _languages(request), _language);
    final motd = _motds?[chosen] ?? _motd;
    // One language for both texts (SPEC.md § 4.2)
    final language = motd != null || about?.text != null || about?.texts != null
        ? chosen
        : null;
    final (said, spoken) = _maintenanceFor(
      caller,
      language == null ? _languages(request) : [language],
      features,
    );
    final messages =
        _messages != null &&
            (_allows(caller, 'messages') || _allows(caller, 'admin'))
        ? _messageLimits
        : null;
    final parts = messages == null ? const MessageParts.none() : _parts;
    final telemetered = features['telemetry'] == docs.schema ? telemetry : null;
    final asked = telemetered?.settings;
    final appLimits = features['app_backups'] == docs.schema
        ? _appBackups?.limits
        : null;
    final hello = Handshake(
      schema: docs.schema,
      uid: _uid,
      name: _name,
      software: _software == null
          ? null
          : Software(name: _software.$1, version: _software.$2),
      base: base,
      versions: const [1],
      platforms: await _platforms(apps),
      motd: motd,
      about: about?.document('$base/v1/server/icon/${about.iconName}', chosen),
      account: Account(
        name: caller.name,
        state: caller.state.word,
        scopes: caller.scopes,
        bound: caller.name == null ? null : caller.bound,
        ratingCap: caller.ratingCap,
        suspension: _suspensionDoc(caller.suspension), // L-5.11-1
      ),
      auth: gate == null
          ? null
          : HandshakeAuth(
              bearerOnly: gate.auth.bearerOnly,
              skew: gate.auth.skew,
            ),
      features: features,
      limits: Limits(
        pageSize: _limit,
        saveBody: _saves?.limits.body,
        saveSize: _saves?.limits.size,
        savesKeptPerTitle: _saves?.limits.kept,
        // Closed to new ones (§ 9.1)
        savesNew: features['saves'] == docs.schema && !savesNew ? false : null,
        saveLineage: _saves?.store is SaveLineageStore ? true : null,
        savesTotalSize: _saves?.total,
        // Closed to new ones (§ 28)
        groupsNew: features['groups'] == docs.schema && !groupsNew
            ? false
            : null,
        heartbeat: features['events'] == docs.schema
            ? _eventOptions?.heartbeat
            : null,
        eventStreams: features['events'] == docs.schema
            ? _eventOptions?.streams
            : null,
        wait: features['events'] == docs.schema ? _eventOptions?.wait : null,
        syncItems: features['sync'] == docs.schema ? _syncItems : null,
        // The same for every caller (L-5.8-12)
        activityDays: gate == null ? null : _activityDays,
        messageSize: messages?.size,
        messagesPerMinute: messages?.perMinute,
        messagesPerDay: messages?.perDay,
        messagesKept: messages?.kept,
        messageDays: messages?.days,
        messageLevels: parts.quiet ? parts.levels : null,
        messageDisplays: parts.displays.isEmpty ? null : parts.displays,
        messageActions: parts.actions.isEmpty ? null : parts.actions,
        messageRich: parts.rich == 0 ? null : parts.rich,
        messageImage: parts.image == 0 ? null : parts.image,
        messageViews: parts.views ? true : null,
        appBackupSize: appLimits?.size,
        appBackupsKept: appLimits?.kept,
        appBackupsNew:
            appLimits != null && _appBackupsMode == AppBackupsMode.closed
            ? false
            : null,
        appBackupParts: appLimits == null ? null : _appBackupParts?.name,
        telemetrySize: asked?.size,
        telemetryDays: asked?.days,
        // Without it, there is no limit (L-5.10-35)
        telemetryHistoryDays: asked != null && asked.uses.contains('history')
            ? asked.historyDays
            : null,
        // L-5.10-46
        rankingsAccounts: asked != null && asked.uses.contains('rankings')
            ? asked.rankingsAccounts
            : null,
      ),
      peers: features['peers'] == docs.schema
          ? HandshakePeers(
              key: toBase64((await _grantKey!).publicKey),
              grantLifetime: _grantLifetime,
            )
          : null,
      offline: features['offline'] == docs.schema
          ? HandshakeOffline(
              lifetime: offlineSettings.lifetime,
              peers: offlineSettings.peers,
            )
          : null,
      telemetry: telemetered?.announced,
      // The same for every caller, before any token (L-4.2-19)
      asks: _asks,
      language: spoken ?? language,
      maintenance: said,
    );
    final reply = await _jsonReply(request, 200, hello.toJson());
    if (hello.language case final language?) {
      reply.headers.set('Content-Language', language);
    }
    return reply;
  }

  Future<ServerReply> _appsPage(
    ServerRequest request,
    Map<String, String> q,
    List<App> apps,
    String scope,
    _Sort sort,
  ) async {
    final size = pageSize(q['page_size'], _size, _limit);
    final releases = sort == _Sort.byRelease
        ? await _releases()
        : const <(String, String), int>{};
    final page = _cursors.paginate(
      apps,
      (a) => sort.key(a, releases),
      size,
      q['cursor'],
      scope,
    );
    return _jsonReply(
      request,
      200,
      AppsPage(
        schema: docs.schema,
        total: page.total,
        items: page.items,
        next: page.next,
      ).toJson(),
    );
  }

  Future<List<App>> _visibleApps(Caller caller) async {
    final apps = await _allApps();
    if (caller.ratingCap == null) {
      return apps;
    }
    final hider = await _hider(caller);
    return [
      for (final a in apps)
        if (!hider.hides(a.platform, a.titleId)) a,
    ];
  }

  Future<ServerReply> _apps(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final kind = q['type'] ?? '';
    final titleId = q['title_id'] ?? '';
    final text = q['q'] ?? '';
    final format = q['format'] ?? '';
    if (kind.isNotEmpty && !vocabulary.word.hasMatch(kind)) {
      throw ServerProblem.badRequest(
        'type is a lower-case word, such as base, update or dlc.',
      );
    }
    if (titleId.isNotEmpty && !vocabulary.coreId.hasMatch(titleId)) {
      throw ServerProblem.badRequest(
        'title_id is 1 to 128 letters, digits, ".", "_" and "-".',
      );
    }
    if (utf8.encode(text).length > 256) {
      throw ServerProblem.badRequest('q is 256 bytes at most.');
    }
    final sort = _Sort.of(q);
    final needle = caselessKey(text);
    final found = [
      for (final a in await _visibleApps(caller))
        if ((platform == null || a.platform == platform) &&
            (kind.isEmpty || a.type == kind) &&
            (format.isEmpty || a.format == format) &&
            (titleId.isEmpty || a.titleId == titleId) &&
            (text.isEmpty || caselessKey(a.name ?? '').contains(needle)))
          a,
    ];
    final scope = scopeOf([
      'apps',
      platform ?? '',
      kind,
      format,
      titleId,
      text,
      sort.word,
    ]);
    return _appsPage(request, q, found, scope, sort);
  }

  /// `POST <base>/v1/apps/missing` (SPEC.md § 6.3).
  Future<ServerReply> _missing(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final raw = _document(request);
    final formats = _words(raw, 'formats', formatWord);
    final satisfies = _words(raw, 'satisfies', requiresToken);
    final wanted = _model(
      'installed is a list of {app_id, version_code}, want a list.',
      () => MissingRequest.fromJson(raw),
    );
    final platform = _platformOf(request, q, true) ?? '';
    for (final i in wanted.installed) {
      if (!vocabulary.coreId.hasMatch(i.appId) || i.versionCode < 0) {
        throw ServerProblem.badRequest(
          'installed is a list of {app_id, version_code}.',
        );
      }
    }
    if (wanted.want.isEmpty ||
        wanted.want.any((w) => w != 'base' && w != 'update' && w != 'dlc')) {
      throw ServerProblem.badRequest('want lists base, update or dlc.');
    }
    final sort = _Sort.of(q);
    final all = await _visibleApps(caller);
    final found = missingApps(
      all,
      platform,
      wanted.installed,
      wanted.want,
      formats: formats,
      satisfies: satisfies,
    );
    final installed =
        [
          for (final i in wanted.installed) [i.appId, i.versionCode],
        ]..sort((a, b) {
          final c = (a[0] as String).compareTo(b[0] as String);
          return c != 0 ? c : (a[1] as int).compareTo(b[1] as int);
        });
    final wants = wanted.want.toSet().toList()..sort();
    final scope = scopeOf([
      'missing',
      platform,
      installed,
      wants,
      formats,
      satisfies,
      sort.word,
    ]);
    return _appsPage(request, q, found, scope, sort);
  }

  /// `GET <base>/v1/files/{id}` (SPEC.md § 6.6).
  Future<ServerReply> _file(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    if (await _fileHidden(caller, id)) {
      throw ServerProblem.notFound('No such file.');
    }
    final file = await _lib.file(id);
    final asked = _rangeOf(request, file);
    var length = 0;
    if (asked is! _Unsatisfiable) {
      length = switch (asked) {
        _ when request.method != 'GET' => 0,
        _Bytes(:final first, :final last) => last - first + 1,
        _ => file.size,
      };
      _checkFamily(request, caller, 'library', id, length);
    }
    final waits = length > 0 && await _inLine(request, caller, file, length);
    final reply = _serveFile(request, file);
    if (request.method == 'GET' && reply.status < 300) {
      // What the application says of it goes first
      final said =
          await _saidPace(request, caller, file) ?? (waits ? 'busy' : null);
      if (said != null) {
        reply.headers.set(paceHeader, said);
      }
      await _noteDownload(caller, id);
    }
    return reply;
  }

  Future<bool> _fileHidden(Caller caller, String id) async {
    if (caller.ratingCap == null) {
      return false;
    }
    final hider = await _hider(caller);
    final tail = '/files/$id';
    if ((await _allApps()).any(
      (a) => a.file.endsWith(tail) && hider.hides(a.platform, a.titleId),
    )) {
      return true;
    }
    if (_lib.offers('homebrew')) {
      for (final e in await _lib.homebrew(const [])) {
        if (hider.hidesHomebrew(e) &&
            packagesOf(e).any((p) => p.file.endsWith(tail))) {
          return true;
        }
      }
    }
    return false;
  }
}

/// Runs one body at a time, in the order asked: a store's reads and writes
/// that must not interleave (a count, then an addition) go through one.
final class _Serial {
  Future<void> _tail = Future<void>.value();

  Future<T> run<T>(Future<T> Function() body) async {
    final before = _tail;
    final done = Completer<void>();
    _tail = done.future;
    await before;
    try {
      return await body();
    } finally {
      done.complete();
    }
  }
}

/// What is being done with what the accounts have, so that what a deleted
/// account leaves is erased after it.
///
/// A request reads its token, then writes. An account deleted in between would
/// leave what the request writes to whoever is given its name next (L-5.7-7).
/// So the account goes first, which no request that starts later passes; then
/// [settle] waits for those that had started, and only then is what is kept of
/// it erased.
final class _Underway {
  final Set<Future<void>> _open = {};

  /// Runs [work], which reads whether an account is there, then writes for it.
  /// Nothing holds it back.
  Future<T> run<T>(Future<T> Function() work) async {
    final over = Completer<void>();
    _open.add(over.future);
    try {
      return await work();
    } finally {
      _open.remove(over.future);
      over.complete();
    }
  }

  /// Once all the work open now has ended; what starts meanwhile is let be.
  Future<void> settle() => Future.wait(_open.toList());
}

enum _Sort {
  byName('name'),
  byAdded('added'),
  byRelease('release');

  final String word;
  const _Sort(this.word);

  static _Sort of(Map<String, String> q) => switch (q['sort']) {
    null || 'name' => _Sort.byName,
    'added' => _Sort.byAdded,
    'release' => _Sort.byRelease,
    _ => throw ServerProblem.badRequest('sort is name, added, release.'),
  };

  SortKey key(App app, Map<(String, String), int> releases) => switch (this) {
    _Sort.byAdded => <Object>[
      -(app.added == null ? 0 : parseRfc3339(app.added!) ?? 0),
      app.id,
    ],
    // Newest first by the title's release; an app of a title with none comes
    // last, by id.
    _Sort.byRelease => switch (releases[(app.platform, app.titleId)]) {
      final day? => <Object>[0, -day, app.id],
      null => <Object>[1, 0, app.id],
    },
    _Sort.byName => <Object>[caselessKey(app.name ?? ''), app.id],
  };
}

/// An optional array of a missing request (`formats`, `satisfies`: SPEC.md
/// § 6.3): `null` when absent; 400 when it is not an array of at most 16 words
/// of the form. An empty array is a filter, so it is not `null`.
List<String>? _words(Map<String, Object?> doc, String name, RegExp form) {
  if (!doc.containsKey(name)) {
    return null;
  }
  final raw = doc[name];
  if (raw is! List<Object?> || raw.length > wordsMax) {
    throw ServerProblem.badRequest('$name is an array of at most 16 words.');
  }
  final out = <String>[];
  for (final item in raw) {
    if (item is String && form.hasMatch(item)) {
      out.add(item);
    } else {
      throw ServerProblem.badRequest(
        '$name holds a word that is not of the form "$name" takes.',
      );
    }
  }
  return out;
}

/// [segment] with its `%XX` escapes read; `null` for a bad escape or bytes
/// that are not UTF-8.
String? _percentDecode(String segment) {
  try {
    return Uri.decodeComponent(segment);
  } on Object {
    return null;
  }
}
