// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Who calls (SPEC.md § 5.1, § 5.4): accounts, tokens kept as hashes, and what
/// decides who may approve a device.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../client.dart' show Entropy, secureEntropy;
import '../digest.dart' show sha256Hex;
import '../generated/models.dart' show ClientApp, RatingCap;
import '../signatures.dart' show defaultSkew;
import 'message.dart';
import 'seal.dart' show sameBytes;

/// The time of the machine, Unix seconds.
int _wall() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

/// Why an access is suspended and until when (SPEC.md § 5.11), as its account
/// or its device keeps it.
final class AccessSuspension {
  /// What the person who runs the server wrote for the one suspended to read:
  /// never a private note.
  final String? reason;

  /// The language [reason] is in, as a tag (`en`, `pt-BR`).
  final String? language;

  /// When it ends by itself, Unix seconds; `null` when someone lifts it.
  final int? until;

  /// Whether the suspended one keeps their messages.
  final bool messages;

  /// What is suspended, `account` or `device`: the server sets it on a
  /// [Caller], and no store keeps it.
  final String of;

  /// A suspension.
  const AccessSuspension({
    this.reason,
    this.language,
    this.until,
    this.messages = true,
    this.of = 'account',
  });

  /// Whether [until] has passed at [now] (Unix seconds): the suspension is
  /// lifted then (L-5.11-4).
  bool overAt(int now) {
    final end = until;
    return end != null && end <= now;
  }

  @override
  bool operator ==(Object other) =>
      other is AccessSuspension &&
      other.reason == reason &&
      other.language == language &&
      other.until == until &&
      other.messages == messages &&
      other.of == of;

  @override
  int get hashCode => Object.hash(reason, language, until, messages, of);
}

/// What the server knows of an account (SPEC.md § 5.1).
final class AccountInfo {
  /// The account's name.
  final String name;

  /// The scopes it holds.
  final List<String> scopes;

  final bool _frozen;

  /// Why, when it is frozen (SPEC.md § 5.11); `null` when nothing says.
  final AccessSuspension? suspension;

  /// When it was made, Unix seconds.
  final int? created;

  /// The most it may see of what is rated (SPEC.md § 5.6).
  final RatingCap? ratingCap;

  /// An account.
  const AccountInfo(
    this.name,
    this.scopes, {
    bool frozen = false,
    this.created,
    this.ratingCap,
    this.suspension,
  }) : _frozen = frozen;

  /// Whether it is frozen now: it may do nothing but read why, and its
  /// messages (SPEC.md § 5.11). A [suspension] past its end freezes nothing.
  bool get frozen => frozenAt(_wall());

  /// [frozen] at [now], Unix seconds.
  bool frozenAt(int now) => _frozen && !(suspension?.overAt(now) ?? false);
}

/// The accounts the application keeps.
abstract interface class Accounts {
  /// The account named [name], or `null`.
  FutureOr<AccountInfo?> account(String name);
}

/// An invitation lets a device pair without anyone signing in (SPEC.md
/// § 5.5).
final class AccountInvitation {
  /// Its id (`i_…`).
  final String id;

  /// The secret that redeems it: 16 symbols of the pairing alphabet, in groups
  /// of 4.
  final String code;

  /// The account the devices join.
  final String user;

  /// What they may do: some of the account's scopes.
  final List<String> scopes;

  /// When it stops, Unix seconds; 30 days ahead at most.
  final int expires;

  /// How many devices may redeem it, 1 to 100.
  final int devices;

  /// How many did.
  final int used;

  /// The cap its devices carry (SPEC.md § 5.6).
  final RatingCap? ratingCap;

  /// A note for people.
  final String? note;

  /// When it was made, Unix seconds.
  final int created;

  /// An invitation.
  const AccountInvitation({
    required this.id,
    required this.code,
    required this.user,
    required this.scopes,
    required this.expires,
    required this.devices,
    this.used = 0,
    this.ratingCap,
    this.note,
    required this.created,
  });

  /// Whether it can still pair a device at [now] (Unix seconds).
  bool redeemable(int now) => used < devices && expires > now;

  /// The same invitation, [used] times redeemed.
  AccountInvitation withUsed(int used) => AccountInvitation(
    id: id,
    code: code,
    user: user,
    scopes: scopes,
    expires: expires,
    devices: devices,
    used: used,
    ratingCap: ratingCap,
    note: note,
    created: created,
  );
}

/// Why an administration of accounts refuses.
enum AdminFailure {
  /// The name is taken: the API says 409.
  exists,

  /// The store will not delete the account (one its own configuration
  /// defines, a file it only reads): the API says 409.
  kept,
}

/// Thrown by an [AccountAdmin] for what it refuses; any other error is the
/// store failing, and the server answers 500.
final class AdminException implements Exception {
  /// Why.
  final AdminFailure failure;

  /// A refusal.
  const AdminException(this.failure);

  @override
  String toString() => switch (failure) {
    AdminFailure.exists => 'AdminException: this account exists',
    AdminFailure.kept =>
      'AdminException: this account is defined by the server\'s configuration',
  };
}

/// What a store of accounts also implements to offer the family `admin`
/// (SPEC.md § 5.7) and invitations (§ 5.5): the accounts to list, make, change
/// and delete, and the invitations. [MemoryAccounts] implements it; give it to
/// [ServerAuth.admin].
abstract interface class AccountAdmin {
  /// The accounts.
  FutureOr<List<AccountInfo>> users();

  /// Makes an account; throws an [AdminException] of [AdminFailure.exists]
  /// for a name that is taken.
  FutureOr<void> createUser(AccountInfo account);

  /// Freezes or thaws an account (when [frozen] is given) and gives it
  /// [scopes] (when given); `null` for an unknown name. [frozen] given, either
  /// way, erases the account's suspension (L-5.11-13); without it, the
  /// suspension stays.
  FutureOr<AccountInfo?> updateUser(
    String name, {
    bool? frozen,
    List<String>? scopes,
  });

  /// Deletes the account; `false` for an unknown name, an [AdminException] of
  /// [AdminFailure.kept] for one the store will not delete. Its devices,
  /// invitations, backups and requests are the server's to erase.
  FutureOr<bool> deleteUser(String name);

  /// Every invitation kept, redeemable or not.
  FutureOr<List<AccountInvitation>> invitations();

  /// Keeps an invitation, whose id and code the server made.
  FutureOr<void> createInvitation(AccountInvitation invitation);

  /// Revokes an invitation: its code then gives 410; `false` for an unknown
  /// id.
  FutureOr<bool> revokeInvitation(String id);

  /// Counts a device against the invitation of [code] (as the server typed it:
  /// upper case, without spaces or dashes) at once, even when devices redeem
  /// it together (L-5.5-2), and gives it; `null` when it is unknown, expired,
  /// revoked or used up at [now].
  FutureOr<AccountInvitation?> redeem(String code, int now);
}

/// What an [AccountAdmin] also implements to keep why an account is suspended
/// (SPEC.md § 5.11). [MemoryAccounts] does. A server over a store without it
/// freezes accounts, and answers a `suspension` with 409.
abstract interface class SuspensionAdmin {
  /// Freezes the account [name] with [suspension], which replaces the one it
  /// had, and gives it [scopes] (when given), at once; `null` for an unknown
  /// name.
  FutureOr<AccountInfo?> suspendUser(
    String name,
    AccessSuspension suspension, {
    List<String>? scopes,
  });
}

/// Accounts held in memory, for tests, demos and small servers.
final class MemoryAccounts implements Accounts, AccountAdmin, SuspensionAdmin {
  final Map<String, AccountInfo> _table = <String, AccountInfo>{};
  final Map<String, AccountInvitation> _invitations =
      <String, AccountInvitation>{};

  /// Accounts held in memory.
  MemoryAccounts();

  /// Adds [account], replacing the one of its name.
  void insert(AccountInfo account) => _table[account.name] = account;

  /// Freezes, for [suspension] when given, or thaws the account [name];
  /// whether it exists.
  bool setFrozen(String name, bool frozen, {AccessSuspension? suspension}) {
    final found = _table[name];
    if (found == null) {
      return false;
    }
    _table[name] = AccountInfo(
      found.name,
      found.scopes,
      frozen: frozen,
      created: found.created,
      ratingCap: found.ratingCap,
      suspension: frozen ? suspension : null,
    );
    return true;
  }

  @override
  AccountInfo? suspendUser(
    String name,
    AccessSuspension suspension, {
    List<String>? scopes,
  }) {
    final found = _table[name];
    if (found == null) {
      return null;
    }
    return _table[name] = AccountInfo(
      found.name,
      scopes ?? found.scopes,
      frozen: true,
      created: found.created,
      ratingCap: found.ratingCap,
      suspension: suspension,
    );
  }

  /// Removes the account [name]; whether it existed.
  bool remove(String name) => _table.remove(name) != null;

  @override
  AccountInfo? account(String name) => _table[name];

  @override
  List<AccountInfo> users() => _table.values.toList();

  @override
  void createUser(AccountInfo account) {
    if (_table.containsKey(account.name)) {
      throw const AdminException(AdminFailure.exists);
    }
    _table[account.name] = account;
  }

  @override
  AccountInfo? updateUser(String name, {bool? frozen, List<String>? scopes}) {
    final found = _table[name];
    if (found == null) {
      return null;
    }
    return _table[name] = AccountInfo(
      found.name,
      scopes ?? found.scopes,
      frozen: frozen ?? found._frozen,
      created: found.created,
      ratingCap: found.ratingCap,
      suspension: frozen == null ? found.suspension : null,
    );
  }

  @override
  bool deleteUser(String name) => _table.remove(name) != null;

  @override
  List<AccountInvitation> invitations() => _invitations.values.toList();

  @override
  void createInvitation(AccountInvitation invitation) =>
      _invitations[invitation.id] = invitation;

  @override
  bool revokeInvitation(String id) => _invitations.remove(id) != null;

  @override
  AccountInvitation? redeem(String code, int now) {
    // Every code is compared, in time that tells nothing of which matched.
    AccountInvitation? found;
    final wanted = utf8.encode(code);
    for (final invitation in _invitations.values) {
      final typed = utf8.encode(
        invitation.code.replaceAll(RegExp(r'[\s-]'), '').toUpperCase(),
      );
      if (sameBytes(typed, wanted)) {
        found = invitation;
      }
    }
    if (found == null ||
        !found.redeemable(now) ||
        !_table.containsKey(found.user)) {
      return null;
    }
    return _invitations[found.id] = found.withUsed(found.used + 1);
  }
}

/// A token the server gave (SPEC.md § 5.1): kept by the hash of the token,
/// never the token itself.
final class TokenRecord {
  /// The device's id (`d_…`).
  final String id;

  /// The account it belongs to.
  final String account;

  /// The device's name.
  final String device;

  /// The scopes it was given.
  final List<String> scopes;

  /// When it was made, Unix seconds.
  final int created;

  /// When it ends, Unix seconds; `null` never.
  final int? expires;

  /// The 32 bytes of the device key it is bound to (SPEC.md § 5.4), or `null`.
  final Uint8List? key;

  /// The most it may see of what is rated; the account's may be stricter.
  final RatingCap? ratingCap;

  /// The id of the invitation (`i_…`) the device paired with, or `null` when
  /// someone approved it (SPEC.md § 5.5, § 5.7).
  final String? invitation;

  /// What the device said of its client when it paired, or since (SPEC.md
  /// § 5.2, § 5.8).
  final ClientApp? app;

  /// When a request last came with it, Unix seconds, to the minute.
  final int? lastUsed;

  final bool _suspended;

  /// Why, when it is suspended (SPEC.md § 5.11); `null` when nothing says.
  final AccessSuspension? suspension;

  /// A token's record.
  const TokenRecord({
    required this.id,
    required this.account,
    required this.device,
    required this.scopes,
    required this.created,
    this.expires,
    this.key,
    this.ratingCap,
    this.invitation,
    this.app,
    this.lastUsed,
    bool suspended = false,
    this.suspension,
  }) : _suspended = suspended;

  /// Whether the server's owner holds the device back now: it stays paired,
  /// and is answered as a frozen account's would be until that is lifted. A
  /// [suspension] past its end holds nothing back.
  bool get suspended => suspendedAt(_wall());

  /// [suspended] at [now], Unix seconds.
  bool suspendedAt(int now) =>
      _suspended && !(suspension?.overAt(now) ?? false);

  /// The same record, with what is given changed.
  TokenRecord updated({String? device, ClientApp? app, int? lastUsed}) =>
      TokenRecord(
        id: id,
        account: account,
        device: device ?? this.device,
        scopes: scopes,
        created: created,
        expires: expires,
        key: key,
        ratingCap: ratingCap,
        invitation: invitation,
        app: app ?? this.app,
        lastUsed: lastUsed ?? this.lastUsed,
        suspended: _suspended,
        suspension: suspension,
      );
}

/// The tokens the application keeps, by their hash ([tokenHash]).
abstract interface class Tokens {
  /// Keeps [record] under [hash].
  FutureOr<void> insert(String hash, TokenRecord record);

  /// The record under [hash], or `null`.
  FutureOr<TokenRecord?> find(String hash);

  /// Every record, by hash.
  FutureOr<List<(String, TokenRecord)>> list();

  /// Forgets the token under [hash]; whether there was one.
  FutureOr<bool> revoke(String hash);

  /// Changes what is given of the token under [hash] ([TokenRecord.updated]):
  /// the device's name, its client, when it last came (once a minute at most).
  /// The record after, or `null` when there is none: a token revoked meanwhile
  /// must not come back.
  FutureOr<TokenRecord?> update(
    String hash, {
    String? device,
    ClientApp? app,
    int? lastUsed,
  });
}

/// Tokens held in memory, for tests, demos and small servers.
final class MemoryTokens implements Tokens, Holds {
  final Map<String, TokenRecord> _table = <String, TokenRecord>{};
  final Map<String, Hold> _holds = <String, Hold>{};

  /// Tokens held in memory.
  MemoryTokens();

  @override
  void insert(String hash, TokenRecord record) => _table[hash] = record;

  @override
  TokenRecord? find(String hash) => _table[hash];

  @override
  List<(String, TokenRecord)> list() => [
    for (final e in _table.entries) (e.key, e.value),
  ];

  @override
  bool revoke(String hash) => _table.remove(hash) != null;

  /// Holds back the device [id] (`d_…`), for [suspension] when given, or
  /// lifts that; `false` for an unknown one.
  bool setSuspended(
    String id, {
    required bool suspended,
    AccessSuspension? suspension,
  }) {
    for (final MapEntry(:key, value: r) in _table.entries) {
      if (r.id == id) {
        _table[key] = TokenRecord(
          id: r.id,
          account: r.account,
          device: r.device,
          scopes: r.scopes,
          created: r.created,
          expires: r.expires,
          key: r.key,
          ratingCap: r.ratingCap,
          invitation: r.invitation,
          app: r.app,
          lastUsed: r.lastUsed,
          suspended: suspended,
          suspension: suspended ? suspension : null,
        );
        return true;
      }
    }
    return false;
  }

  @override
  void hold(TokenRecord device) {
    final key = device.key;
    if (key != null) {
      _holds[device.id] = Hold(
        id: device.id,
        account: device.account,
        device: device.device,
        key: key,
        created: _wall(),
        until: device.suspension?.until,
      );
    }
  }

  @override
  List<Hold> holds() => _holds.values.toList()
    ..sort((a, b) {
      final c = a.created.compareTo(b.created);
      return c != 0 ? c : a.id.compareTo(b.id);
    });

  @override
  bool releaseHold(String id) => _holds.remove(id) != null;

  @override
  bool keySuspended(Uint8List key) =>
      _holds.values.any((h) => !h.overAt(_wall()) && sameBytes(h.key, key)) ||
      _table.values.any((r) {
        final bound = r.key;
        return r.suspended && bound != null && sameBytes(bound, key);
      });

  @override
  TokenRecord? update(
    String hash, {
    String? device,
    ClientApp? app,
    int? lastUsed,
  }) {
    final found = _table[hash];
    return found == null
        ? null
        : _table[hash] = found.updated(
            device: device,
            app: app,
            lastUsed: lastUsed,
          );
  }
}

/// The device key of a suspended device that signed out (SPEC.md § 5.11): no
/// key held is paired again, until the hold is released or its account deleted.
final class Hold {
  /// The device's former id (`d_…`).
  final String id;

  /// The account it belonged to.
  final String account;

  /// The device's name.
  final String device;

  /// The 32 bytes of its device key.
  final Uint8List key;

  /// When it was held, Unix seconds.
  final int created;

  /// When the suspension it keeps ends by itself, Unix seconds; `null` when
  /// it lasts until released.
  final int? until;

  /// A hold.
  const Hold({
    required this.id,
    required this.account,
    required this.device,
    required this.key,
    required this.created,
    this.until,
  });

  /// Whether [until] has passed at [now], Unix seconds.
  bool overAt(int now) {
    final end = until;
    return end != null && end <= now;
  }
}

/// What a [Tokens] also implements so that signing out does not lift a
/// suspension (SPEC.md § 5.11, L-5.11-11). [MemoryTokens] does. Without it the
/// server asks [Tokens.list] alone: a suspended device that signs out is then
/// forgotten, and pairs again as any other.
abstract interface class Holds {
  /// Keeps the key of the suspended [device] that signs out, until its
  /// suspension's end when it has one; nothing for one without a key.
  FutureOr<void> hold(TokenRecord device);

  /// The keys held, the oldest first.
  FutureOr<List<Hold>> holds();

  /// Releases the hold [id]; `false` when there is none.
  FutureOr<bool> releaseHold(String id);

  /// Whether [key] is held by a suspension not over, or is that of a suspended
  /// device, its token expired or not.
  FutureOr<bool> keySuspended(Uint8List key);
}

/// How a token is kept: the SHA-256 of its text, in hex.
String tokenHash(String token) => sha256Hex(utf8.encode(token));

/// Who may approve a device on the pairing page: the application's own
/// sign-in. No password goes through the server's routes (SPEC.md § 5.2).
abstract interface class Approver {
  /// The account that is signed in for [request], or `null`.
  FutureOr<String?> account(ServerRequest request);
}

/// How the server knows who calls and pairs devices (SPEC.md § 5).
final class ServerAuth {
  /// The accounts.
  final Accounts accounts;

  /// The tokens.
  final Tokens tokens;

  /// Draws the random bytes of tokens and codes.
  final Entropy entropy;

  /// Whether the library is public: a caller without a token reads it.
  bool public;

  /// Whether a token may go without a key: `true` takes a token alone; `false`
  /// asks every token to be bound to a device key (SPEC.md § 5.4).
  bool bearerOnly;

  /// The most a signature's `created` may be off the server's clock, seconds.
  int skew;

  /// How long a token lives, seconds; `null` never ends.
  int? tokenLifetime;

  /// The path of the pairing page.
  String pairPath;

  /// The fingerprint of the server's key, shown on the pairing page so that a
  /// person can compare it with the device's (SPEC.md § 5.3).
  String? fingerprint;

  /// The seconds between two polls of a device.
  int pairInterval;

  /// How long a pairing code lives, seconds: 600 at most.
  int pairExpires;

  /// The pairings an address may start: a count and a window, seconds.
  (int, int) pairRate;

  /// The wrong codes an address may try: a count and a window, seconds.
  (int, int) pairAttempts;

  /// How many live nonces the server keeps (200 000 by default): past it a new
  /// nonce is refused with a 429 `slow_down`, never one forgotten before its
  /// time (SPEC.md § 5.4). One device holds a tenth of them at most.
  int nonceLimit;

  /// How many of them one network holds (an IPv4 address, an IPv6 /64), a
  /// quarter of [nonceLimit] when `null`. Raise it where many devices come by
  /// one address; behind a proxy, name it instead (`trustedProxies` of `serve`
  /// and `lanternHandler`). An address known to be a proxy's has no such limit.
  int? nonceNetworkLimit;

  /// Who may approve on the pairing page; `null` has the application approve
  /// by [LanternServer.approvePairing].
  Approver? approver;

  /// The administration of accounts and invitations (SPEC.md § 5.5, § 5.7):
  /// the family `admin`, and invitations a device pairs with. [accounts] often
  /// is the same object ([MemoryAccounts] is both); `null` offers neither.
  AccountAdmin? admin;

  /// The SHA-256 of the server certificate's key, hex (SPEC.md § 5.3).
  String? spki;

  /// Auth with the given stores and the defaults for the rest.
  ServerAuth(
    this.accounts,
    this.tokens, {
    this.entropy = secureEntropy,
    this.public = false,
    this.bearerOnly = true,
    this.skew = defaultSkew,
    this.tokenLifetime,
    this.pairPath = '/pair',
    this.fingerprint,
    this.pairInterval = 5,
    this.pairExpires = 600,
    this.pairRate = (30, 60),
    this.pairAttempts = (10, 600),
    this.nonceLimit = 200000,
    this.nonceNetworkLimit,
    this.approver,
    this.spki,
    this.admin,
  });
}
