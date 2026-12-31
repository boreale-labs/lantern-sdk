// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart'
    show ClientApp, RatingCap;
import 'package:lantern_protocol/server.dart';

import 'file.dart';

const String _tables = '''
CREATE TABLE users (
    name TEXT PRIMARY KEY,
    scopes TEXT NOT NULL,
    state TEXT NOT NULL,
    created TEXT NOT NULL,
    rating_cap TEXT
);
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    device TEXT NOT NULL,
    scopes TEXT NOT NULL,
    created TEXT NOT NULL,
    key BLOB,
    rating_cap TEXT,
    invitation TEXT,
    expires TEXT,
    last_used TEXT,
    suspended INTEGER NOT NULL DEFAULT 0,
    app TEXT
);
CREATE INDEX devices_by_user ON devices(user);
CREATE TABLE invitations (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    scopes TEXT NOT NULL,
    expires TEXT NOT NULL,
    devices INTEGER NOT NULL,
    used INTEGER NOT NULL,
    rating_cap TEXT,
    note TEXT,
    created TEXT NOT NULL
)
''';

/// Made at every open rather than with a new schema: a file of schema 2 gains
/// it, and an older library leaves it be.
const String _holds = '''
CREATE TABLE IF NOT EXISTS holds (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    device TEXT NOT NULL,
    key BLOB NOT NULL,
    created TEXT NOT NULL
)
''';

/// What a file of another library may lack: the first two in one of schema 1,
/// the third in one of schema 2 from before 0.6.0, the last three in one of
/// before suspensions said why. Each goes when no such file is left to open,
/// as in the Python library.
const List<(String, String, String)> _later = [
  ('users', 'rating_cap', 'TEXT'),
  ('devices', 'suspended', 'INTEGER NOT NULL DEFAULT 0'),
  ('devices', 'app', 'TEXT'),
  // Why an access is suspended (SPEC.md § 5.11), and until when its key is
  // held: whoever does not know them reads the rest as before
  ('users', 'suspension', 'TEXT'),
  ('devices', 'suspension', 'TEXT'),
  ('holds', 'until', 'TEXT'),
];

const String _user = 'name, scopes, state, created, rating_cap, suspension';
const String _device =
    'id, token_hash, user, device, scopes, created, key, rating_cap, '
    'invitation, expires, last_used, suspended, app, suspension';
const String _invitation =
    'id, code, user, scopes, expires, devices, used, rating_cap, note, created';

List<String> _scopes(String text) => switch (jsonDecode(text)) {
  final List<Object?> list => [
    for (final scope in list)
      if (scope is String) scope,
  ],
  _ => throw const FormatException('scopes are not a list'),
};

String? _capText(RatingCap? cap) => cap == null ? null : jsonEncode(cap);

RatingCap? _cap(StoreRow row, int at) {
  final text = row.textOrNull(at);
  return text == null ? null : RatingCap.fromJson(jsonDecode(text));
}

String? _appText(ClientApp? app) => app == null ? null : jsonEncode(app);

String? _timeText(int? unix) => unix == null ? null : writeTime(unix);

/// A suspension as every language's store writes it: the absent left out,
/// `messages` only when closed.
String? _suspensionText(AccessSuspension? kept) => kept == null
    ? null
    : jsonEncode({
        'reason': ?kept.reason,
        'language': ?kept.language,
        'until': ?_timeText(kept.until),
        if (!kept.messages) 'messages': false,
      });

AccessSuspension? _suspension(StoreRow row, int at) {
  final text = row.textOrNull(at);
  if (text == null) {
    return null;
  }
  final doc = jsonDecode(text);
  if (doc is! Map<String, Object?>) {
    throw const FormatException('a suspension is not an object');
  }
  String? said(String name) => switch (doc[name]) {
    final String value => value,
    _ => null,
  };
  final until = said('until');
  return AccessSuspension(
    reason: said('reason'),
    language: said('language'),
    until: until == null ? null : readTime(until),
    messages: doc['messages'] != false,
  );
}

AccountInfo _userOf(StoreRow row) => AccountInfo(
  row.text(0),
  _scopes(row.text(1)),
  frozen: row.text(2) == 'frozen',
  created: row.time(3),
  ratingCap: _cap(row, 4),
  suspension: _suspension(row, 5),
);

(String, TokenRecord) _deviceOf(StoreRow row) {
  final app = row.textOrNull(12);
  return (
    row.text(1),
    TokenRecord(
      id: row.text(0),
      account: row.text(2),
      device: row.text(3),
      scopes: _scopes(row.text(4)),
      created: row.time(5),
      key: row.bytesOrNull(6),
      ratingCap: _cap(row, 7),
      invitation: row.textOrNull(8),
      expires: row.timeOrNull(9),
      lastUsed: row.timeOrNull(10),
      suspended: row.integer(11) != 0,
      app: app == null ? null : ClientApp.fromJson(jsonDecode(app)),
      suspension: _suspension(row, 13),
    ),
  );
}

AccountInvitation _invitationOf(StoreRow row) => AccountInvitation(
  id: row.text(0),
  code: row.text(1),
  user: row.text(2),
  scopes: _scopes(row.text(3)),
  expires: row.time(4),
  devices: row.integer(5),
  used: row.integer(6),
  ratingCap: _cap(row, 7),
  note: row.textOrNull(8),
  created: row.time(9),
);

/// Whether two codes are the same, in time that tells nothing of where they
/// differ.
bool _sameCode(String kept, String typed) {
  final a = utf8.encode(kept.replaceAll(RegExp(r'[\s-]'), '').toUpperCase());
  final b = utf8.encode(typed);
  var different = a.length ^ b.length;
  for (var i = 0; i < a.length && i < b.length; i++) {
    different |= a[i] ^ b[i];
  }
  return different == 0;
}

/// The accounts, their devices and their invitations in a SQLite file (SPEC.md
/// § 5.1, § 5.5, § 5.7, § 5.11): what `MemoryAccounts` and `MemoryTokens` are together,
/// surviving a restart. Give it to `ServerAuth` as its accounts, its tokens and
/// its `admin`.
///
/// Of a token, its hash alone is kept. An invitation's code is kept as it was
/// shown, for the administration shows it again: hence a file for its owner's
/// eyes only. A device belongs to an account of the same file, and goes with it,
/// as its invitations do.
///
/// A call works at once, on the isolate that makes it, and waits up to five
/// seconds for another process that writes.
final class SqliteAccounts
    implements Accounts, AccountAdmin, SuspensionAdmin, Tokens, Holds {
  final StoreFile _file;

  /// Opens the file at [path], made when it is not there. Throws a
  /// [StoreSchemaException] for one written by a newer version, and a
  /// `FileSystemException` for a link.
  SqliteAccounts.open(String path)
    : _file = StoreFile.open(
        path,
        what: 'accounts',
        schema: 2,
        tables: _tables,
        added: const {'holds': _holds},
        columns: _later,
      ) {
    // Each commit reaches the disk: a token revoked must not come back after a
    // power cut
    _file.execute('PRAGMA synchronous = FULL');
  }

  /// Closes the file, once the server has stopped.
  void close() => _file.close();

  // The accounts.

  @override
  AccountInfo? account(String name) {
    final row = _file.select('SELECT $_user FROM users WHERE name = ?', [
      name,
    ]).firstOrNull;
    return row == null ? null : _userOf(row);
  }

  /// The accounts, by name.
  @override
  List<AccountInfo> users() => [
    for (final row in _file.select('SELECT $_user FROM users ORDER BY name'))
      _userOf(row),
  ];

  @override
  void createUser(AccountInfo account) => _file.write(() {
    if (this.account(account.name) != null) {
      throw const AdminException(AdminFailure.exists);
    }
    _file.execute('INSERT INTO users ($_user) VALUES (?, ?, ?, ?, ?, ?)', [
      account.name,
      jsonEncode(account.scopes),
      account.frozen ? 'frozen' : 'active',
      writeTime(
        account.created ?? DateTime.now().millisecondsSinceEpoch ~/ 1000,
      ),
      _capText(account.ratingCap),
      account.frozen ? _suspensionText(account.suspension) : null,
    ]);
  });

  /// Freezes or thaws an account and gives it scopes; its devices' scopes are
  /// cut back with its own. [frozen] given, either way, erases its suspension.
  @override
  AccountInfo? updateUser(String name, {bool? frozen, List<String>? scopes}) =>
      _file.write(() {
        if (frozen != null) {
          _file.execute(
            'UPDATE users SET state = ?, suspension = NULL WHERE name = ?',
            [frozen ? 'frozen' : 'active', name],
          );
        }
        if (scopes != null) {
          _giveScopes(name, scopes);
        }
        return account(name);
      });

  @override
  AccountInfo? suspendUser(
    String name,
    AccessSuspension suspension, {
    List<String>? scopes,
  }) => _file.write(() {
    _file.execute(
      "UPDATE users SET state = 'frozen', suspension = ? WHERE name = ?",
      [_suspensionText(suspension), name],
    );
    if (scopes != null) {
      _giveScopes(name, scopes);
    }
    return account(name);
  });

  /// Within a write.
  void _giveScopes(String name, List<String> scopes) {
    _file.execute('UPDATE users SET scopes = ? WHERE name = ?', [
      jsonEncode(scopes),
      name,
    ]);
    for (final row in _file.select(
      'SELECT id, scopes FROM devices WHERE user = ?',
      [name],
    )) {
      _file.execute('UPDATE devices SET scopes = ? WHERE id = ?', [
        jsonEncode([
          for (final scope in _scopes(row.text(1)))
            if (scopes.contains(scope)) scope,
        ]),
        row.text(0),
      ]);
    }
  }

  /// Gives an account the most it may see of what is rated (SPEC.md § 5.6), or
  /// lifts it with `null`; `false` for an unknown name.
  bool setRatingCap(String name, RatingCap? cap) => _file.write(
    () =>
        _file.change('UPDATE users SET rating_cap = ? WHERE name = ?', [
          _capText(cap),
          name,
        ]) >
        0,
  );

  /// Deletes an account, its devices and its invitations; `false` for an unknown
  /// name. `LanternServer.deleteAccount` also erases what the other stores have
  /// of it.
  @override
  bool deleteUser(String name) => _file.write(
    () => _file.change('DELETE FROM users WHERE name = ?', [name]) > 0,
  );

  // The devices.

  @override
  void insert(String hash, TokenRecord record) => _file.write(
    () => _file.execute(
      'INSERT INTO devices ($_device) '
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [
        record.id,
        hash,
        record.account,
        record.device,
        jsonEncode(record.scopes),
        writeTime(record.created),
        record.key,
        _capText(record.ratingCap),
        record.invitation,
        _timeText(record.expires),
        _timeText(record.lastUsed),
        record.suspended ? 1 : 0,
        _appText(record.app),
        _suspensionText(record.suspension),
      ],
    ),
  );

  @override
  TokenRecord? find(String hash) {
    final row = _file.select(
      'SELECT $_device FROM devices WHERE token_hash = ?',
      [hash],
    ).firstOrNull;
    return row == null ? null : _deviceOf(row).$2;
  }

  @override
  List<(String, TokenRecord)> list() => [
    for (final row in _file.select(
      'SELECT $_device FROM devices ORDER BY rowid',
    ))
      _deviceOf(row),
  ];

  @override
  bool revoke(String hash) => _file.write(
    () => _file.change('DELETE FROM devices WHERE token_hash = ?', [hash]) > 0,
  );

  @override
  TokenRecord? update(
    String hash, {
    String? device,
    ClientApp? app,
    int? lastUsed,
  }) => _file.write(() {
    // COALESCE: what is not given stays
    _file.execute(
      'UPDATE devices SET device = COALESCE(?, device), '
      'app = COALESCE(?, app), last_used = COALESCE(?, last_used) '
      'WHERE token_hash = ?',
      [device, _appText(app), _timeText(lastUsed), hash],
    );
    return find(hash);
  });

  /// Holds back the device [id] (`d_…`), for [suspension] when given, or
  /// lifts that: it stays paired, and is answered as a frozen account's would
  /// be. `false` for an unknown one.
  bool setSuspended(
    String id, {
    required bool suspended,
    AccessSuspension? suspension,
  }) => _file.write(
    () =>
        _file.change(
          'UPDATE devices SET suspended = ?, suspension = ? WHERE id = ?',
          [
            suspended ? 1 : 0,
            suspended ? _suspensionText(suspension) : null,
            id,
          ],
        ) >
        0,
  );

  // The keys of suspended devices that signed out.

  @override
  void hold(TokenRecord device) {
    final key = device.key;
    if (key == null) {
      return;
    }
    _file.write(
      () => _file.execute(
        'INSERT OR REPLACE INTO holds (id, user, device, key, created, until) '
        'VALUES (?, ?, ?, ?, ?, ?)',
        [
          device.id,
          device.account,
          device.device,
          key,
          writeTime(DateTime.now().millisecondsSinceEpoch ~/ 1000),
          _timeText(device.suspension?.until),
        ],
      ),
    );
  }

  @override
  List<Hold> holds() => [
    for (final row in _file.select(
      'SELECT id, user, device, key, created, until FROM holds '
      'ORDER BY created, id',
    ))
      Hold(
        id: row.text(0),
        account: row.text(1),
        device: row.text(2),
        key: row.bytesOrNull(3)!,
        created: row.time(4),
        until: row.timeOrNull(5),
      ),
  ];

  @override
  bool releaseHold(String id) => _file.write(
    () => _file.change('DELETE FROM holds WHERE id = ?', [id]) > 0,
  );

  @override
  bool keySuspended(Uint8List key) {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    // The dates sort as their texts do
    return _file.select(
          'SELECT 1 FROM holds WHERE key = ? '
          'AND (until IS NULL OR until > ?)',
          [key, writeTime(now)],
        ).isNotEmpty ||
        _file
            .select(
              'SELECT suspension FROM devices '
              'WHERE key = ? AND suspended <> 0',
              [key],
            )
            .any((row) => !(_suspension(row, 0)?.overAt(now) ?? false));
  }

  // The invitations.

  @override
  List<AccountInvitation> invitations() => [
    for (final row in _file.select(
      'SELECT $_invitation FROM invitations ORDER BY rowid',
    ))
      _invitationOf(row),
  ];

  @override
  void createInvitation(AccountInvitation invitation) => _file.write(
    () => _file.execute(
      'INSERT INTO invitations ($_invitation) '
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [
        invitation.id,
        invitation.code,
        invitation.user,
        jsonEncode(invitation.scopes),
        writeTime(invitation.expires),
        invitation.devices,
        invitation.used,
        _capText(invitation.ratingCap),
        invitation.note,
        writeTime(invitation.created),
      ],
    ),
  );

  @override
  bool revokeInvitation(String id) => _file.write(
    () => _file.change('DELETE FROM invitations WHERE id = ?', [id]) > 0,
  );

  @override
  AccountInvitation? redeem(String code, int now) => _file.write(() {
    // Every code is compared, in time that tells nothing of which matched
    AccountInvitation? found;
    for (final invitation in invitations()) {
      if (_sameCode(invitation.code, code)) {
        found = invitation;
      }
    }
    if (found == null || !found.redeemable(now)) {
      return null;
    }
    _file.execute('UPDATE invitations SET used = used + 1 WHERE id = ?', [
      found.id,
    ]);
    return found.withUsed(found.used + 1);
  });
}
