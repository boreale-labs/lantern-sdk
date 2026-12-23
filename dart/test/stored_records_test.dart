// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// An application that keeps what a server holds in a database of its own can
// make each record again from what it reads, every field included, with the
// public library alone: the constructors are `const` or public, and what a
// record holds reads back from JSON.

import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

/// Through a disk: only what JSON holds comes back.
Map<String, Object?> _kept(Map<String, Object?> record) =>
    jsonDecode(jsonEncode(record)) as Map<String, Object?>;

List<String> _strings(Object? list) => [
  for (final item in list! as List<Object?>) item! as String,
];

void main() {
  test('a token', () {
    Map<String, Object?> write(TokenRecord t) => {
      'id': t.id,
      'account': t.account,
      'device': t.device,
      'scopes': t.scopes,
      'created': t.created,
      'expires': t.expires,
      'key': t.key == null ? null : base64Encode(t.key!),
      'rating_cap': t.ratingCap?.toJson(),
      'invitation': t.invitation,
      'app': t.app?.toJson(),
      'last_used': t.lastUsed,
      'suspended': t.suspended,
    };
    TokenRecord read(Map<String, Object?> json) => TokenRecord(
      id: json['id']! as String,
      account: json['account']! as String,
      device: json['device']! as String,
      scopes: _strings(json['scopes']),
      created: json['created']! as int,
      expires: json['expires'] as int?,
      key: json['key'] == null ? null : base64Decode(json['key']! as String),
      ratingCap: json['rating_cap'] == null
          ? null
          : RatingCap.fromJson(json['rating_cap']! as Map<String, Object?>),
      invitation: json['invitation'] as String?,
      app: json['app'] == null
          ? null
          : ClientApp.fromJson(json['app']! as Map<String, Object?>),
      lastUsed: json['last_used'] as int?,
      suspended: json['suspended']! as bool,
    );
    final whole = _kept({
      'id': 'd_1',
      'account': 'lea',
      'device': 'console',
      'scopes': ['library', 'saves'],
      'created': 1,
      'expires': 2,
      'key': base64Encode(List<int>.filled(32, 7)),
      'rating_cap': {'age': 12, 'unrated': 'hide'},
      'invitation': 'i_1',
      'app': {'name': 'Paper Shelf', 'version': '2.1.0'},
      'last_used': 60,
      'suspended': true,
    });
    expect(write(read(whole)), whole);
    // And a store takes it back: the device goes on with the token it has
    final tokens = MemoryTokens();
    tokens.insert('hash', read(whole));
    expect(write(tokens.find('hash')!), whole);
    expect(write(tokens.update('hash')!), whole);
  });

  test('a request', () {
    Map<String, Object?> write(StoredRequest r) => {
      'id': r.id,
      'user': r.user,
      'platform': r.platform,
      'title_id': r.titleId,
      'name': r.name,
      'status': r.status,
      'created': r.created,
      'updated': r.updated,
      'reason': r.reason,
    };
    final whole = _kept({
      'id': 'r_1',
      'user': 'lea',
      'platform': 'switch',
      'title_id': '0100000000000001',
      'name': 'Frostline',
      'status': 'declined',
      'created': 1,
      'updated': 2,
      'reason': 'not this year',
    });
    final read = StoredRequest(
      id: whole['id']! as String,
      user: whole['user']! as String,
      platform: whole['platform']! as String,
      titleId: whole['title_id']! as String,
      name: whole['name'] as String?,
      status: whole['status']! as String,
      created: whole['created']! as int,
      updated: whole['updated'] as int?,
      reason: whole['reason'] as String?,
    );
    expect(write(read), whole);
  });

  test('an upload under way', () {
    final save = _kept({
      'save_id': '',
      'platform': 'switch',
      'title_id': '0100000000000001',
      'created': '',
      'size': 3,
      'sha256': 'ab' * 32,
      'device': 'console',
    });
    final read = UploadSession(
      id: 'u_1',
      user: 'lea',
      save: Save.fromJson(save),
      expires: 9,
      offset: 2,
    );
    expect(read.save.toJson(), save);
    expect(
      (read.id, read.user, read.expires, read.offset),
      ('u_1', 'lea', 9, 2),
    );
  });

  test('an invitation', () {
    const cap = {'age': 10};
    final read = AccountInvitation(
      id: 'i_1',
      code: 'ABCD-EFGH',
      user: 'lea',
      scopes: _strings(['library']),
      expires: 9,
      devices: 2,
      used: 1,
      ratingCap: RatingCap.fromJson(cap),
      note: 'for Noor',
      created: 1,
    );
    expect(read.redeemable(8), isTrue, reason: 'one device left');
    expect(read.withUsed(2).redeemable(8), isFalse);
    expect(read.ratingCap?.toJson(), cap);
    expect((read.id, read.code, read.note), ('i_1', 'ABCD-EFGH', 'for Noor'));
  });
}
