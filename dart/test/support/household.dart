// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The accounts of the tests of a maintenance: an owner and a reader, with their
// tokens.

import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/src/generated/models.dart' as models;

/// A token of `noor`, who reads.
const String readerToken = 'et_reader-0123456789';

/// A token of `mira`, who holds every scope.
const String ownerToken = 'et_owner-0123456789';

/// How a server knows them.
ServerAuth household() {
  final accounts = MemoryAccounts();
  final tokens = MemoryTokens();
  for (final (name, token, scopes) in [
    ('mira', ownerToken, models.scopes.toList()),
    ('noor', readerToken, const ['library', 'saves', 'requests']),
  ]) {
    accounts.insert(AccountInfo(name, scopes));
    tokens.insert(
      tokenHash(token),
      TokenRecord(
        id: 'd_$name',
        account: name,
        device: 'Console',
        scopes: scopes,
        created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
      ),
    );
  }
  return ServerAuth(accounts, tokens, bearerOnly: true)..admin = accounts;
}
