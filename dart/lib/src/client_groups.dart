// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// One account's devices together (SPEC.md § 28): `groups.dart` seals what is
// sent and reads what comes.

/// An answer's `sealed`, in base64.
const Map<String, int> _groupCaps = {'sealed': (groupSealedLimit + 2) ~/ 3 * 4};

/// One account's devices together (SPEC.md § 28).
extension ClientGroups on Client {
  /// Whether the server takes a device that keeps nothing in a group yet
  /// (L-28-5).
  Future<bool> groupsOpen() async =>
      await offers('groups') && hello?.limits?.groupsNew != false;

  Future<String> _groupPath(String homebrew, [String rest = '']) async {
    if (!isHomebrewId(homebrew)) {
      throw const DocumentException(
        "a group is named by its homebrew's id",
        'homebrew',
      );
    }
    if (!await offers('groups')) {
      // L-28-2
      throw const DocumentException(
        "the server does not offer this account its devices' groups",
        'groups',
      );
    }
    return '/groups/${quote(homebrew)}$rest';
  }

  /// Sends what changed of this device's documents and takes the others' (scope
  /// `groups`). Not before its user turned it on for this server (L-28-3), and
  /// [since] is what an earlier answer gave. An error says whether the service
  /// is withdrawn or the server out of reach: [readGroupAnswer].
  ///
  /// Only documents that [GroupKey.seal] made leave: anything else throws a
  /// [DocumentException] before it is sent.
  Future<GroupExchange> groupExchange(
    String homebrew, {
    List<SealedDocument> documents = const [],
    String? since,
  }) async {
    final path = await _groupPath(homebrew);
    if (documents.length > groupNamesLimit ||
        {for (final d in documents) d.name}.length != documents.length) {
      throw const DocumentException(
        'an exchange sends at most $groupNamesLimit documents, each name once',
        'documents',
      );
    }
    for (final d in documents) {
      // Nothing in clear leaves (L-28-9)
      if (!isGroupName(d.name) ||
          d.seq < 1 ||
          d.seq > groupSeqLimit ||
          d.sealed.length > groupSealedLimit ||
          groupKeyIdOf(d.sealed) == null) {
        throw const DocumentException(
          'not a sealed document of a group (GroupKey.seal)',
          'documents',
        );
      }
    }
    final call = _Call('group exchange', path)
      ..method = 'POST'
      ..jsonBody = true
      ..body = utf8.encode(
        jsonEncode({
          'schema': schema,
          'documents': [for (final d in documents) d.toJson()],
          'since': ?since,
        }),
      );
    return _document(
      (await _send(call)).body,
      call.what,
      GroupExchange.fromJson,
      _groupCaps,
    );
  }

  /// Erases what this device keeps in the group, as when its user turns the
  /// service off (L-28-38).
  Future<void> groupLeave(String homebrew) async =>
      _groupDelete(await _groupPath(homebrew, '/devices/current'));

  /// Erases what every device of the account keeps in the group.
  Future<void> groupErase(String homebrew) async =>
      _groupDelete(await _groupPath(homebrew));

  Future<void> _groupDelete(String path) async {
    await _send(
      _Call('group', path)
        ..method = 'DELETE'
        ..statuses = const <int>[]
        ..emptyStatuses = const <int>[204],
    );
  }
}
