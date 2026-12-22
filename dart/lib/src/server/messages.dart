// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Messages between an account and the administrators (SPEC.md § 5.9), on the
/// server's side: what the server keeps of the conversations.
///
/// The server does the protocol's work: the text's form, the limits, a
/// `client_id` sent again, the events (§ 18.2), what is read, and erasing what
/// is old. A server's own pages answer with `LanternServer.writeMessage`.
library;

import 'dart:async';

/// A message's `client_id` (SPEC.md § 5.9).
final RegExp clientIdForm = RegExp(r'^[A-Za-z0-9_-]{16,64}$');

/// The levels of a server's message.
const List<String> messageLevels = <String>['info', 'important'];

/// What a server allows of messages (SPEC.md § 5.9, L-5.9-18).
final class MessageLimits {
  /// `limits.message_size`: the bytes of UTF-8 of a body, 512 to 4096.
  final int size;

  /// `limits.messages_per_minute`: what one account may write, all its devices
  /// together.
  final int perMinute;

  /// `limits.messages_per_day`: the same, in a day.
  final int perDay;

  /// `limits.messages_kept`: per conversation, and as many announcements.
  final int kept;

  /// `limits.message_days`: 1 to 365.
  final int days;

  /// Limits, with defaults a family's server can keep.
  const MessageLimits({
    this.size = 2048,
    this.perMinute = 10,
    this.perDay = 100,
    this.kept = 500,
    this.days = 90,
  });

  /// What is wrong with them: the field, and why; `null` when nothing is.
  (String, String)? get problem {
    if (size < 512 || size > 4096) {
      return ('message_limits.size', '512 to 4096 bytes (SPEC.md § 5.9)');
    }
    if (days < 1 || days > 365) {
      return ('message_limits.days', '1 to 365 days (SPEC.md § 5.9)');
    }
    for (final (name, value) in [
      ('per_minute', perMinute),
      ('per_day', perDay),
      ('kept', kept),
    ]) {
      if (value < 1) {
        return ('message_limits.$name', 'a positive integer');
      }
    }
    return null;
  }
}

/// What a message is about.
final class Subject {
  /// `title` or `homebrew`.
  final String kind;

  /// The platform.
  final String platform;

  /// The title id, or the homebrew's id.
  final String ident;

  const Subject._(this.kind, this.platform, this.ident);

  /// A title.
  const Subject.title(String platform, String titleId)
    : this._('title', platform, titleId);

  /// A homebrew.
  const Subject.homebrew(String platform, String id)
    : this._('homebrew', platform, id);

  @override
  bool operator ==(Object other) =>
      other is Subject &&
      other.kind == kind &&
      other.platform == platform &&
      other.ident == ident;

  @override
  int get hashCode => Object.hash(kind, platform, ident);

  @override
  String toString() => 'Subject($kind, $platform, $ident)';
}

/// A message, as a [MessageStore] keeps it.
final class StoredMessage {
  /// Its id (`m_…`).
  final String id;

  /// `account` or `server`.
  final String sender;

  /// The account that wrote it, never shown on a message of the server.
  final String by;

  /// The account whose conversation it is in, `null` for an announcement.
  final String? user;

  /// The writer's own id of it.
  final String clientId;

  /// When it was written, Unix seconds.
  final int created;

  /// Its text.
  final String body;

  /// Its language.
  final String? language;

  /// The message it answers.
  final String? replyTo;

  /// What it is about.
  final Subject? subject;

  /// `info` or `important`, on a message of the server.
  final String? level;

  /// When it stops being shown, Unix seconds.
  final int? expires;

  /// The name an administrator signs with.
  final String? author;

  /// The name of the device that sent it.
  final String? device;

  /// Its order, which the store gives.
  final int seq;

  /// A message.
  const StoredMessage({
    required this.id,
    required this.sender,
    required this.by,
    required this.user,
    required this.clientId,
    required this.created,
    required this.body,
    this.language,
    this.replyTo,
    this.subject,
    this.level,
    this.expires,
    this.author,
    this.device,
    this.seq = 0,
  });

  /// The same message, at its place.
  StoredMessage at(int seq) => StoredMessage(
    id: id,
    sender: sender,
    by: by,
    user: user,
    clientId: clientId,
    created: created,
    body: body,
    language: language,
    replyTo: replyTo,
    subject: subject,
    level: level,
    expires: expires,
    author: author,
    device: device,
    seq: seq,
  );

  /// Whether both say the same thing to the same account: what a `client_id`
  /// sent again must do (L-5.9-9).
  bool sameContent(StoredMessage other) =>
      other.user == user &&
      other.body == body &&
      other.language == language &&
      other.replyTo == replyTo &&
      other.subject == subject &&
      other.level == level &&
      other.expires == expires &&
      other.author == author;
}

/// Where a server keeps messages. [MemoryMessages] holds them in memory. The
/// server calls it one request at a time; times are Unix seconds. What a store
/// throws makes the server answer 500.
abstract interface class MessageStore {
  /// Keeps [message] as the newest, and gives it with its `seq`; [to]: the
  /// accounts an announcement reaches, those that exist now (L-5.9-17). When
  /// the same `sender` and `by` already have one with this `clientId`, gives
  /// that one and keeps nothing.
  FutureOr<StoredMessage> add(
    StoredMessage message, [
    List<String> to = const <String>[],
  ]);

  /// The message a sender wrote with this `client_id`, or `null`.
  FutureOr<StoredMessage?> find(String sender, String by, String clientId);

  /// What an account sees, the oldest first: its conversation without what it
  /// removed, and the announcements that reached it.
  FutureOr<List<StoredMessage>> view(String user);

  /// What the administrators see, the oldest first: everything, or one
  /// account's conversation (without the announcements), with what the account
  /// removed from its own view.
  FutureOr<List<StoredMessage>> every([String? user]);

  /// The `seq` up to which an account has read; 0 at first.
  FutureOr<int> readUpTo(String user);

  /// Read up to [seq]; `false`, and nothing changed, when the account had read
  /// as far (L-5.9-14).
  FutureOr<bool> markRead(String user, int seq);

  /// Removes a message from the account's view alone (L-5.9-15).
  FutureOr<void> hide(String user, String id);

  /// Erases the oldest beyond [kept] of an account's conversation, or of the
  /// announcements (`null`).
  FutureOr<void> trim(String? user, int kept);

  /// Erases what was created at [until] or before, and what expired at [now] or
  /// before (L-5.9-19).
  FutureOr<void> purge(int until, int now);

  /// Erases an account's conversation, what it read, and its place among an
  /// announcement's accounts, so that one made later with its name does not see
  /// it (SPEC.md § 5.7).
  FutureOr<void> forget(String user);
}

/// A [MessageStore] in memory, for tests, demos and small servers.
final class MemoryMessages implements MessageStore {
  final List<StoredMessage> _messages = <StoredMessage>[]; // the oldest first
  final Map<String, Set<String>> _to = <String, Set<String>>{};
  final Set<String> _hidden = <String>{};
  final Map<String, int> _read = <String, int>{};
  int _seq = 0;

  /// An empty store.
  MemoryMessages();

  @override
  StoredMessage add(
    StoredMessage message, [
    List<String> to = const <String>[],
  ]) {
    final old = find(message.sender, message.by, message.clientId);
    if (old != null) {
      return old;
    }
    final kept = message.at(++_seq);
    _messages.add(kept);
    if (kept.user == null) {
      _to[kept.id] = to.toSet();
    }
    return kept;
  }

  @override
  StoredMessage? find(String sender, String by, String clientId) {
    for (final m in _messages) {
      if (m.sender == sender && m.by == by && m.clientId == clientId) {
        return m;
      }
    }
    return null;
  }

  @override
  List<StoredMessage> view(String user) => [
    for (final m in _messages)
      if (m.user == null
          ? _to[m.id]?.contains(user) ?? false
          : m.user == user && !_hidden.contains(m.id))
        m,
  ];

  @override
  List<StoredMessage> every([String? user]) => [
    for (final m in _messages)
      if (user == null || m.user == user) m,
  ];

  @override
  int readUpTo(String user) => _read[user] ?? 0;

  @override
  bool markRead(String user, int seq) {
    if (seq <= readUpTo(user)) {
      return false;
    }
    _read[user] = seq;
    return true;
  }

  @override
  void hide(String user, String id) {
    final announced = _to[id];
    if (announced != null) {
      announced.remove(user);
    } else if (_messages.any((m) => m.id == id && m.user == user)) {
      _hidden.add(id);
    }
  }

  @override
  void trim(String? user, int kept) {
    final same = [
      for (final m in _messages)
        if (m.user == user) m.id,
    ];
    if (same.length > kept) {
      _drop(same.sublist(0, same.length - kept).toSet());
    }
  }

  @override
  void purge(int until, int now) => _drop({
    for (final m in _messages)
      if (m.created <= until || (m.expires ?? now + 1) <= now) m.id,
  });

  @override
  void forget(String user) {
    _drop({
      for (final m in _messages)
        if (m.user == user) m.id,
    });
    _read.remove(user);
    for (final accounts in _to.values) {
      accounts.remove(user);
    }
  }

  void _drop(Set<String> ids) {
    if (ids.isEmpty) {
      return;
    }
    _messages.removeWhere((m) => ids.contains(m.id));
    _hidden.removeAll(ids);
    ids.forEach(_to.remove);
  }
}
