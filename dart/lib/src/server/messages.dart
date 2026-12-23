// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Messages between an account and the administrators (SPEC.md § 5.9), on the
/// server's side: what the server keeps of the conversations.
///
/// The server does the protocol's work: the text's form, the limits, a
/// `client_id` sent again, the events (§ 18.2), what is read, and erasing what
/// is old. A server's own pages answer with `LanternServer.writeMessage`. What a
/// message may hold beyond its text is in message_parts.dart.
library;

import 'dart:async';
import 'dart:typed_data';

import 'message_parts.dart' show ReadParts;
import 'telemetry.dart' show TelemetryKey;

/// A message's `client_id` (SPEC.md § 5.9).
final RegExp clientIdForm = RegExp(r'^[A-Za-z0-9_-]{16,64}$');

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

  /// `info`, `important` or `quiet`, on a message of the server.
  final String? level;

  /// When it stops being shown, Unix seconds.
  final int? expires;

  /// The name an administrator signs with.
  final String? author;

  /// The name of the device that sent it.
  final String? device;

  /// How it asks to be shown, at most, on a message of the server.
  final String? display;

  /// Its text in blocks, in the text's own form (SPEC.md § 5.9).
  final List<Map<String, Object?>>? rich;

  /// The SHA-256 of its image, one the store keeps.
  final String? image;

  /// Its buttons, in the text's own form.
  final List<Map<String, Object?>>? actions;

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
    this.display,
    this.rich,
    this.image,
    this.actions,
    this.seq = 0,
  });

  /// The same message, at its place.
  StoredMessage at(int seq) => _with((
    display: display,
    rich: rich,
    image: image,
    actions: actions,
  ), seq);

  StoredMessage _with(ReadParts parts, int seq) => StoredMessage(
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
    display: parts.display,
    rich: parts.rich,
    image: parts.image,
    actions: parts.actions,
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
      other.author == author &&
      other.display == display &&
      other.image == image &&
      _same(other.rich, rich) &&
      _same(other.actions, actions);
}

/// The same message, with what it holds beyond its text.
StoredMessage withParts(StoredMessage message, ReadParts parts) =>
    message._with(parts, message.seq);

/// Whether two values of JSON are equal.
bool _same(Object? a, Object? b) {
  if (a is List && b is List) {
    return a.length == b.length &&
        [for (var i = 0; i < a.length; i++) i].every((i) => _same(a[i], b[i]));
  }
  if (a is Map && b is Map) {
    return a.length == b.length &&
        a.keys.every((k) => b.containsKey(k) && _same(a[k], b[k]));
  }
  return a == b;
}

/// What is kept of a message's image, its bytes apart.
final class StoredImage {
  /// Its SHA-256, in lower-case hex.
  final String sha256;

  /// `image/png` or `image/jpeg`.
  final String type;

  /// Its width, in pixels.
  final int width;

  /// Its height, in pixels.
  final int height;

  /// Its size, in bytes.
  final int size;

  /// An image.
  const StoredImage({
    required this.sha256,
    required this.type,
    required this.width,
    required this.height,
    required this.size,
  });
}

/// An account a message of the server was written to. Its times are Unix
/// seconds, to the minute.
final class Recipient {
  /// The account.
  final String user;

  /// Whether it says which messages it saw.
  final bool views;

  /// When it first saw this one, when it says so.
  final int? seen;

  /// Its last answer, and when.
  final ({String choice, int time})? answer;

  /// An account.
  const Recipient(this.user, {this.views = false, this.seen, this.answer});
}

/// A console a message was chosen for by its telemetry (L-5.9-48).
final class Target {
  /// The console, as its entry of telemetry names it (SPEC.md § 5.10).
  final String console;

  /// The app of that entry.
  final String homebrew;

  /// The name of the device that sent it.
  final String device;

  /// A console, by its entry.
  const Target({
    required this.console,
    required this.homebrew,
    required this.device,
  });
}

/// Thrown by [MessageStore.add] for a message whose image the store does not
/// have: nothing was kept.
final class UnknownImageException implements Exception {
  /// The SHA-256 the message names.
  final String sha256;

  /// No image of this [sha256].
  const UnknownImageException(this.sha256);

  @override
  String toString() => 'UnknownImageException: no image $sha256';
}

/// Where a server keeps messages. [MemoryMessages] holds them in memory. The
/// server calls it one request at a time; times are Unix seconds. What a store
/// throws makes the server answer 500.
abstract interface class MessageStore {
  /// Keeps [message] as the newest, and gives it with its `seq`; [to]: the
  /// accounts an announcement reaches, those that exist now (L-5.9-17);
  /// [targets]: the consoles it was chosen for by their telemetry, `null` for a
  /// message that was not. When the same `sender` and `by` already have one
  /// with this `clientId`, gives that one and keeps nothing. Throws an
  /// [UnknownImageException], and keeps nothing, for an `image` the store does
  /// not have.
  FutureOr<StoredMessage> add(
    StoredMessage message, [
    List<String> to = const <String>[],
    List<Target>? targets,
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

  /// Removes a message from the account's view alone (L-5.9-15): [recipients]
  /// still gives the account.
  FutureOr<void> hide(String user, String id);

  /// Erases the oldest beyond [kept] of an account's conversation, or of the
  /// announcements (`null`).
  FutureOr<void> trim(String? user, int kept);

  /// Erases what was created at [until] or before, and what expired at [now] or
  /// before (L-5.9-19).
  FutureOr<void> purge(int until, int now);

  /// Erases an account's conversation, what it read, saw and answered, whether
  /// it shares its views, and its place among an announcement's accounts, so
  /// that one made later with its name does not see it (SPEC.md § 5.7).
  FutureOr<void> forget(String user);

  // What a message holds beyond its text. Answers and views go with their
  // message.

  /// Keeps the account's answer to a message in place of the one before
  /// (L-5.9-46); `false`, and nothing changed, when it is the same choice or
  /// there is no such message.
  FutureOr<bool> answer(String user, String id, String choice, int time);

  /// The account's choices, by the id of the message.
  FutureOr<Map<String, String>> answers(String user);

  /// The account agrees to say which messages it saw, or stops: every view of
  /// it is then erased (L-5.9-58).
  FutureOr<void> shareViews(String user, {required bool share});

  /// Whether it agreed; `false` at first (L-5.9-53).
  FutureOr<bool> sharesViews(String user);

  /// Erases every view, and every agreement to give them (L-5.9-58).
  FutureOr<void> stopViews();

  /// Keeps when the account first saw these messages, all of its view; nothing
  /// for one that does not share it (L-5.9-57).
  FutureOr<void> saw(String user, Set<String> ids, int time);

  /// The accounts a message was written to, by name, those that removed it
  /// included.
  FutureOr<List<Recipient>> recipients(String id);

  /// The consoles for which the messages chosen by telemetry were, by the id of
  /// the message: those of an account's conversation, or every one. A message
  /// whose consoles all stopped is there, with none.
  FutureOr<Map<String, List<Target>>> targets([String? user]);

  /// Takes a console, by its [entry], out of the targets of its account's
  /// messages, which stay (L-5.9-51); without [entry], every console of
  /// everyone's.
  FutureOr<void> untarget([TelemetryKey? entry]);

  /// Keeps an image a message may name; one already kept has just come again
  /// (L-5.9-36).
  FutureOr<void> keepImage(StoredImage image, Uint8List data, int time);

  /// What is kept of an image, or `null`.
  FutureOr<StoredImage?> image(String sha256);

  /// Its bytes, or `null`.
  FutureOr<Uint8List?> imageData(String sha256);

  /// Erases the images whose last message is gone, and those that came before
  /// [before] and that no message ever named.
  FutureOr<void> sweepImages(int before);
}

/// A [MessageStore] in memory, for tests, demos and small servers.
final class MemoryMessages implements MessageStore {
  final List<StoredMessage> _messages = <StoredMessage>[]; // the oldest first
  final Map<String, Set<String>> _to = <String, Set<String>>{};
  final Set<String> _hidden = <String>{};
  final Map<String, int> _read = <String, int>{};
  // The accounts that removed an announcement, by its id
  final Map<String, Set<String>> _removed = <String, Set<String>>{};
  // By message, then by account
  final Map<String, Map<String, ({String choice, int time})>> _answers = {};
  final Map<String, Map<String, int>> _seen = {};
  final Set<String> _views = <String>{};
  // Of the messages chosen by telemetry, by their id
  final Map<String, List<Target>> _targets = {};
  // With when each came last, and whether a message named it
  final Map<String, (StoredImage, Uint8List, int)> _images = {};
  final Set<String> _used = <String>{};
  int _seq = 0;

  /// An empty store.
  MemoryMessages();

  @override
  StoredMessage add(
    StoredMessage message, [
    List<String> to = const <String>[],
    List<Target>? targets,
  ]) {
    final old = find(message.sender, message.by, message.clientId);
    if (old != null) {
      return old;
    }
    final image = message.image;
    if (image != null) {
      if (!_images.containsKey(image)) {
        throw UnknownImageException(image);
      }
      _used.add(image);
    }
    final kept = message.at(++_seq);
    _messages.add(kept);
    if (kept.user == null) {
      _to[kept.id] = to.toSet();
    }
    if (targets != null) {
      _targets[kept.id] = List.unmodifiable(targets);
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
      if (announced.remove(user)) {
        (_removed[id] ??= <String>{}).add(user);
      }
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
    _views.remove(user);
    for (final accounts in [..._to.values, ..._removed.values]) {
      accounts.remove(user);
    }
    for (final byUser in [..._answers.values, ..._seen.values]) {
      byUser.remove(user);
    }
  }

  @override
  bool answer(String user, String id, String choice, int time) {
    if (!_messages.any((m) => m.id == id)) {
      return false;
    }
    final answers = _answers[id] ??= {};
    if (answers[user]?.choice == choice) {
      return false;
    }
    answers[user] = (choice: choice, time: time);
    return true;
  }

  @override
  Map<String, String> answers(String user) => {
    for (final MapEntry(key: id, value: byUser) in _answers.entries)
      id: ?byUser[user]?.choice,
  };

  @override
  void shareViews(String user, {required bool share}) {
    if (share) {
      _views.add(user);
      return;
    }
    _views.remove(user);
    for (final byUser in _seen.values) {
      byUser.remove(user);
    }
  }

  @override
  bool sharesViews(String user) => _views.contains(user);

  @override
  void stopViews() {
    _views.clear();
    _seen.clear();
  }

  @override
  void saw(String user, Set<String> ids, int time) {
    if (!_views.contains(user)) {
      return;
    }
    for (final m in _messages) {
      if (ids.contains(m.id)) {
        (_seen[m.id] ??= {}).putIfAbsent(user, () => time);
      }
    }
  }

  @override
  List<Recipient> recipients(String id) {
    for (final m in _messages) {
      if (m.id == id) {
        final user = m.user;
        final users = user == null ? {...?_to[id], ...?_removed[id]} : {user};
        return [
          for (final u in users.toList()..sort())
            Recipient(
              u,
              views: _views.contains(u),
              seen: _seen[id]?[u],
              answer: _answers[id]?[u],
            ),
        ];
      }
    }
    return const [];
  }

  @override
  Map<String, List<Target>> targets([String? user]) => {
    for (final m in every(user)) m.id: ?_targets[m.id],
  };

  @override
  void untarget([TelemetryKey? entry]) {
    for (final MapEntry(key: id, value: found) in targets(
      entry?.user,
    ).entries) {
      _targets[id] = [
        if (entry != null)
          for (final t in found)
            if (t.console != entry.console || t.homebrew != entry.homebrew) t,
      ];
    }
  }

  @override
  void keepImage(StoredImage image, Uint8List data, int time) =>
      _images[image.sha256] = (image, data, time);

  @override
  StoredImage? image(String sha256) => _images[sha256]?.$1;

  @override
  Uint8List? imageData(String sha256) => _images[sha256]?.$2;

  @override
  void sweepImages(int before) {
    final held = {for (final m in _messages) m.image};
    _images.removeWhere(
      (sha256, kept) =>
          !held.contains(sha256) &&
          (_used.contains(sha256) || kept.$3 < before),
    );
    _used.removeWhere((sha256) => !_images.containsKey(sha256));
  }

  void _drop(Set<String> ids) {
    if (ids.isEmpty) {
      return;
    }
    _messages.removeWhere((m) => ids.contains(m.id));
    _hidden.removeAll(ids);
    for (final byMessage in [_to, _removed, _answers, _seen, _targets]) {
      ids.forEach(byMessage.remove);
    }
  }
}
