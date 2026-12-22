// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// Messages between an account and the administrators (SPEC.md § 5.9): the
/// families `messages` and `admin.messages`, and the event `message` (§ 18.2).

final RegExp _languageTag = RegExp(r'^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$');

/// A body above `limits.message_size` answers 413, not § 13's 400: its size is
/// read here, not there.
const Map<String, int> _bodyCaps = {'body': bodyLimit};

/// The parts of an administrator's message that this toolkit does not take
/// yet, so does not announce, and what no administrator writes (L-5.9-49):
/// refused, never dropped in silence (L-5.9-26).
const List<String> _untaken = [
  'display',
  'rich',
  'image',
  'actions',
  'targeted',
  'targets',
];

/// How many messages an account sees, and how many of the server's it has not
/// read.
typedef MessageCounts = ({int seen, int unread});

String? _textOf(Map<String, Object?> doc, String key) {
  final value = doc[key];
  if (value is String?) {
    return value;
  }
  throw ServerProblem.badRequest('$key is a text.');
}

/// The subject a message is given: its form alone is checked, never whether the
/// library has it (L-5.9-12). `null` for a kind of a later version, left out
/// while the message goes; 400 for one not of its form.
Subject? _subjectOf(Object? value) {
  if (value == null) {
    return null;
  }
  if (value is Map<String, Object?>) {
    final kind = value['kind'];
    final platform = value['platform'];
    if (platform is String && vocabulary.isPlatform(platform)) {
      final titleId = value['title_id'];
      final homebrew = value['homebrew'];
      if (kind == 'title' &&
          titleId is String &&
          titleIdOk(platform, titleId)) {
        return Subject.title(platform, titleId);
      }
      if (kind == 'homebrew' &&
          homebrew is String &&
          vocabulary.isHomebrewId(homebrew)) {
        return Subject.homebrew(platform, homebrew);
      }
    }
    if (kind is String &&
        vocabulary.word.hasMatch(kind) &&
        kind != 'title' &&
        kind != 'homebrew') {
      return null;
    }
  }
  throw ServerProblem.badRequest(
    'subject is {kind: title, platform, title_id} or {kind: homebrew, '
    'platform, homebrew}.',
  );
}

extension _Messages on LanternServer {
  MessageStore _messagesOf() =>
      _messages ??
      (throw ServerProblem.notFound('This server does not offer it.'));

  /// The routes of the family `messages`, for a path of `messages/…`.
  List<_Route> _messageRoutes(List<String> rest) => switch (rest) {
    [] => [
      _Route('messages', [
        'GET',
        'HEAD',
        'POST',
      ], (r, c, s) => _messagesRoute(r, c)),
    ],
    ['read'] => [
      _Route('messages', ['POST'], (r, c, s) => _messagesRead(r, c)),
    ],
    [final id] when id.isNotEmpty => [
      _Route('messages', ['DELETE'], (r, c, s) => _messageRemove(r, c, id)),
    ],
    _ => const [],
  };

  // What is written.

  /// A message as its writer gives it; 400 or 413 when its text is not one
  /// (L-5.9-6). [level], [expires] and [author] are what the administrators
  /// alone may say (L-5.9-11).
  StoredMessage _draft(
    Map<String, Object?> doc, {
    required String sender,
    required String by,
    required String? user,
    String? level,
    int? expires,
    String? author,
    String? device,
  }) {
    final clientId = _textOf(doc, 'client_id');
    final body = _textOf(doc, 'body');
    final language = _textOf(doc, 'language');
    if (clientId == null || !clientIdForm.hasMatch(clientId)) {
      throw ServerProblem.badRequest(
        'client_id is 16 to 64 letters, digits, _ and -, drawn for this '
        'message.',
      );
    }
    if (body == null || !limits.messageTextOk(body)) {
      throw ServerProblem.badRequest(
        'body is a plain text, not blank, its only control character the line '
        'feed.',
      );
    }
    if (utf8.encode(body).length > _messageLimits.size) {
      throw ServerProblem(
        413,
        'too_large',
        'A message is ${_messageLimits.size} bytes of UTF-8 at most.',
      );
    }
    if (language != null && !_languageTag.hasMatch(language)) {
      throw ServerProblem.badRequest(
        'language is a language tag, such as fr or pt-BR.',
      );
    }
    return StoredMessage(
      id: 'm_${toBase64Url(_random(_pairingGate().auth.entropy, 9))}',
      sender: sender,
      by: by,
      user: user,
      clientId: clientId,
      created: _now(),
      body: body,
      language: language,
      replyTo: _textOf(doc, 'reply_to'),
      subject: _subjectOf(doc['subject']),
      level: level,
      expires: expires,
      author: author,
      device: device,
    );
  }

  /// The message kept, and whether it is new. The same `client_id` again gives
  /// the one already kept, and counts for nothing (L-5.9-9); with another
  /// content, 409 (L-5.9-10). [to]: the accounts an announcement reaches.
  Future<(StoredMessage, bool)> _keepMessage(
    StoredMessage draft, [
    List<String> to = const <String>[],
  ]) {
    final store = _messagesOf();
    (StoredMessage, bool) replayed(StoredMessage old) {
      if (!old.sameContent(draft)) {
        throw _conflict("This client_id is another message's (SPEC.md § 5.9).");
      }
      return (old, false);
    }

    return _messagesLock.run(() async {
      await _purgeMessages(store, always: true);
      final old = await store.find(draft.sender, draft.by, draft.clientId);
      if (old != null) {
        return replayed(old);
      }
      final answers = draft.replyTo;
      if (answers != null) {
        final seen = draft.sender == 'account'
            ? await store.view(draft.by)
            : await store.every(draft.user);
        if (_live(seen).every((m) => m.id != answers)) {
          throw ServerProblem.badRequest(
            'reply_to is a message of this conversation (SPEC.md § 5.9).',
          );
        }
      }
      if (draft.sender == 'account') {
        // All its devices together (L-5.9-13)
        final now = _now();
        final minute = _messageMinute.wait(draft.by, now);
        final day = _messageDay.wait(draft.by, now);
        if (minute > 0 || day > 0) {
          throw ServerProblem.slowDown(
            minute > day ? minute : day,
            'At most ${_messageLimits.perMinute} messages a minute and '
            '${_messageLimits.perDay} a day.',
          );
        }
        _messageMinute.record(draft.by, now);
        _messageDay.record(draft.by, now);
      }
      final kept = await store.add(draft, to);
      if (kept.id != draft.id) {
        return replayed(kept); // another process kept it meanwhile
      }
      await store.trim(draft.user, _messageLimits.kept);
      return (kept, true);
    });
  }

  Future<(StoredMessage, bool)> _writeAsServer(
    Map<String, Object?> doc,
    String by,
  ) async {
    final auth = _pairingGate().auth;
    for (final key in _untaken) {
      if (doc[key] != null) {
        throw ServerProblem.badRequest(
          'This server takes no $key in a message (SPEC.md § 5.9).',
        );
      }
    }
    final user = _textOf(doc, 'user');
    final everyone = doc['everyone'];
    final level = doc['level'] ?? 'info';
    if ((everyone != null && everyone != true) ||
        (user == null) != (everyone == true)) {
      throw ServerProblem.badRequest(
        "Give user, an account's name, or everyone: true, and not both "
        '(SPEC.md § 5.9).',
      );
    }
    if (user != null && await auth.accounts.account(user) == null) {
      throw ServerProblem.badRequest(
        'No account named ${limits.clip(user, 64)}.',
      );
    }
    if (level is! String || !messageLevels.contains(level)) {
      throw ServerProblem.badRequest('level is info or important.');
    }
    final author = _textOf(doc, 'author')?.trim();
    if (author != null && !lineOk(author, limits.nameBytes)) {
      throw ServerProblem.badRequest(
        'author is the name to sign with, 512 bytes at most, without control '
        'characters.',
      );
    }
    final until = _textOf(doc, 'expires');
    final expires = until == null ? null : parseRfc3339(until);
    if (until != null && (expires == null || expires <= _now())) {
      throw ServerProblem.badRequest(
        'expires is an RFC 3339 time in the future.',
      );
    }
    final draft = _draft(
      doc,
      sender: 'server',
      by: by,
      user: user,
      level: level,
      expires: expires,
      author: author,
    );
    if (user == null && draft.replyTo != null) {
      throw ServerProblem.badRequest(
        'An announcement answers no one: no reply_to with everyone '
        '(SPEC.md § 5.9).',
      );
    }
    final List<String> to;
    if (user == null) {
      final admin = auth.admin;
      if (admin == null) {
        throw _conflict(
          "This server's accounts cannot be listed: write to one of them.",
        );
      }
      to = [for (final u in await admin.users()) u.name];
    } else {
      to = [user];
    }
    final (kept, isNew) = await _keepMessage(
      draft,
      user == null ? to : const <String>[],
    );
    if (isNew) {
      await _messageEvent(to, kept);
    }
    return (kept, isNew);
  }

  // What is read.

  /// Erases what is older than `message_days` or past its `expires`
  /// (L-5.9-19): once a minute at most, unless [always]. Called under the
  /// messages' lock.
  Future<void> _purgeMessages(MessageStore store, {bool always = false}) async {
    final now = _now();
    if (always || _due(_messagesPurged, now)) {
      _messagesPurged = now;
      await store.purge(now - _messageLimits.days * 86400, now);
    }
  }

  /// Those not yet to be erased: none is shown past its time, whenever it is
  /// erased.
  List<StoredMessage> _live(List<StoredMessage> found) {
    final now = _now();
    final until = now - _messageLimits.days * 86400;
    return [
      for (final m in found)
        if (m.created > until && (m.expires ?? now + 1) > now) m,
    ];
  }

  /// The event `message` (SPEC.md § 18.2): of a new one, or of what is read or
  /// removed alone; with each account's own count, which [_visibleMessage]
  /// gives to it alone. Never the text.
  Future<void> _messageEvent(
    List<String> users, [
    StoredMessage? message,
  ]) async {
    if (_hub == null) {
      return;
    }
    final unread = <String, Object?>{
      for (final user in users) user: (await messageCounts(user)).unread,
    };
    _record('message', {
      if (message != null) ...{'id': message.id, 'from': message.sender},
      'unread': unread,
    }, EventAudience(user: message?.user));
  }

  /// The event `message` for this caller (SPEC.md § 18.2): to an account it is
  /// about, with its own count; to an admin, with whose conversation it is,
  /// when a message was written. `null` when it may not see it.
  Map<String, Object?>? _visibleMessage(Caller caller, HubEvent e) {
    final counts = e.data['unread'];
    final unread = counts is Map<String, Object?> ? counts[caller.name] : null;
    final mine = unread != null && caller.scopes.contains('messages');
    final admin = e.data.containsKey('id') && caller.scopes.contains('admin');
    if (!mine && !admin) {
      return null;
    }
    final user = e.audience.user;
    return {
      ...e.data,
      if (admin && user != null) 'user': user,
      if (mine) 'unread': unread,
    }..removeWhere((key, _) => key == 'unread' && !mine);
  }

  /// A subject as this caller sees it: with its name when the library has it
  /// and the caller may read it (L-5.9-12); `null` when a rating cap would hide
  /// it, or would if the library had it (L-5.9-20).
  Future<MessageSubject?> _subjectDoc(
    Caller caller,
    Subject subject,
    _Hider hider,
  ) async {
    final platform = subject.platform;
    final ident = subject.ident;
    final title = subject.kind == 'title';
    String? name;
    bool hidden;
    if (title) {
      name = await _titleName(platform, ident);
      hidden = hider.hides(platform, ident);
    } else {
      Homebrew? entry;
      if (_lib.offers('homebrew')) {
        for (final e in await _lib.homebrew(const [])) {
          if (e.platform == platform && e.id == ident) {
            entry = e;
          }
        }
      }
      name = entry?.name;
      hidden = hider.hidesRated(entry?.ratings);
    }
    if (caller.ratingCap != null && (hidden || name == null)) {
      return null;
    }
    return MessageSubject(
      kind: subject.kind,
      platform: platform,
      titleId: title ? ident : null,
      homebrew: title ? null : ident,
      name: caller.scopes.contains('library') ? name : null,
    );
  }

  /// A message as its account sees it, or, [admin], as the administrators do:
  /// with whose conversation it is, and without what the account read.
  Future<Message> _messageDoc(
    Caller caller,
    StoredMessage m, {
    required bool admin,
    required _Hider hider,
    int read = 0,
    int? schema,
  }) async {
    final subject = m.subject;
    final expires = m.expires;
    final server = m.sender == 'server';
    return Message(
      schema: schema,
      id: m.id,
      from: m.sender,
      announcement: m.user == null ? true : null,
      author: m.author,
      body: m.body,
      language: m.language,
      created: formatRfc3339(m.created),
      level: server ? m.level ?? 'info' : null,
      expires: expires == null ? null : formatRfc3339(expires),
      replyTo: m.replyTo,
      subject: subject == null
          ? null
          : await _subjectDoc(caller, subject, hider),
      read: server && !admin ? m.seq <= read : null,
      device: m.device,
      user: admin ? m.user : null,
    );
  }

  /// The newest first.
  Future<Page<Message>> _messagePage(
    ServerRequest request,
    Map<String, String> q,
    Caller caller,
    List<StoredMessage> found,
    String scope, {
    required bool admin,
    int read = 0,
  }) async {
    final page = await _adminPage(
      request,
      q,
      found,
      (m) => <Object>[-m.seq],
      scope,
    );
    final hider = await _hider(caller);
    return Page(
      [
        for (final m in page.items)
          await _messageDoc(caller, m, admin: admin, hider: hider, read: read),
      ],
      page.next,
      page.total,
    );
  }

  /// `GET` and `POST <base>/v1/messages`.
  Future<ServerReply> _messagesRoute(
    ServerRequest request,
    Caller caller,
  ) async {
    final store = _messagesOf();
    final user = _owner(caller);
    final q = _query(request);
    if (request.method == 'POST') {
      // level, expires, author, announcement and device are not the account's
      // to give (L-5.9-4, L-5.9-11)
      final (kept, isNew) = await _keepMessage(
        _draft(
          _document(request, _documentLimit, _bodyCaps),
          sender: 'account',
          by: user,
          user: user,
          device: caller.device,
        ),
      );
      if (isNew) {
        await _messageEvent([user], kept);
      }
      return _messageReply(request, caller, kept, isNew, admin: false);
    }
    final (seen, read) = await _messagesLock.run(() async {
      await _purgeMessages(store);
      return (_live(await store.view(user)), await store.readUpTo(user));
    });
    final page = await _messagePage(
      request,
      q,
      caller,
      seen,
      scopeOf(['messages', user]),
      admin: false,
      read: read,
    );
    return _jsonReply(
      request,
      200,
      Messages(
        schema: docs.schema,
        items: page.items,
        total: page.total,
        unread: _unread(seen, read),
        next: page.next,
      ).toJson(),
    );
  }

  Future<ServerReply> _messageReply(
    ServerRequest request,
    Caller caller,
    StoredMessage kept,
    bool isNew, {
    required bool admin,
  }) async {
    final read = admin
        ? 0
        : await _messagesLock.run(
            () async => _messagesOf().readUpTo(_owner(caller)),
          );
    final doc = await _messageDoc(
      caller,
      kept,
      admin: admin,
      hider: await _hider(caller),
      read: read,
      schema: docs.schema,
    );
    return _jsonReply(request, isNew ? 201 : 200, doc.toJson());
  }

  int _unread(List<StoredMessage> seen, int read) =>
      seen.where((m) => m.sender == 'server' && m.seq > read).length;

  /// The message [id] of an account's view, 404 when it is not there. Called
  /// under the messages' lock.
  Future<StoredMessage> _messageInView(
    MessageStore store,
    String user,
    String id,
  ) async {
    await _purgeMessages(store);
    for (final m in _live(await store.view(user))) {
      if (m.id == id) {
        return m;
      }
    }
    throw ServerProblem.notFound('No such message.');
  }

  /// `POST <base>/v1/messages/read` (L-5.9-14).
  Future<ServerReply> _messagesRead(
    ServerRequest request,
    Caller caller,
  ) async {
    final store = _messagesOf();
    final user = _owner(caller);
    _query(request);
    final body = _typedDocument(
      request,
      'up_to is the id of the last message read.',
      MessageRead.fromJson,
    );
    final upTo = body.upTo;
    if (upTo == null) {
      throw ServerProblem.badRequest(
        'up_to is the id of the last message read.',
      );
    }
    final changed = await _messagesLock.run(() async {
      final last = await _messageInView(store, user, upTo);
      return store.markRead(user, last.seq);
    });
    if (changed) {
      await _messageEvent([user]);
    }
    return _noContent(request);
  }

  /// `DELETE <base>/v1/messages/{id}`: from the account's own view (L-5.9-15).
  Future<ServerReply> _messageRemove(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    final store = _messagesOf();
    final user = _owner(caller);
    _query(request);
    await _messagesLock.run(() async {
      final found = await _messageInView(store, user, id);
      await store.hide(user, found.id);
    });
    await _messageEvent([user]);
    return _noContent(request);
  }

  /// `GET` and `POST <base>/v1/admin/messages`.
  Future<ServerReply> _adminMessages(
    ServerRequest request,
    Caller caller,
  ) async {
    final q = _query(request);
    if (request.method == 'POST') {
      final (kept, isNew) = await _writeAsServer(
        _document(request, _documentLimit, _bodyCaps),
        _owner(caller),
      );
      return _messageReply(request, caller, kept, isNew, admin: true);
    }
    final user = q['user'];
    final page = await _messagePage(
      request,
      q,
      caller,
      await everyMessage(user),
      scopeOf(['admin-messages', user]),
      admin: true,
    );
    return _jsonReply(
      request,
      200,
      AdminMessages(
        schema: docs.schema,
        items: page.items,
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }
}

/// What an application calls on a [LanternServer] to read and answer the
/// messages of its accounts (SPEC.md § 5.9), for its own pages.
extension AccountMessages on LanternServer {
  /// Writes as the administrators do: to the account [user], or to [everyone].
  /// [by] is the administrator's account when there is one: it is never shown;
  /// [author] is the name they sign with. The account's devices and the
  /// administrators' get the event `message` (§ 18.2). [expires] is Unix
  /// seconds.
  ///
  /// Throws a [ServerProblem] as the route answers: 400 for a text or an
  /// account that is not one, 409 for a [clientId] already used for something
  /// else, 413 for a text above [MessageLimits.size].
  Future<StoredMessage> writeMessage(
    String body, {
    String? user,
    bool everyone = false,
    String by = '',
    String? clientId,
    String? language,
    String? replyTo,
    Subject? subject,
    String level = 'info',
    int? expires,
    String? author,
  }) async {
    final (kept, _) = await _writeAsServer({
      'client_id':
          clientId ?? toBase64Url(_random(_pairingGate().auth.entropy, 18)),
      'body': body,
      'user': user,
      if (everyone) 'everyone': true,
      'level': level,
      'language': language,
      'reply_to': replyTo,
      'expires': expires == null ? null : formatRfc3339(expires),
      'author': author,
      if (subject != null)
        'subject': <String, Object?>{
          'kind': subject.kind,
          'platform': subject.platform,
          subject.kind == 'title' ? 'title_id' : 'homebrew': subject.ident,
        },
    }, by);
    return kept;
  }

  /// What the account [user] sees, the oldest first.
  Future<List<StoredMessage>> messagesOf(String user) {
    final store = _messagesOf();
    return _messagesLock.run(() async {
      await _purgeMessages(store);
      return _live(await store.view(user));
    });
  }

  /// What the administrators see, the oldest first: every conversation and the
  /// announcements, or the conversation of [user] alone.
  Future<List<StoredMessage>> everyMessage([String? user]) {
    final store = _messagesOf();
    return _messagesLock.run(() async {
      await _purgeMessages(store);
      return _live(await store.every(user));
    });
  }

  /// How many messages [user] sees, and how many of the server's it has not
  /// read.
  Future<MessageCounts> messageCounts(String user) {
    final store = _messagesOf();
    return _messagesLock.run(() async {
      await _purgeMessages(store);
      final seen = _live(await store.view(user));
      return (
        seen: seen.length,
        unread: _unread(seen, await store.readUpTo(user)),
      );
    });
  }
}
