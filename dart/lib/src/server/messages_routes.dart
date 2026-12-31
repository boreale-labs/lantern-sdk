// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// Messages between an account and the administrators (SPEC.md § 5.9): the
/// families `messages` and `admin.messages`, and the event `message` (§ 18.2).

final RegExp _languageTag = RegExp(r'^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$');

/// The buttons left to a suspended access.
const Set<String> _suspendedActions = {'answer', 'link'};

/// A body above `limits.message_size` answers 413, not § 13's 400: its size is
/// read here, not there.
const Map<String, int> _bodyCaps = {'body': bodyLimit};

/// What no administrator writes: the server says it when it chose by telemetry
/// (L-5.9-49).
const List<String> _notWritten = ['targeted', 'targets'];

const String _clientIdShape =
    'client_id is 16 to 64 letters, digits, _ and -, drawn for this message.';

/// The most consoles a message names, the most its document may.
const int _targetsMost = 64;

/// What an administrator's message says, as their request would give it,
/// without whom it is for.
Map<String, Object?> _administeredDoc(
  String body, {
  required String? language,
  required Subject? subject,
  required String level,
  required int? expires,
  required String? author,
  required String? display,
  required List<MessageBlock>? rich,
  required String? image,
  required List<MessageAction>? actions,
}) => {
  'body': body,
  'level': level,
  'language': language,
  'expires': expires == null ? null : formatRfc3339(expires),
  'author': author,
  'display': display,
  'rich': rich == null ? null : [for (final b in rich) b.toJson()],
  'image': image == null ? null : <String, Object?>{'sha256': image},
  'actions': actions == null ? null : [for (final a in actions) a.toJson()],
  if (subject != null)
    'subject': <String, Object?>{
      'kind': subject.kind,
      'platform': subject.platform,
      subject.kind == 'title' ? 'title_id' : 'homebrew': subject.ident,
    },
};

/// How many messages an account sees, and how many of the server's it has not
/// read.
typedef MessageCounts = ({int seen, int unread});

typedef _MessageTotals = ({int seen, int unread, int? quiet});

void _checkParts(MessageParts parts) {
  final problem = parts.problem;
  if (problem != null) {
    throw DocumentException(problem.$2, problem.$1);
  }
}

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
    ['images', final sha] => [
      _Route('messages.image', _read, (r, c, s) => _messageImage(r, c, sha)),
    ],
    [final id, 'answer'] when id.isNotEmpty => [
      _Route('messages', ['PUT'], (r, c, s) => _messageAnswer(r, c, id)),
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
      throw ServerProblem.badRequest(_clientIdShape);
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
  /// content, 409 (L-5.9-10). [to]: the accounts an announcement reaches;
  /// [targets]: the consoles it was chosen for, `null` when it was not.
  Future<(StoredMessage, bool)> _keepMessage(
    StoredMessage draft, [
    List<String> to = const <String>[],
    List<Target>? targets,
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
      final StoredMessage kept;
      try {
        kept = await store.add(draft, to, targets);
      } on UnknownImageException {
        throw ServerProblem.badRequest(
          'image names an image sent before: send its bytes first '
          '(SPEC.md § 5.9).',
        );
      }
      if (kept.id != draft.id) {
        return replayed(kept); // another process kept it meanwhile
      }
      await store.trim(draft.user, _messageLimits.kept);
      await _sweepImages(store);
      return (kept, true);
    });
  }

  Future<(StoredMessage, bool)> _writeAsServer(
    Map<String, Object?> doc,
    String by, [
    List<Target>? targets,
  ]) async {
    final auth = _pairingGate().auth;
    if (_notWritten.any(doc.containsKey)) {
      throw ServerProblem.badRequest(
        'A message says that telemetry chose it when this server chose by it '
        '(SPEC.md § 5.9).',
      );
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
    final offered = _parts;
    if (level is! String || !offered.levels.contains(level)) {
      throw ServerProblem.badRequest(
        'level is one of ${offered.levels.join(', ')}.',
      );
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
    var draft = _draft(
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
    try {
      draft = withParts(
        draft,
        readParts(
          doc,
          offered,
          body: draft.body,
          level: level,
          ends: expires != null,
        ),
      );
    } on FormatException catch (e) {
      throw ServerProblem.badRequest('${e.message} (SPEC.md § 5.9)');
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
      targets,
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
    await _eraseUnshared();
    if (always || _due(_messagesPurged, now)) {
      _messagesPurged = now;
      await store.purge(now - _messageLimits.days * 86400, now);
      await _sweepImages(store);
    }
  }

  /// Erases the views and the agreements to give them, once this server takes
  /// none (L-5.9-58), and the consoles that messages were chosen for, once it
  /// has no telemetry (L-5.9-51). Called under the messages' lock.
  Future<void> _eraseUnshared() async {
    if (_viewsToErase) {
      await _messages?.stopViews();
      _viewsToErase = false;
    }
    if (_targetsToErase) {
      await _messages?.untarget();
      _targetsToErase = false;
    }
  }

  /// A console may be chosen no more: the messages that were for it say so no
  /// longer (L-5.9-51). Called in the telemetry's turn, which is therefore
  /// always taken before the messages' lock, never after.
  Future<void> _unchosen(StoredTelemetry entry) async {
    final store = _messages;
    if (store != null) {
      await _messagesLock.run(() async => store.untarget(entry.key));
    }
  }

  /// Erases the images whose last message is gone, and those no message named
  /// within a day (L-5.9-36). Called under the messages' lock.
  Future<void> _sweepImages(MessageStore store) async =>
      store.sweepImages(_now() - 86400);

  /// When an answer or a view came: to the minute.
  int _thisMinute() => _now() ~/ 60 * 60;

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
  /// removed alone; with each account's own counts, which [_visibleMessage]
  /// gives to it alone. Never the text.
  Future<void> _messageEvent(
    List<String> users, [
    StoredMessage? message,
  ]) async {
    if (_hub == null) {
      return;
    }
    final totals = {for (final user in users) user: await _messageTotals(user)};
    _record('message', {
      if (message != null) ...{
        'id': message.id,
        'from': message.sender,
        if (message.sender == 'server') 'level': _levelOf(message),
      },
      'unread': <String, Object?>{
        for (final MapEntry(key: user, :value) in totals.entries)
          user: value.unread,
      },
      if (_parts.quiet)
        'unread_quiet': <String, Object?>{
          for (final MapEntry(key: user, :value) in totals.entries)
            user: value.quiet,
        },
    }, EventAudience(user: message?.user));
  }

  /// The event `message` for this caller (SPEC.md § 18.2): to an account it is
  /// about, with its own counts; to an admin, with whose conversation it is,
  /// when a message was written. `null` when it may not see it.
  Map<String, Object?>? _visibleMessage(Caller caller, HubEvent e) {
    Object? own(String key) {
      final counts = e.data[key];
      return counts is Map<String, Object?> ? counts[caller.name] : null;
    }

    final unread = own('unread');
    final quiet = own('unread_quiet');
    final mine = unread != null && caller.scopes.contains('messages');
    final admin = e.data.containsKey('id') && caller.scopes.contains('admin');
    if (!mine && !admin) {
      return null;
    }
    final user = e.audience.user;
    return {
      for (final MapEntry(:key, :value) in e.data.entries)
        if (key != 'unread' && key != 'unread_quiet') key: value,
      if (admin && user != null) 'user': user,
      if (mine) 'unread': unread,
      if (mine) 'unread_quiet': ?quiet,
    };
  }

  /// The level given of a message of the server: `info` for one that is not
  /// announced (L-5.9-25).
  String _levelOf(StoredMessage m) {
    final level = m.level;
    return level != null && _parts.levels.contains(level) ? level : 'info';
  }

  /// A button as this caller sees it, with the name of what it opens; `null`
  /// when a rating cap hides that (L-5.9-20). [chosen]: the account's own answer.
  Future<MessageAction?> _actionDoc(
    Caller caller,
    Map<String, Object?> action,
    _Hider hider,
    String? chosen,
  ) async {
    final platform = action['platform'];
    final titleId = action['title_id'];
    final homebrew = action['homebrew'];
    String? name;
    if (platform is String && (titleId ?? homebrew) is String) {
      final opened = await _subjectDoc(
        caller,
        titleId is String
            ? Subject.title(platform, titleId)
            : Subject.homebrew(platform, '$homebrew'),
        hider,
      );
      if (opened == null) {
        return null;
      }
      name = opened.name;
    }
    return MessageAction.fromJson({
      ...action,
      'name': ?name,
      if (action['kind'] == 'answer') 'chosen': ?chosen,
    });
  }

  /// The images of these messages, by their SHA-256.
  Future<Map<String, StoredImage>> _imagesOf(List<StoredMessage> found) async {
    final named = {
      if (_parts.image > 0)
        for (final m in found) ?m.image,
    };
    if (named.isEmpty) {
      return const {};
    }
    final store = _messagesOf();
    return _messagesLock.run(
      () async => {
        for (final sha256 in named) sha256: ?await store.image(sha256),
      },
    );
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
    // A suspended access reads its messages as one without the scope library
    // (L-5.11-10)
    final named =
        caller.scopes.contains('library') && caller.state != CallerState.frozen;
    return MessageSubject(
      kind: subject.kind,
      platform: platform,
      titleId: title ? ident : null,
      homebrew: title ? null : ident,
      name: named ? name : null,
    );
  }

  /// A message as its account sees it, or, [admin], as the administrators do:
  /// with whose conversation it is, and without what the account read.
  /// [targets]: the consoles it was chosen for by telemetry, `null` when it was
  /// not.
  Future<Message> _messageDoc(
    Caller caller,
    StoredMessage m, {
    required bool admin,
    required _Hider hider,
    required Map<String, StoredImage> images,
    int read = 0,
    String? chosen,
    List<Target>? targets,
    int? schema,
  }) async {
    final subject = m.subject;
    final expires = m.expires;
    final server = m.sender == 'server';
    // What it holds beyond its text, of what this server announces now
    // (L-5.9-25)
    final display = m.display;
    final rich = m.rich;
    final image = _parts.image > 0 ? images[m.image] : null;
    final actions = [
      for (final action in m.actions ?? const <Map<String, Object?>>[])
        if (_parts.actions.contains(action['kind']) &&
            (caller.state != CallerState.frozen ||
                _suspendedActions.contains(action['kind']))) // L-5.11-10
          ?await _actionDoc(caller, action, hider, chosen),
    ];
    // Each console once, whichever of its apps it was chosen by
    final devices = <String, String>{};
    for (final t in targets ?? const <Target>[]) {
      devices.putIfAbsent(t.console, () => t.device);
    }
    return Message(
      schema: schema,
      id: m.id,
      from: m.sender,
      announcement: m.user == null ? true : null,
      author: m.author,
      body: m.body,
      language: m.language,
      created: formatRfc3339(m.created),
      level: server ? _levelOf(m) : null,
      expires: expires == null ? null : formatRfc3339(expires),
      replyTo: m.replyTo,
      subject: subject == null
          ? null
          : await _subjectDoc(caller, subject, hider),
      read: server && !admin ? m.seq <= read : null,
      device: m.device,
      user: admin ? m.user : null,
      display: display != null && _parts.displays.contains(display)
          ? display
          : null,
      rich: rich != null && rich.length <= _parts.rich
          ? [for (final block in rich) MessageBlock.fromJson(block)]
          : null,
      image: image == null
          ? null
          : MessageImage(
              url: '$base/v1/messages/images/${image.sha256}',
              sha256: image.sha256,
              type: image.type,
              width: image.width,
              height: image.height,
              size: image.size,
            ),
      actions: actions.isEmpty ? null : actions,
      targeted: targets == null ? null : true,
      targets: devices.isEmpty
          ? null
          : [
              for (final MapEntry(key: console, value: device)
                  in devices.entries.take(_targetsMost))
                MessageTarget(console: console, device: device),
            ],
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
    Map<String, String> chosen = const <String, String>{},
    required Map<String, List<Target>> targets,
  }) async {
    final page = await _adminPage(
      request,
      q,
      found,
      (m) => <Object>[-m.seq],
      scope,
    );
    final hider = await _hider(caller);
    final images = await _imagesOf(page.items);
    return Page(
      [
        for (final m in page.items)
          await _messageDoc(
            caller,
            m,
            admin: admin,
            hider: hider,
            images: images,
            read: read,
            chosen: chosen[m.id],
            targets: targets[m.id],
          ),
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
    await telemetry?.settle(user); // before the lock: see _unchosen
    final (seen, read, chosen, targets) = await _messagesLock.run(() async {
      await _purgeMessages(store);
      return (
        _live(await store.view(user)),
        await store.readUpTo(user),
        await store.answers(user),
        await store.targets(user),
      );
    });
    final page = await _messagePage(
      request,
      q,
      caller,
      seen,
      scopeOf(['messages', user]),
      admin: false,
      read: read,
      chosen: chosen,
      targets: targets,
    );
    final totals = _totalsOf(seen, read);
    return _jsonReply(
      request,
      200,
      Messages(
        schema: docs.schema,
        items: page.items,
        total: page.total,
        unread: totals.unread,
        unreadQuiet: totals.quiet,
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
      images: await _imagesOf([kept]),
      read: read,
      schema: docs.schema,
    );
    return _jsonReply(request, isNew ? 201 : 200, doc.toJson());
  }

  /// How many an account sees, how many of the server's it has not read, and
  /// how many of those are of the level `quiet`: `null` on a server without it.
  _MessageTotals _totalsOf(List<StoredMessage> seen, int read) {
    final unread = [
      for (final m in seen)
        if (m.sender == 'server' && m.seq > read) m,
    ];
    return (
      seen: seen.length,
      unread: unread.length,
      quiet: _parts.quiet
          ? unread.where((m) => m.level == 'quiet').length
          : null,
    );
  }

  Future<_MessageTotals> _messageTotals(String user) {
    final store = _messagesOf();
    return _messagesLock.run(() async {
      await _purgeMessages(store);
      return _totalsOf(
        _live(await store.view(user)),
        await store.readUpTo(user),
      );
    });
  }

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

  /// `POST <base>/v1/messages/read` (L-5.9-14, L-5.9-57).
  Future<ServerReply> _messagesRead(
    ServerRequest request,
    Caller caller,
  ) async {
    final store = _messagesOf();
    final user = _owner(caller);
    _query(request);
    const shape =
        'Give up_to, the id of the last message read, seen, the ids of those '
        'seen, or both.';
    final body = _typedDocument(request, shape, MessageRead.fromJson);
    final upTo = body.upTo;
    final seen = body.seen;
    if (upTo == null && seen == null) {
      throw ServerProblem.badRequest(shape);
    }
    if (seen != null && (seen.isEmpty || seen.length > seenAtOnce)) {
      throw ServerProblem.badRequest(
        'seen lists 1 to $seenAtOnce ids of messages.',
      );
    }
    final changed = await _messagesLock.run(() async {
      final changed =
          upTo != null &&
          await store.markRead(
            user,
            (await _messageInView(store, user, upTo)).seq,
          );
      // An id that is not of a message of the server in the view is ignored: it
      // may have gone since (L-5.9-57)
      if (seen != null && _parts.views && await store.sharesViews(user)) {
        await store.saw(user, {
          for (final m in _live(await store.view(user)))
            if (m.sender == 'server' && seen.contains(m.id)) m.id,
        }, _thisMinute());
      }
      return changed;
    });
    if (changed) {
      await _messageEvent([user]);
    }
    return _noContent(request);
  }

  /// `PUT <base>/v1/messages/{id}/answer`: the account's answer, the last one
  /// for all its devices (L-5.9-46).
  Future<ServerReply> _messageAnswer(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    final store = _messagesOf();
    final user = _owner(caller);
    _query(request);
    const shape = "choice is the id of one of the message's choices.";
    final choice = _typedDocument(
      request,
      shape,
      MessageAnswer.fromJson,
    ).choice;
    final changed = await _messagesLock.run(() async {
      final m = await _messageInView(store, user, id);
      final asked = [
        if (_parts.actions.contains('answer'))
          for (final a in m.actions ?? const <Map<String, Object?>>[])
            if (a['kind'] == 'answer') a['choices'],
      ].firstOrNull;
      if (asked is! List) {
        throw ServerProblem.badRequest('This message asks for no answer.');
      }
      if (!asked.any((c) => c is Map && c['id'] == choice)) {
        throw ServerProblem.badRequest(shape);
      }
      return store.answer(user, m.id, choice, _thisMinute());
    });
    if (changed) {
      await _messageEvent([user]); // `chosen` changed for its other devices
    }
    return _noContent(request);
  }

  /// `GET <base>/v1/messages/images/{sha256}`: for an account whose view holds a
  /// message with it, and for an admin (L-5.9-37). Reading it is no view, and
  /// nothing is kept of it (L-5.9-39).
  Future<ServerReply> _messageImage(
    ServerRequest request,
    Caller caller,
    String sha256,
  ) async {
    final store = _messagesOf();
    final user = _owner(caller);
    _query(request);
    final (image, data) = await _messagesLock.run(() async {
      await _purgeMessages(store);
      final seen =
          (caller.scopes.contains('admin') &&
              caller.state != CallerState.frozen) ||
          _live(await store.view(user)).any((m) => m.image == sha256);
      return seen
          ? (await store.image(sha256), await store.imageData(sha256))
          : (null, null);
    });
    if (image == null || data == null) {
      throw ServerProblem.notFound('No such image.');
    }
    final file = LibraryFile.fromBytes(data, contentType: image.type);
    final reply =
        _etagMatches(request.headers['If-None-Match'] ?? '', file.etag)
        ? ServerReply(304, Headers()..set('ETag', file.etag))
        : _serveFile(request, file);
    reply.headers.set('Cache-Control', 'private, max-age=31536000, immutable');
    return reply;
  }

  /// `PUT <base>/v1/admin/messages/images/{sha256}` (L-5.9-36).
  Future<ServerReply> _adminMessageImage(
    ServerRequest request,
    String sha256,
  ) async {
    _query(request);
    if (!vocabulary.isLowerSha256(sha256)) {
      throw ServerProblem.notFound('Not a SHA-256.');
    }
    final data = request.body;
    if (data.length <= _parts.image && sha256Hex(data) != sha256) {
      throw ServerProblem.badRequest('These bytes have another SHA-256.');
    }
    await keepMessageImage(data);
    return _noContent(request);
  }

  /// `GET <base>/v1/admin/messages/{id}/recipients`.
  Future<ServerReply> _adminMessageRecipients(
    ServerRequest request,
    String id,
  ) async {
    final q = _query(request);
    final page = await _adminPage(
      request,
      q,
      await messageRecipients(id),
      (r) => <Object>[r.user],
      scopeOf(['admin-message-recipients', id]),
    );
    final views = _parts.views;
    return _jsonReply(
      request,
      200,
      AdminMessageRecipients(
        schema: docs.schema,
        items: [
          for (final r in page.items)
            MessageRecipient(
              user: r.user,
              // And never "not seen" for who does not share them (L-5.9-59)
              views: views ? r.views : null,
              seen: switch (r.seen) {
                final int time when views && r.views => formatRfc3339(time),
                _ => null,
              },
              answer: switch (r.answer) {
                (:final choice, :final time) => MessageRecipientAnswer(
                  choice: choice,
                  time: formatRfc3339(time),
                ),
                null => null,
              },
            ),
        ],
        total: page.total,
        next: page.next,
      ).toJson(),
    );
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
    final store = _messagesOf();
    final user = q['user'];
    await telemetry?.settle();
    final (found, targets) = await _messagesLock.run(() async {
      await _purgeMessages(store);
      return (_live(await store.every(user)), await store.targets(user));
    });
    final page = await _messagePage(
      request,
      q,
      caller,
      found,
      scopeOf(['admin-messages', user]),
      admin: true,
      targets: targets,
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
  /// What the administrators' messages may hold beyond a text (SPEC.md § 5.9),
  /// and whether views are taken.
  MessageParts get messageParts => _parts;

  /// Changes [messageParts] while the server runs: a part turned off leaves
  /// every message, those written before included (L-5.9-25), and turning
  /// `views` off erases every view and every agreement to give them (L-5.9-58).
  ///
  /// Throws a [DocumentException] for parts that SPEC.md does not allow.
  Future<void> setMessageParts(MessageParts parts) {
    _checkParts(parts);
    return _messagesLock.run(() async {
      _parts = parts;
      _viewsToErase = _viewsToErase || (_messages != null && !parts.views);
      await _eraseUnshared();
    });
  }

  /// Writes as the administrators do: to the account [user], or to [everyone].
  /// [by] is the administrator's account when there is one: it is never shown;
  /// [author] is the name they sign with. The account's devices and the
  /// administrators' get the event `message` (§ 18.2). [expires] is Unix
  /// seconds. [display], [rich], [image] (what [keepMessageImage] gave) and
  /// [actions] are those of the protocol, and only of what [messageParts]
  /// offers.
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
    String? display,
    List<MessageBlock>? rich,
    String? image,
    List<MessageAction>? actions,
  }) => _underway.run(() async {
    final (kept, _) = await _writeAsServer({
      ..._administeredDoc(
        body,
        language: language,
        subject: subject,
        level: level,
        expires: expires,
        author: author,
        display: display,
        rich: rich,
        image: image,
        actions: actions,
      ),
      'client_id': clientId ?? _drawnClientId(),
      'user': user,
      if (everyone) 'everyone': true,
      'reply_to': replyTo,
    }, by);
    return kept;
  });

  String _drawnClientId() =>
      toBase64Url(_random(_pairingGate().auth.entropy, 18));

  /// Writes to the accounts of the [consoles] chosen by their telemetry, as
  /// [writeMessage] does, for a server's own pages: one message for each
  /// account, by name, that says it was chosen and for which consoles
  /// (L-5.9-48).
  ///
  /// [consoles] are entries that `telemetry.entries(use: 'messages')` gave: that
  /// use is the only agreement to be chosen. One that stopped it since, or
  /// agreed anew, is left out, and an account with none left gets nothing
  /// (L-5.9-51): count what is given back. The same [clientId] again gives the
  /// same messages, and writes those that a cut kept from being written.
  ///
  /// Throws a [StateError] without [ServerOptions.messages] and
  /// [ServerOptions.telemetry], and a [ServerProblem] as [writeMessage] does.
  Future<List<StoredMessage>> writeToConsoles(
    String body,
    Iterable<StoredTelemetry> consoles, {
    String by = '',
    String? clientId,
    String? language,
    Subject? subject,
    String level = 'info',
    int? expires,
    String? author,
    String? display,
    List<MessageBlock>? rich,
    String? image,
    List<MessageAction>? actions,
  }) => _underway.run(() async {
    final records = telemetry;
    if (records == null || _messages == null) {
      throw StateError(
        'writeToConsoles needs messages and telemetry, a store of each',
      );
    }
    final send = clientId ?? _drawnClientId();
    if (!clientIdForm.hasMatch(send)) {
      throw ServerProblem.badRequest(_clientIdShape);
    }
    final byUser = <String, List<StoredTelemetry>>{};
    for (final e in consoles) {
      (byUser[e.key.user] ??= []).add(e);
    }
    final doc = _administeredDoc(
      body,
      language: language,
      subject: subject,
      level: level,
      expires: expires,
      author: author,
      display: display,
      rich: rich,
      image: image,
      actions: actions,
    );
    final accounts = _pairingGate().auth.accounts;
    final out = <StoredMessage>[];
    for (final user in byUser.keys.toList()..sort()) {
      await records.chosen(user, byUser[user]!, (chosen) async {
        if (chosen.isEmpty || await accounts.account(user) == null) {
          return;
        }
        final (kept, _) = await _writeAsServer(
          {
            ...doc,
            'client_id': sha256Hex(utf8.encode('$send\n$user')),
            'user': user,
          },
          by,
          [
            for (final e in chosen)
              Target(
                console: e.key.console,
                homebrew: e.key.homebrew,
                device: e.device,
              ),
          ],
        );
        out.add(kept);
      });
    }
    return out;
  });

  /// Keeps an image for the messages to come, for a day at least, and gives its
  /// SHA-256, by which a message names it (L-5.9-36).
  ///
  /// Throws a [ServerProblem]: 413 above [MessageParts.image] bytes, 400 for
  /// what is not a PNG or a JPEG, whole, not animated, of 64 by 64 to 1280 by
  /// 720 pixels, 404 when no image is offered.
  Future<String> keepMessageImage(Uint8List data) async {
    final store = _messagesOf();
    final most = _parts.image;
    if (most == 0) {
      throw ServerProblem.notFound('This server takes no image in a message.');
    }
    if (data.length > most) {
      throw ServerProblem(
        413,
        'too_large',
        'An image is $most bytes at most here.',
      );
    }
    final StoredImage image;
    try {
      final (type, width, height) = readImage(data);
      image = StoredImage(
        sha256: sha256Hex(data),
        type: type,
        width: width,
        height: height,
        size: data.length,
      );
    } on FormatException catch (e) {
      throw ServerProblem.badRequest(
        'Not an image a message may hold: ${e.message}.',
      );
    }
    await _messagesLock.run(() async => store.keepImage(image, data, _now()));
    return image.sha256;
  }

  /// Whom the message [id] of the server was written to, of the accounts there
  /// still are, by name: their answers, and what those that agreed say they saw.
  /// Never show as "not seen" an account that does not share its views
  /// (L-5.9-59). Throws a [ServerProblem], 404, for another message.
  Future<List<Recipient>> messageRecipients(String id) async {
    final store = _messagesOf();
    final found = await _messagesLock.run(() async {
      await _purgeMessages(store);
      final known = _live(await store.every());
      if (!known.any((m) => m.id == id && m.sender == 'server')) {
        throw ServerProblem.notFound('No such message of the server.');
      }
      return store.recipients(id);
    });
    final accounts = _pairingGate().auth.accounts;
    return [
      for (final r in found)
        if (await accounts.account(r.user) != null) r,
    ];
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
  Future<MessageCounts> messageCounts(String user) async {
    final (:seen, :unread, quiet: _) = await _messageTotals(user);
    return (seen: seen, unread: unread);
  }
}
