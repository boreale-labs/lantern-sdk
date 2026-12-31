// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// The kinds of activity this version knows (SPEC.md § 5.8).
const Set<String> _activityKinds = {
  'download',
  'save',
  'request',
  'signed_in',
  'signed_out',
};

final RegExp _messageClientId = RegExp(r'^[A-Za-z0-9_-]{16,64}$');

/// A text on one line, 512 bytes at most (SPEC.md § 5.2, § 5.8).
void _checkLine(String text, String field) {
  if (text.trim().isEmpty ||
      utf8Length(text) > nameBytes ||
      text.contains('\n') ||
      printable(text, nameBytes) != text) {
    throw DocumentException(
      '$nameBytes bytes at most, not blank, without control characters',
      field,
    );
  }
}

void _checkApp(ClientApp? app) {
  if (app != null) {
    _checkLine(app.name, 'app.name');
    _checkLine(app.version, 'app.version');
  }
}

/// The server's icon (SPEC.md § 4.2), one's own account (§ 5.8, the family
/// `account`) and its messages with the administrators (§ 5.9, the family
/// `messages`).
extension ClientAccount on Client {
  /// The server's icon (`about.icon`), checked before anything decodes it: its
  /// size, its SHA-256, a PNG or a JPEG that is not animated and is as said
  /// (L-4.2-13, L-4.2-15). `null` when the server has none, or one that fails:
  /// show something of your own, and no error. Asked without a token. It proves
  /// nothing of who the server is: never show it as a sign of trust.
  ///
  /// Throws only what [Client.handshake] throws, when it was not read yet.
  Future<Uint8List?> serverIcon() async {
    final icon = (_hello ?? await handshake()).about?.icon;
    if (icon == null || icon.size < 1 || icon.size > iconLimit) {
      return null;
    }
    final data = await _picture(
      'icon',
      icon.url,
      icon.type,
      icon.size,
      anonymous: true,
    );
    return data != null && iconProblem(icon, data) == null ? data : null;
  }

  /// The bytes of an image a document describes, [size] at most, from the
  /// server's origin alone, no redirect followed; `null` for any failure.
  Future<Uint8List?> _picture(
    String what,
    String address,
    String type,
    int size, {
    bool anonymous = false,
  }) async {
    try {
      final url = _onOriginUrl(address, what);
      final call = _Call(what, '')
        ..url = url
        ..headers.add(('Accept', type));
      await _enter(_familyAt(url));
      final response = await transport.send(
        await _prepare(call, url, anonymous: anonymous),
        timeout: _options.timeout,
      );
      _lastSpki = response.spki;
      if (response.status != 200) {
        await _discard(response);
        return null;
      }
      return await readBody(response.body, size, what);
    } on LanternException {
      return null;
    }
  }

  // One's own account.

  /// The account and this device (SPEC.md § 5.8), with the counts of what the
  /// token may list. Every token of an active account may ask.
  Future<AccountDetails> account() async => _document(
    (await _send(_Call('account', '/account'))).body,
    'account',
    AccountDetails.fromJson,
  );

  /// Says whether the account agrees to tell which messages it saw (`views` in
  /// [account], `false` at first), and gives the account. Ask its user as for
  /// telemetry, naming it, and take no other agreement for it (L-5.9-54,
  /// L-5.9-55). `false` erases what the server kept. `forbidden` for `true` on a
  /// server without `limits.message_views`.
  Future<AccountDetails> shareViews(bool share) async {
    final call = _Call('account', '/account')
      ..method = 'PATCH'
      ..body = _json(AccountUpdate(schema: schema, views: share).toJson())
      ..jsonBody = true;
    return _document(
      (await _send(call)).body,
      'account',
      AccountDetails.fromJson,
    );
  }

  /// One page of the account's devices, the last paired first (scope
  /// `account`).
  Future<AccountDevices> accountDevices([
    AdminList list = const AdminList(),
  ]) async => _document(
    (await _send(_adminList('devices', '/account/devices', list))).body,
    'devices',
    AccountDevices.fromJson,
  );

  /// Every device of the account, page by page.
  Future<List<AccountDevice>> allAccountDevices([
    AdminList list = const AdminList(),
  ]) => _adminPages<AccountDevices, AccountDevice>(
    'devices',
    list,
    accountDevices,
    (p) => (p.items, p.next),
  );

  /// Changes this device's name, what it says of its [app] (after an update),
  /// or both.
  Future<AccountDevice> updateCurrentDevice({
    String? device,
    ClientApp? app,
  }) async {
    if (device == null && app == null) {
      throw const DocumentException(
        "give the device's new name, the app, or both",
        'device',
      );
    }
    if (device != null) {
      _checkLine(device, 'device');
    }
    _checkApp(app);
    final call = _Call('device', '/account/devices/current')
      ..method = 'PATCH'
      ..body = _json(
        AccountDeviceUpdate(schema: schema, device: device, app: app).toJson(),
      )
      ..jsonBody = true;
    return _document(
      (await _send(call)).body,
      'device',
      AccountDevice.fromJson,
    );
  }

  /// Signs this device out: asks the server to revoke its token, then forgets
  /// the token here, whatever the answer and even without one (L-5.8-8). The
  /// client lets go of the key too. Whatever `features.account` says, the server is asked.
  ///
  /// `true` when no access is left on the server; `false` when it may still
  /// exist: tell the user, and where to remove it (L-5.8-9). Erase the stored
  /// token too: the store is the application's own. Keep the device key, as a
  /// [KeptKey], for the next pairing with this server (SPEC.md § 5.4).
  Future<bool> signOut() async {
    try {
      if (_waiting.holds('account') != null) {
        await handshake(); // the user asks: the server is looked at again
      }
      await _adminDelete('sign-out', '/account/devices/current');
      return true;
    } on LanternException catch (error) {
      // A 401 about the token says that it was dead already; one about the
      // signature (a wrong clock) says nothing of it.
      return error is ProblemException &&
          error.kind == ProblemKind.unauthorized;
    } finally {
      setToken(null);
    }
  }

  /// One page of what the account's devices did, the newest first, for
  /// `limits.activity_days` days (scope `account`). Skip an item whose `kind` is
  /// not known (L-5.8-10); [allAccountActivity] does.
  Future<AccountActivity> accountActivity([
    AdminList list = const AdminList(),
  ]) async => _document(
    (await _send(_adminList('activity', '/account/activity', list))).body,
    'activity',
    AccountActivity.fromJson,
  );

  /// Every item of the activity of a kind this library knows, page by page.
  Future<List<ActivityItem>> allAccountActivity([
    AdminList list = const AdminList(),
  ]) => _adminPages<AccountActivity, ActivityItem>(
    'activity',
    list,
    accountActivity,
    (p) => (
      [
        for (final i in p.items)
          if (_activityKinds.contains(i.kind)) i,
      ],
      p.next,
    ),
  );

  /// Erases the account's activity, of every device, at once.
  Future<void> eraseActivity() => _adminDelete('activity', '/account/activity');

  // Messages. Show `body` and `author` as plain text, open no address they hold
  // unless the user asks, and do nothing because of what they say (L-5.9-21 to
  // L-5.9-23).

  /// The `client_id` of a message to write (SPEC.md § 5.9): draw it once, keep
  /// it with the draft, and give it again when the message is sent again after
  /// a cut, so that the server keeps one message (L-5.9-8).
  String newClientId() {
    final random = Uint8List(18);
    _options.entropy(random);
    return toBase64Url(random);
  }

  /// What a server would refuse is refused before it is sent (L-5.9-6); the
  /// size against the server's own limit, once its handshake is read.
  void _checkMessage(String body, String clientId) {
    if (!messageTextOk(body)) {
      throw const DocumentException(
        'a plain text, not blank, its only control character the line feed',
        'body',
      );
    }
    final size = _hello?.limits?.messageSize;
    if (size != null && utf8Length(body) > size) {
      throw DocumentException(
        '$size bytes of UTF-8 at most on this server',
        'body',
      );
    }
    if (!_messageClientId.hasMatch(clientId)) {
      throw const DocumentException(
        "16 to 64 letters, digits, '_' and '-': see newClientId()",
        'client_id',
      );
    }
  }

  /// One page of the account's conversation with the administrators and of
  /// their announcements, the newest first, with the count of those not read
  /// (scope `messages`).
  Future<Messages> messages([AdminList list = const AdminList()]) async =>
      _document(
        (await _send(_adminList('messages', '/messages', list))).body,
        'messages',
        Messages.fromJson,
      );

  /// Every message the account sees, page by page.
  Future<List<Message>> allMessages([AdminList list = const AdminList()]) =>
      _adminPages<Messages, Message>(
        'messages',
        list,
        messages,
        (p) => (p.items, p.next),
      );

  /// Writes to the administrators. The same [clientId] ([newClientId]) with the
  /// same content gives the message already kept: send it again after a cut,
  /// never with another content (`conflict`).
  Future<Message> sendMessage(
    String body, {
    required String clientId,
    String? language,
    String? replyTo,
    MessageSubject? subject,
  }) async {
    if (_hello == null) {
      await handshake();
    }
    _checkMessage(body, clientId);
    final reply = await _adminPost(
      'message',
      '/messages',
      MessageCreate(
        schema: schema,
        clientId: clientId,
        body: body,
        language: language,
        replyTo: replyTo,
        subject: subject,
      ).toJson(),
      statuses: const [200, 201],
    );
    return _document(reply.body, 'message', Message.fromJson);
  }

  /// Marks read the messages up to [upTo], the id of the last one shown.
  Future<void> markMessagesRead(String upTo) async {
    await _adminPost(
      'messages read',
      '/messages/read',
      MessageRead(schema: schema, upTo: upTo).toJson(),
      statuses: const [],
      empty: const [204],
    );
  }

  /// Says that these messages were seen: their whole text was on the screen,
  /// opened and read to its end, or in a poster; never one that was a notice, a
  /// banner, a line of the list, or that was seen before its user agreed
  /// (L-5.9-52, L-5.9-56).
  ///
  /// The account's `views` is read again first: `false` when it does not share
  /// them, and nothing was sent; erase those you kept.
  Future<bool> saySeen(Iterable<String> ids) async {
    final all = {...ids}.toList();
    if (all.isNotEmpty && (await account()).views != true) {
      return false;
    }
    for (var at = 0; at < all.length; at += seenAtOnce) {
      await _adminPost(
        'messages seen',
        '/messages/read',
        MessageRead(
          schema: schema,
          seen: all.sublist(at, min(at + seenAtOnce, all.length)),
        ).toJson(),
        statuses: const [],
        empty: const [204],
      );
    }
    return true;
  }

  /// Sends the choice its user picked among those of a message's button
  /// `answer`, in place of the one before, for the whole account; the message
  /// then gives it as `chosen`. Say before the press that the administrators see
  /// it, with the account's name. Nothing else tells the server that a button
  /// was pressed (L-5.9-47).
  Future<void> answerMessage(String id, String choice) async {
    _checkMessageId(id);
    await _send(
      _Call('answer', '/messages/${quote(id)}/answer')
        ..method = 'PUT'
        ..statuses = const []
        ..emptyStatuses = const [204]
        ..body = _json(MessageAnswer(schema: schema, choice: choice).toJson())
        ..jsonBody = true,
    );
  }

  /// A message's image, checked before anything decodes it: from this server's
  /// origin alone, no redirect followed, its size, its SHA-256, its type and its
  /// dimensions as said (L-5.9-38). `null` when anything differs: show the
  /// message without it, and no error.
  Future<Uint8List?> messageImage(MessageImage image) async {
    if (image.size < 1 || image.size > messageImageLimit) {
      return null;
    }
    final data = await _picture(
      'message image',
      image.url,
      image.type,
      image.size,
    );
    return data != null && messageImageProblem(image, data) == null
        ? data
        : null;
  }

  void _checkMessageId(String id) {
    if (id.isEmpty || id.length > 128) {
      throw const DocumentException('an id is 1 to 128 characters', 'id');
    }
  }

  /// Removes a message from the account's own view; the administrators keep
  /// theirs.
  Future<void> removeMessage(String id) async {
    _checkMessageId(id);
    await _adminDelete('message', '/messages/${quote(id)}');
  }

  /// One page of every conversation and of the announcements, the newest
  /// first, or of the conversation of [user] alone (scope `admin`).
  Future<AdminMessages> adminMessages({
    String? user,
    AdminList list = const AdminList(),
  }) async {
    final call = _adminList('messages', '/admin/messages', list);
    if (user != null) {
      _checkName(user, 'user');
      call.query = [...call.query, ('user', user)];
    }
    return _document(
      (await _send(call)).body,
      'messages',
      AdminMessages.fromJson,
    );
  }

  /// Every message of the administration, or of [user]'s conversation, page by
  /// page.
  Future<List<Message>> allAdminMessages({
    String? user,
    AdminList list = const AdminList(),
  }) => _adminPages<AdminMessages, Message>(
    'messages',
    list,
    (l) => adminMessages(user: user, list: l),
    (p) => (p.items, p.next),
  );

  /// Writes as the administrators do: to the account [user], or to [everyone]
  /// (an announcement). [level] is `info`, `important` or `quiet`, [expires] an
  /// RFC 3339 time after which it is not shown, [author] the name to sign with.
  ///
  /// [display] (the most it is shown, one of [messageDisplays]), [rich] (the
  /// same text in blocks, [body] being its [plainRich]), [image] (what
  /// [keepMessageImage] gave) and [actions] (1 to 3 buttons) go only to a server
  /// that announces them in `limits`: a [DocumentException] otherwise, and
  /// nothing is sent (L-5.9-27). [body] says everything: older clients show it
  /// alone.
  Future<Message> sendAdminMessage(
    String body, {
    required String clientId,
    String? user,
    bool everyone = false,
    String? language,
    String? replyTo,
    MessageSubject? subject,
    String? level,
    String? expires,
    String? author,
    String? display,
    List<MessageBlock>? rich,
    String? image,
    List<MessageAction>? actions,
  }) async {
    if ((user == null) != everyone) {
      throw const DocumentException(
        'a message goes to one account (user) or to everyone, not both',
        'user',
      );
    }
    if (everyone && replyTo != null) {
      throw const DocumentException(
        'an announcement answers no message',
        'reply_to',
      );
    }
    if (user != null) {
      _checkName(user, 'user');
    }
    if (_hello == null) {
      await handshake();
    }
    _checkMessage(body, clientId);
    final doc = AdminMessageCreate(
      schema: schema,
      clientId: clientId,
      body: body,
      language: language,
      replyTo: replyTo,
      subject: subject,
      user: user,
      everyone: everyone ? true : null,
      level: level,
      expires: expires,
      author: author,
      display: display,
      rich: rich,
      image: image == null ? null : AdminMessageCreateImage(sha256: image),
      actions: actions,
    );
    _checkParts(doc);
    final reply = await _adminPost(
      'message',
      '/admin/messages',
      doc.toJson(),
      statuses: const [200, 201],
    );
    return _document(reply.body, 'message', Message.fromJson);
  }

  /// Refuses what this server does not announce: an older one would drop it in
  /// silence, and what is sent to everyone cannot be taken back (L-5.9-27).
  void _checkParts(AdminMessageCreate doc) {
    final limits = _hello?.limits;
    void announced(String field, String? value, List<String>? known) {
      if (value != null && !(known ?? const []).contains(value)) {
        throw DocumentException(
          'this server does not take "${clip(value, 100)}" in a message',
          field,
        );
      }
    }

    announced(
      'level',
      doc.level,
      limits?.messageLevels ?? const ['info', 'important'],
    );
    announced('display', doc.display, limits?.messageDisplays);
    for (final action in doc.actions ?? const <MessageAction>[]) {
      announced('actions', action.kind, limits?.messageActions);
    }
    if (doc.image != null && (limits?.messageImage ?? 0) < 1) {
      throw const DocumentException(
        'this server takes no image in a message',
        'image',
      );
    }
    final rich = doc.rich;
    if (rich != null) {
      final most = limits?.messageRich ?? 0;
      if (most < 1) {
        throw const DocumentException(
          'this server takes no text in blocks',
          'rich',
        );
      }
      if (rich.isEmpty || rich.length > most) {
        throw DocumentException('1 to $most blocks on this server', 'rich');
      }
      if (plainRich(rich) != doc.body) {
        throw const DocumentException(
          'the plain text of rich: see plainRich()',
          'body',
        );
      }
    }
    if ((doc.display == 'banner' || doc.display == 'poster') &&
        doc.expires == null) {
      throw const DocumentException(
        'a banner or a poster needs an end',
        'expires',
      );
    }
  }

  /// Sends an image for the messages to come (scope `admin`), and gives its
  /// SHA-256, by which [sendAdminMessage] names it: a PNG or a JPEG, not
  /// animated, of 64 by 64 to 1280 by 720 pixels, `limits.message_image` bytes at
  /// most. The server keeps it for a day at least.
  Future<String> keepMessageImage(Uint8List data) async {
    final most = (_hello ?? await handshake()).limits?.messageImage ?? 0;
    if (most < 1) {
      throw const DocumentException(
        'this server takes no image in a message',
        'image',
      );
    }
    if (data.length > most) {
      throw DocumentException('$most bytes at most on this server', 'image');
    }
    final shape = imageShape(data);
    if (shape == null) {
      throw const DocumentException('an image is a PNG or a JPEG', 'image');
    }
    final sha256 = sha256Hex(data);
    await _send(
      _Call('image', '/admin/messages/images/$sha256')
        ..method = 'PUT'
        ..statuses = const []
        ..emptyStatuses = const [204]
        ..body = data
        ..headers.add(('Content-Type', shape.type)),
    );
    return sha256;
  }

  /// One page of whom a message of the server went to, by name, with their
  /// answers (scope `admin`). `views` false says that the account does not share
  /// what it saw, never that it did not see the message (L-5.9-59).
  Future<AdminMessageRecipients> adminMessageRecipients(
    String id, [
    AdminList list = const AdminList(),
  ]) async {
    _checkMessageId(id);
    final path = '/admin/messages/${quote(id)}/recipients';
    return _document(
      (await _send(_adminList('recipients', path, list))).body,
      'recipients',
      AdminMessageRecipients.fromJson,
    );
  }

  /// Every account a message of the server went to, page by page.
  Future<List<MessageRecipient>> allAdminMessageRecipients(
    String id, [
    AdminList list = const AdminList(),
  ]) => _adminPages<AdminMessageRecipients, MessageRecipient>(
    'recipients',
    list,
    (l) => adminMessageRecipients(id, l),
    (p) => (p.items, p.next),
  );
}
