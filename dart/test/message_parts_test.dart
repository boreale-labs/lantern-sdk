// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What a message holds beyond its text (SPEC.md § 5.9): its level, its blocks,
// its image, its buttons, its answers and what was seen of it. The
// specification's vectors, the server as it answers, then the client over it
// and over a script.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/src/server/message_parts.dart'
    show readActions, readImage, readRich;
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/scripted.dart' as scripted;
import 'support/scripted.dart' show Scripted, document, hello, shelf;
import 'support/served.dart';
import 'support/shelf.dart';

typedef Json = Map<String, Object?>;

final Json vectors = map(
  jsonDecode(File('../spec/vectors/messages.json').readAsStringSync()),
);
List<Json> cases(String kind) => [
  for (final c in vectors[kind]! as List<Object?>) map(c),
];

final Map<String, Uint8List> pictures = {
  for (final c in cases('images'))
    c['name']! as String: base64.decode(c['data']! as String),
};
final Uint8List picture = pictures['A PNG']!;
final String png = sha256Hex(picture);

const String soon = '2027-01-20T09:00:00Z';
const Json yesNo = {
  'kind': 'answer',
  'choices': [
    {'id': 'yes', 'label': 'It works'},
    {'id': 'no', 'label': 'Still broken'},
  ],
};
const Json open = {
  'kind': 'open_title',
  'platform': 'switch',
  'title_id': game,
};
const List<Json> blocks = [
  {
    'kind': 'heading',
    'runs': [
      {'text': 'Hello'},
    ],
  },
  {
    'kind': 'list',
    'items': [
      {
        'runs': [
          {'text': 'One '},
          {'text': 'two', 'bold': true},
        ],
      },
      {
        'runs': [
          {'text': 'x'},
        ],
      },
    ],
  },
];
const String plain = 'Hello\n\n- One two\n- x';

List<MessageBlock> blocksOf(Object? rich) => [
  for (final b in rich! as List<Object?>) MessageBlock.fromJson(map(b)),
];
Matcher get refused => throwsA(isA<DocumentException>());

void main() {
  group('the vectors', () {
    for (final c in cases('rich')) {
      test('the plain text of blocks: ${c['name']}', () async {
        // [L-5.9-34] [L-5.9-35]
        final text = plainRich(blocksOf(c['rich']));
        expect(text != null, c['readable']);
        final body = c['plain'] as String? ?? text ?? 'Hello';
        final s = await Shelf.start();
        final to = {'user': 'lea', 'rich': c['rich']};
        expect((await s.answer(body, to)).status, c['status']);
        if (c['status'] == 201) {
          expect(text, c['plain']);
          expect(readRich(c['rich'], 32, body), c['rich']);
          final other = await s.answer('$body ', to);
          expect(other.json['code'], 'bad_request');
        }
      });
    }

    for (final c in cases('links')) {
      test('the host of a link: ${c['name']}', () {
        // [L-5.9-44] [L-5.9-45]
        expect(linkHost(c['url']), c['host']);
        final link = [
          <String, Object?>{'kind': 'link', 'url': c['url']},
        ];
        if (c['host'] == null) {
          expect(() => readActions(link, ['link']), throwsFormatException);
        } else {
          expect(readActions(link, ['link']), link);
        }
      });
    }

    for (final c in cases('shown')) {
      test('what is shown: ${c['name']}', () {
        // [L-5.9-28] [L-5.9-29] [L-5.9-30] [L-5.9-32] [L-5.9-42] [L-5.9-50]
        final client = map(c['client']);
        final got = shown(
          Message.fromJson(map(c['message'])),
          Abilities(
            actions: {...(client['actions']! as List<Object?>).cast()},
            screens: {...(client['screens']! as List<Object?>).cast()},
            most: client['most']! as String,
            opening: client['opening']! as bool,
            playing: client['playing']! as bool,
          ),
        );
        expect({
          'level': got.level,
          'badge': got.badge,
          'display': got.display,
          'text': got.rich ? 'rich' : 'body',
          'actions': got.actions,
          'stop': got.stop,
        }, c['shown']);
      });
    }

    for (final c in cases('images')) {
      test('the image of a message: ${c['name']}', () {
        // [L-5.9-36] [L-5.9-38]
        final data = pictures[c['name']]!;
        final image = MessageImage.fromJson({'url': '/x', ...map(c['image'])});
        expect(messageImageProblem(image, data)?.name, c['problem']);
        if (c['problem'] == null) {
          expect(readImage(data), (image.type, image.width, image.height));
        } else if (c['problem'] == 'animated') {
          expect(() => readImage(data), throwsFormatException);
        }
      });
    }
  });

  test('a client never fails on a part it cannot read', () {
    // [L-5.9-28] [L-5.9-35]
    final odd = <Json>[
      {'kind': 'paragraph'},
      {
        'kind': 'paragraph',
        'runs': [3],
      },
      {
        'kind': 'paragraph',
        'runs': [
          {'text': 3},
        ],
      },
      {'kind': 'list', 'items': 3},
      {
        'kind': 'list',
        'items': ['x'],
      },
    ];
    for (final block in odd) {
      expect(plainRich(blocksOf([block])), isNull, reason: '$block');
    }
    final message = Message.fromJson({
      'id': 'm_1',
      'from': 'server',
      'created': soon,
      'body': 'Hello',
      'rich': [odd[0]],
      'actions': [
        {'kind': 'link'},
        {'kind': 'link', 'url': 3},
        {
          'kind': 'open_screen',
          'screen': ['updates'],
        },
      ],
    });
    final got = shown(
      message,
      Abilities(
        actions: messageActionKinds.toSet(),
        screens: messageScreens.toSet(),
        most: 'unknown',
      ),
    );
    expect((got.rich, got.level, got.display), (false, 'info', 'brief'));
    expect(got.actions, isEmpty);
  });

  test('an image is read whole, whatever its bytes', () {
    // [L-5.9-36]
    final jpeg = pictures['A JPEG']!;
    for (final whole in [picture, jpeg]) {
      for (var n = 0; n < whole.length; n++) {
        expect(
          () => readImage(Uint8List.sublistView(whole, 0, n)),
          throwsFormatException,
          reason: '$n bytes',
        );
      }
    }
    // Another width, the CRC of its header no longer its own
    final changed = Uint8List.fromList(picture)..[19] ^= 0xff;
    expect(() => readImage(changed), throwsFormatException);
    for (final name in ['Wider than 1280 pixels', 'Higher than 720 pixels']) {
      expect(() => readImage(pictures[name]!), throwsFormatException);
    }
    expect(() => readImage(utf8.encode('GIF89a')), throwsFormatException);
  });

  group('the server', () {
    Future<Json> page(Shelf s, [String who = 'lea']) async =>
        (await s.call(who, 'GET', '/messages')).json;
    Future<Raw> put(Shelf s, List<int> data, {String? as, String who = 'ada'}) {
      final sha = as ?? sha256Hex(data);
      const type = {'Content-Type': 'image/png'};
      return s.call(
        who,
        'PUT',
        '/admin/messages/images/$sha',
        null,
        type,
        data,
      );
    }

    List<Json> itemsOf(Json page) => [
      for (final i in page['items']! as List<Object?>) map(i),
    ];
    List<Json> actionsOf(Json message) => [
      for (final a in message['actions']! as List<Object?>) map(a),
    ];

    test('takes and gives what it announces', () async {
      // [L-5.9-24]
      final s = await Shelf.start();
      final limits = map((await s.call('lea', 'GET', '')).json['limits']);
      expect(limits['message_levels'], ['quiet', 'info', 'important']);
      expect(limits['message_displays'], ['list', 'brief', 'banner', 'poster']);
      expect(limits['message_actions'], hasLength(6));
      expect(limits['message_rich'], 32);
      expect(limits['message_image'], 512 << 10);
      expect(limits['message_views'], isTrue);
      expect((await put(s, picture)).status, 204);
      final parts = {
        'display': 'poster',
        'rich': blocks,
        'image': {'sha256': png},
        'actions': [open, yesNo],
      };
      final made = await s.answer(plain, {
        'user': 'lea',
        'level': 'important',
        'expires': soon,
        ...parts,
      });
      expect(made.status, 201, reason: made.text);
      final mine = itemsOf(await page(s)).single;
      expect(mine['rich'], blocks);
      expect(mine['display'], 'poster');
      expect(mine['level'], 'important');
      expect(mine['image'], {
        'url': '$api/messages/images/$png',
        'sha256': png,
        'type': 'image/png',
        'width': 128,
        'height': 72,
        'size': picture.length,
      });
      expect(actionsOf(mine), [
        {...open, 'name': 'Lumen Drift'},
        yesNo,
      ]);
      // Nothing beyond a text is an account's to write: ignored
      final own = (await s.write('Hello', {'level': 'quiet', ...parts})).json;
      for (final no in ['level', ...parts.keys]) {
        expect(own.containsKey(no), isFalse, reason: no);
      }
    });

    test('refuses a part that is not one, and writes nothing', () async {
      // [L-5.9-26] [L-5.9-33] [L-5.9-45] [L-5.9-46] [L-5.9-49]
      final s = await Shelf.start();
      List<Json> heading(Json run) => [
        {
          'kind': 'heading',
          'runs': [run],
        },
      ];
      Json one(Json action) => {
        'actions': [action],
      };
      const yes = {'id': 'yes', 'label': 'x'};
      for (final bad in <Json>[
        {'display': 'popup'},
        {
          'display': ['list'],
        },
        {'display': 'banner'},
        {'display': 'poster'},
        {'level': 'quiet', 'display': 'brief'},
        {'level': 'quiet', 'display': 'banner', 'expires': soon},
        {
          'level': ['quiet'],
        },
        {'rich': 'Hello'},
        {
          'rich': heading({'text': 'Hello', 'bold': 1}),
        },
        {
          'rich': heading({'text': 'Hello', 'bold': null}),
        },
        {
          'rich': heading({'text': 'He\tllo'}),
        },
        {
          'rich': heading({'text': 'Another'}),
        },
        {
          'image': {'sha256': '0' * 64},
        },
        {
          'image': {'sha256': 'zz'},
        },
        {'image': png},
        {'actions': <Json>[]},
        {
          'actions': [open, open, open, open],
        },
        {
          'actions': [yesNo, yesNo],
        },
        one({'kind': 'run', 'command': 'reboot'}),
        one({...open, 'title_id': 'zz'}),
        one({...open, 'platform': 'No Platform'}),
        one({...open, 'kind': 'get_title', 'app_id': 'zz'}),
        one({
          'kind': 'open_homebrew',
          'platform': 'switch',
          'homebrew': '../x',
        }),
        one({'kind': 'open_screen', 'screen': 'store'}),
        one({'kind': 'link', 'url': 'https://example.org/', 'label': 'é' * 41}),
        one({'kind': 'link', 'url': 'https://example.org/', 'label': 'a\nb'}),
        one({
          'kind': 'answer',
          'choices': [yes],
        }),
        one({
          'kind': 'answer',
          'choices': [yes, yes],
        }),
        one({
          'kind': 'answer',
          'choices': [
            yes,
            {'id': 'No', 'label': 'y'},
          ],
        }),
        {'targeted': true},
        {'targets': <Object?>[]},
        {'targeted': null},
      ]) {
        final r = await s.answer('Hello', {'user': 'lea', ...bad});
        expect(r.status, 400, reason: '$bad');
        expect(r.json['code'], 'bad_request');
      }
      expect((await page(s))['total'], 0);
    });

    test('takes each kind of button, without what it does not know', () async {
      final s = await Shelf.start();
      final buttons = <Json>[
        {...open, 'kind': 'get_title', 'app_id': game},
        {
          'kind': 'open_homebrew',
          'platform': 'switch',
          'homebrew': 'org.example.lumenpad',
        },
        {'kind': 'link', 'url': 'https://example.org/', 'label': 'More'},
      ];
      final made = await s.answer('Hello', {
        'user': 'lea',
        'actions': [
          for (final b in buttons) {...b, 'unknown': 1},
        ],
      });
      expect(made.status, 201, reason: made.text);
      final got = actionsOf(itemsOf(await page(s)).single);
      expect(got[1]['name'], 'Lumen Pad');
      expect([for (final a in got) a..remove('name')], buttons);
    });

    test('leaves out a part turned off', () async {
      // [L-5.9-24] [L-5.9-25]
      final s = await Shelf.start();
      final image = await s.server.keepMessageImage(picture);
      final whole = await s.server.writeMessage(
        plain,
        user: 'lea',
        display: 'brief',
        rich: blocksOf(blocks),
        image: image,
        actions: [MessageAction.fromJson(yesNo), MessageAction.fromJson(open)],
      );
      await s.server.writeMessage('Later', user: 'lea', level: 'quiet');
      await s.server.setMessageParts(
        const MessageParts(
          rich: 1,
          actions: ['open_title'],
          image: 0,
          displays: ['list'],
          views: false,
        ),
      );
      var got = itemsOf(await page(s));
      expect(got[0]['level'], 'quiet');
      expect([for (final a in actionsOf(got[1])) a['kind']], ['open_title']);
      for (final no in ['display', 'rich', 'image']) {
        expect(got[1].containsKey(no), isFalse, reason: no);
      }
      final answered = await s.call(
        'lea',
        'PUT',
        '/messages/${whole.id}/answer',
        {'schema': 1, 'choice': 'yes'},
      );
      expect(answered.json['code'], 'bad_request');

      await s.server.setMessageParts(const MessageParts.none());
      final now = await page(s);
      expect(now.containsKey('unread_quiet'), isFalse);
      got = itemsOf(now);
      expect(got[0]['level'], 'info');
      expect(got[1].containsKey('actions'), isFalse);
      final limits = map((await s.call('lea', 'GET', '')).json['limits']);
      for (final no in [
        'message_levels',
        'message_displays',
        'message_actions',
        'message_rich',
        'message_image',
        'message_views',
      ]) {
        expect(limits.containsKey(no), isFalse, reason: no);
      }
      final path = '/messages/images/$image';
      expect((await s.call('lea', 'GET', path)).status, 404);
      expect((await put(s, picture)).status, 404);
      for (final part in <Json>[
        {'level': 'quiet'},
        {'display': 'list'},
        {'rich': blocks},
        {
          'image': {'sha256': image},
        },
        {
          'actions': [open],
        },
      ]) {
        final r = await s.answer(plain, {'user': 'lea', ...part});
        expect(r.json['code'], 'bad_request', reason: '$part');
      }
      final account = (await s.call('lea', 'GET', '/account')).json;
      expect(account.containsKey('views'), isFalse);
      expect(map(account['totals']).containsKey('unread_quiet'), isFalse);
      await expectLater(
        s.server.keepMessageImage(picture),
        throwsA(isA<ServerProblem>()),
      );
      final library = await demoLibrary();
      for (final bad in const [
        MessageParts(rich: 65),
        MessageParts(rich: -1),
        MessageParts(image: 1),
        MessageParts(displays: ['popup']),
        MessageParts(actions: ['link', 'link']),
      ]) {
        expect(() => s.server.setMessageParts(bad), refused);
        expect(
          () => LanternServer(
            library,
            ServerOptions(uid: demoUid, name: 'n', messageParts: bad),
          ),
          refused,
        );
      }
    });

    test('offers a text alone unless it is told otherwise', () async {
      final store = MemoryMessages();
      store.shareViews('lea', share: true);
      final options = ServerOptions(
        uid: demoUid,
        name: 'n',
        auth: ServerAuth(MemoryAccounts(), MemoryTokens()),
        messages: store,
      );
      final server = LanternServer(await demoLibrary(), options);
      expect(server.messageParts.levels, ['info', 'important']);
      expect(server.messageParts.views, isFalse);
      // [L-5.9-58]: what was kept by a server that took views goes at once
      await server.messageCounts('lea');
      expect(store.sharesViews('lea'), isFalse);
    });

    test('keeps one of a message sent again with its parts', () async {
      // [L-5.9-9] [L-5.9-10]
      final s = await Shelf.start();
      final again = {'user': 'lea', 'client_id': s.cid()};
      Future<Raw> send(List<Json>? actions) =>
          s.answer('Hello', {...again, 'actions': ?actions});
      final made = await send([yesNo]);
      final same = await send([
        {...yesNo, 'unknown': 1},
      ]);
      expect((same.status, same.json['id']), (200, made.json['id']));
      expect((await send([open])).json['code'], 'conflict');
      expect((await send(null)).json['code'], 'conflict');
    });

    test('counts the quiet ones apart', () async {
      // [L-5.9-31]
      final s = await Shelf.start();
      await s.answer('Loud', {'user': 'lea'});
      await s.answer('Quiet', {'user': 'lea', 'level': 'quiet'});
      final account = (await s.call('lea', 'GET', '/account')).json;
      for (final counts in [await page(s), map(account['totals'])]) {
        expect((counts['unread'], counts['unread_quiet']), (2, 1));
      }
      expect(await s.server.messageCounts('lea'), (seen: 2, unread: 2));
    });

    test('a rating cap hides the buttons of a game', () async {
      // [L-5.9-20]: of one in the library or not alike; the text stays
      final s = await Shelf.start();
      s.pair('lea', 'child', cap: const RatingCap(age: 3, unrated: 'hide'));
      await s.answer('Hello', {
        'user': 'lea',
        'actions': [
          open,
          {'kind': 'get_title', 'platform': 'switch', 'title_id': absent},
          {'kind': 'open_screen', 'screen': 'updates'},
        ],
      });
      await s.answer('Alone', {
        'user': 'lea',
        'actions': [open],
      });
      final [alone, several] = itemsOf(await page(s, 'child'));
      expect([for (final a in actionsOf(several)) a['kind']], ['open_screen']);
      expect(alone.containsKey('actions'), isFalse);
      expect(alone['body'], 'Alone');
      expect(actionsOf(itemsOf(await page(s))[1]), hasLength(3));
    });

    test('an image is for who sees a message with it', () async {
      // [L-5.9-36] [L-5.9-37] [L-5.9-39]
      final s = await Shelf.start();
      final path = '/messages/images/$png';
      Future<Raw> get(String who, [Map<String, String> headers = const {}]) =>
          s.call(who, 'GET', path, null, headers);
      expect((await put(s, picture, who: 'lea')).json['code'], 'forbidden');
      expect((await put(s, picture, as: '0' * 64)).status, 400);
      expect((await put(s, picture, as: 'zz')).status, 404);
      for (final name in ['An animated PNG', 'Cut short']) {
        expect((await put(s, pictures[name]!)).status, 400, reason: name);
      }
      final large = await put(s, [...picture, ...Uint8List(512 << 10)]);
      expect((large.status, large.json['code']), (413, 'too_large'));
      expect((await put(s, picture)).status, 204);
      expect((await get('ada')).status, 200);
      expect((await get('lea')).status, 404);
      final said = (await s.answer('Hello', {
        'user': 'lea',
        'image': {'sha256': png},
      })).json['id'];
      await s.call('lea', 'PATCH', '/account', {'schema': 1, 'views': true});
      final got = await get('lea');
      expect(got.status, 200);
      expect(got.body, picture);
      expect(got.headers['content-type'], 'image/png');
      expect(
        got.headers['cache-control'],
        'private, max-age=31536000, immutable',
      );
      final known = await get('lea', {'If-None-Match': got.headers['etag']!});
      expect(known.status, 304);
      final head = await s.call('lea', 'HEAD', path);
      expect(head.headers['content-length'], '${picture.length}');
      expect((await get('noa')).status, 404, reason: 'not of its view');
      s.pair('noa', 'phone', scopes: const ['library']);
      expect((await get('phone')).json['code'], 'forbidden');
      expect((await raw(s.running, 'GET', '$api$path')).status, 401);
      final whom = await s.call(
        'ada',
        'GET',
        '/admin/messages/$said/recipients',
      );
      expect(items(whom), [
        {'user': 'lea', 'views': true},
      ], reason: 'reading an image is no view');
      await s.call('lea', 'DELETE', '/messages/$said');
      expect((await get('lea')).status, 404);
      expect((await get('ada')).status, 200);
      await s.server.deleteAccount('lea');
      expect((await get('ada')).status, 404, reason: 'gone with its message');
    });

    test('an image no message names goes in a day', () async {
      // [L-5.9-36]
      final store = MemoryMessages();
      final s = await Shelf.start(messages: store);
      await put(s, picture);
      s.now += 86400;
      await s.write();
      expect(store.image(png), isNotNull);
      s.now += 60;
      await s.write();
      expect(store.image(png), isNull);
    });

    test('keeps the last answer of an account', () async {
      // [L-5.9-46]
      final s = await Shelf.start(events: const EventOptions());
      s.pair('lea', 'phone');
      final said = (await s.answer('Does it work?', {
        'everyone': true,
        'actions': [yesNo],
      })).json['id']!;
      final other = (await s.answer('Hello', {'user': 'lea'})).json['id']!;
      Future<Raw> choose(String who, Object? choice, [Object? id]) => s.call(
        who,
        'PUT',
        '/messages/${id ?? said}/answer',
        {'schema': 1, 'choice': choice},
      );
      expect((await choose('lea', 'yes')).status, 204);
      expect((await choose('phone', 'no')).status, 204);
      for (final who in ['lea', 'phone']) {
        final asked = itemsOf(await page(s, who))[1];
        expect(actionsOf(asked).single['chosen'], 'no');
      }
      final noa = actionsOf(itemsOf(await page(s, 'noa')).single).single;
      expect(noa.containsKey('chosen'), isFalse);
      expect((await choose('lea', 'maybe')).json['code'], 'bad_request');
      expect((await choose('lea', 3)).json['code'], 'bad_request');
      expect((await choose('lea', 'yes', other)).json['code'], 'bad_request');
      expect((await choose('noa', 'yes', other)).json['code'], 'not_found');
      final listed = items(await s.call('ada', 'GET', '/admin/messages'));
      expect(actionsOf(listed[1]).single.containsKey('chosen'), isFalse);
      final whom = await s.call(
        'ada',
        'GET',
        '/admin/messages/$said/recipients',
      );
      final answers = {for (final r in items(whom)) r['user']: r['answer']};
      expect(map(answers['lea'])['choice'], 'no');
      expect(map(answers['lea'])['time'], endsWith(':00Z'));
      expect(answers['noa'], isNull);
    });

    test('what was seen is for who agrees', () async {
      // [L-5.9-53] [L-5.9-57] [L-5.9-58] [L-5.9-59]
      final s = await Shelf.start();
      final said =
          '${(await s.answer('Hello', {'everyone': true})).json['id']}';
      final mine = '${(await s.write()).json['id']}';
      Future<int> seen(List<String> ids, [Json more = const {}]) async =>
          (await s.call('lea', 'POST', '/messages/read', {
            'schema': 1,
            'seen': ids,
            ...more,
          })).status;
      Future<Raw> share(Object? views) =>
          s.call('lea', 'PATCH', '/account', {'schema': 1, 'views': views});
      Future<Json> lea() async {
        final r = await s.call(
          'ada',
          'GET',
          '/admin/messages/$said/recipients',
        );
        return items(r).firstWhere((r) => r['user'] == 'lea');
      }

      expect((await s.call('lea', 'GET', '/account')).json['views'], isFalse);
      expect(await seen([said]), 204);
      expect(await lea(), {'user': 'lea', 'views': false});
      final agreed = await share(true);
      expect((agreed.status, agreed.json['views']), (200, true));
      expect(await lea(), {
        'user': 'lea',
        'views': true,
      }, reason: 'nothing of before');
      expect(await seen([said, mine, 'm_gone']), 204);
      expect((await lea())['seen'], endsWith(':00Z'));
      expect((await page(s))['unread'], 1, reason: 'seen is not read');
      expect(await seen([]), 400);
      expect(await seen(List.filled(101, 'm')), 400);
      expect(await seen([said], {'up_to': 'm_gone'}), 404);
      expect(await seen([said], {'up_to': said}), 204);
      expect((await page(s))['unread'], 0);
      final none = await s.call('lea', 'POST', '/messages/read', {'schema': 1});
      expect(none.status, 400);
      for (final bad in ['yes', null]) {
        expect((await share(bad)).json['code'], 'bad_request');
      }
      await share(false);
      await share(true);
      expect((await lea()).containsKey('seen'), isFalse);
      await seen([said]);
      await s.server.setMessageParts(const MessageParts(views: false));
      expect(await lea(), {'user': 'lea'});
      expect((await share(true)).json['code'], 'forbidden');
      expect((await share(false)).status, 200);
      await s.server.setMessageParts(const MessageParts());
      expect(await lea(), {'user': 'lea', 'views': false});
    });

    test('says whom a message went to', () async {
      // [L-5.9-59]: who removed it as any other, nobody who is gone, and no
      // message of an account
      final s = await Shelf.start();
      final said = (await s.answer('Hello', {'everyone': true})).json['id'];
      await s.call('lea', 'DELETE', '/messages/$said');
      await s.server.deleteAccount('noa');
      final path = '/admin/messages/$said/recipients';
      final first = await s.call('ada', 'GET', '$path?page_size=1');
      final rest = await s.call(
        'ada',
        'GET',
        '$path?cursor=${first.json['next']}',
      );
      final users = [
        for (final r in [...items(first), ...items(rest)]) r['user'],
      ];
      expect(users, ['ada', 'lea', 'mila']);
      expect(first.json['total'], 3);
      final mine = (await s.write()).json['id'];
      final own = await s.call(
        'ada',
        'GET',
        '/admin/messages/$mine/recipients',
      );
      expect(own.json['code'], 'not_found');
      expect((await s.call('lea', 'GET', path)).json['code'], 'forbidden');
    });
  });

  group('the client', () {
    test('writes, shows, answers and says what was seen', () async {
      // [L-5.9-56]
      final s = await Shelf.start();
      const scopes = [...all, 'admin'];
      s.running.accounts.insert(const AccountInfo('boss', scopes));
      s.pair('boss', 'boss', scopes: scopes);
      final c = clientOf(s.running)..setToken('tok_boss');
      final image = await c.keepMessageImage(picture);
      expect(image, png);
      final made = await c.sendAdminMessage(
        plainRich(blocksOf(blocks))!,
        clientId: c.newClientId(),
        everyone: true,
        display: 'banner',
        expires: soon,
        rich: blocksOf(blocks),
        image: image,
        actions: [MessageAction.fromJson(yesNo)],
      );
      Future<Message> mine() async => (await c.messages()).items.first;
      final shownOne = await mine();
      expect(shownOne.id, made.id);
      expect(await c.messageImage(shownOne.image!), picture);
      await c.answerMessage(made.id, 'yes');
      expect((await mine()).actions!.single.extra['chosen'], 'yes');
      expect(await c.saySeen([made.id]), isFalse);
      expect((await c.shareViews(true)).views, isTrue);
      expect(await c.saySeen([made.id, made.id]), isTrue);
      final whom = {
        for (final r in await c.allAdminMessageRecipients(
          made.id,
          const AdminList(pageSize: 1),
        ))
          r.user: r,
      };
      expect(whom['boss']!.seen, isNotNull);
      expect(whom['boss']!.answer!.choice, 'yes');
      expect(whom['noa']!.views, isFalse);
      expect((await c.adminMessageRecipients(made.id)).total, whom.length);
      expect((await c.shareViews(false)).views, isFalse);
      for (final bad in ['', 'm' * 129]) {
        await expectLater(c.answerMessage(bad, 'yes'), refused);
        await expectLater(c.adminMessageRecipients(bad), refused);
      }
    });

    (Client, Scripted) admin([Json limits = const {}]) {
      final server = Scripted(
        (_, _) => document(
          hello({
            'limits': {'page_size': 100, 'message_size': 2048, ...limits},
          }),
        ),
      );
      final c = Client(shelf, server, scripted.options())
        ..setToken('et_secret');
      return (c, server);
    }

    test('sends only what the server announces', () async {
      // [L-5.9-27]: an older server would drop it in silence
      const link = MessageAction(
        kind: 'link',
        extra: {'url': 'https://games.example.org/'},
      );
      const block = MessageBlock(
        kind: 'paragraph',
        extra: {
          'runs': [
            {'text': 'Hello'},
          ],
        },
      );
      Future<void> refuses(
        Client c, {
        String body = 'Hello',
        String? level,
        String? display,
        String? expires,
        List<MessageBlock>? rich,
        String? image,
        List<MessageAction>? actions,
      }) => expectLater(
        c.sendAdminMessage(
          body,
          clientId: c.newClientId(),
          user: 'lea',
          level: level,
          display: display,
          expires: expires,
          rich: rich,
          image: image,
          actions: actions,
        ),
        refused,
      );
      final (old, first) = admin();
      await refuses(old, level: 'quiet');
      await refuses(old, display: 'brief');
      await refuses(old, rich: [block]);
      await refuses(old, image: png);
      await refuses(old, actions: [link]);
      await expectLater(old.keepMessageImage(picture), refused);

      final (some, second) = admin({
        'message_rich': 1,
        'message_image': 65536,
        'message_displays': ['list', 'banner'],
        'message_actions': ['answer'],
      });
      await refuses(some, rich: [block, block]);
      await refuses(some, rich: []);
      await refuses(some, body: 'Hello!', rich: [block]);
      await refuses(some, display: 'banner');
      await refuses(some, display: 'poster', expires: soon);
      await refuses(some, actions: [link]);
      for (final data in [
        Uint8List.fromList([...picture, ...Uint8List(65536)]),
        utf8.encode('GIF89a'),
      ]) {
        await expectLater(some.keepMessageImage(data), refused);
      }
      // The handshake, and nothing else
      for (final r in [...first.sent, ...second.sent]) {
        expect(r.method, 'GET');
      }
    });

    test('says a hundred seen at once', () async {
      final server = Scripted((request, _) {
        if (request.url.endsWith('/account')) {
          return document({
            'schema': 1,
            'name': 'lea',
            'state': 'active',
            'device': {
              'id': 'd_1',
              'device': 'Console',
              'scopes': <String>[],
              'bound': true,
              'created': soon,
            },
            'views': true,
            'totals': <String, Object?>{},
          });
        }
        return request.method == 'POST'
            ? Response.bytes(204, Headers(), const <int>[])
            : document(hello());
      });
      final c = Client(shelf, server, scripted.options())
        ..setToken('et_secret');
      expect(await c.saySeen([]), isTrue);
      expect(server.sent, isEmpty);
      expect(await c.saySeen([for (var n = 0; n < 150; n++) 'm_$n']), isTrue);
      final sent = [
        for (final r in server.sent)
          if (r.method == 'POST') map(jsonDecode(utf8.decode(r.body))),
      ];
      expect([for (final d in sent) (d['seen']! as List).length], [100, 50]);
      for (final d in sent) {
        expect(d.keys, unorderedEquals(['schema', 'seen']));
      }
    });

    test('reads an image from its server alone', () async {
      // [L-5.9-38]
      final server = Scripted(
        (request, _) => request.url.endsWith('/.well-known/lantern')
            ? document(hello())
            : Response.bytes(200, Headers(), picture),
      );
      final c = Client(shelf, server, scripted.options())
        ..setToken('et_secret');
      MessageImage at(String url, {int? size, String type = 'image/png'}) =>
          MessageImage(
            url: url,
            sha256: png,
            type: type,
            width: 128,
            height: 72,
            size: size ?? picture.length,
          );
      expect(await c.messageImage(at('$shelf/x')), picture);
      expect(server.sent.last.headers['Authorization'], 'Bearer et_secret');
      expect(server.sent.last.headers['Accept'], 'image/png');
      final before = server.sent.length;
      expect(await c.messageImage(at('https://evil.example.net/x')), isNull);
      expect(await c.messageImage(at('/x', size: 0)), isNull);
      expect(await c.messageImage(at('/x', size: (512 << 10) + 1)), isNull);
      expect(server.sent, hasLength(before));
      expect(await c.messageImage(at('/x', size: 10)), isNull);
      expect(await c.messageImage(at('/x', type: 'image/jpeg')), isNull);
    });
  });
}
