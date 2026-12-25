// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a message of a server may hold beyond its text (SPEC.md § 5.9), for the
/// client that shows it: how much to show, its text in blocks, its image, its
/// buttons. Nothing here draws or opens anything.
///
/// ```dart
/// final seen = shown(
///   message,
///   const Abilities(
///     actions: {'open_title', 'answer', 'link'},
///     screens: {'downloads'},
///   ),
/// );
/// if (seen.display == 'banner') { … }
/// ```
///
/// `body` is always the whole text: a part that is not known, not wanted or not
/// well formed is left out, never the text (L-5.9-28). Show `body`, `author` and
/// every text of `rich` as plain text (L-5.9-21).
library;

import 'dart:math' show min;

import 'generated/models.dart'
    show Message, MessageAction, MessageBlock, MessageImage;
import 'icon.dart' show IconProblem, pictureProblem;

/// The levels of a server's message: `quiet` counts in no badge.
const List<String> messageLevels = ['quiet', 'info', 'important'];

/// The ways a message is shown, from the least to the most.
const List<String> messageDisplays = ['list', 'brief', 'banner', 'poster'];

/// The kinds of a message's buttons.
const List<String> messageActionKinds = [
  'open_title',
  'open_homebrew',
  'get_title',
  'open_screen',
  'answer',
  'link',
];

/// The screens a button `open_screen` opens.
const List<String> messageScreens = [
  'updates',
  'downloads',
  'requests',
  'account',
  'telemetry',
];

/// A message's image, in bytes, at most.
const int messageImageLimit = 512 * 1024;

/// The width and the height of a message's image, in pixels, at least.
const int messageImageSideMin = 64;

/// The width of a message's image, in pixels, at most.
const int messageImageWidthMax = 1280;

/// The height of a message's image, in pixels, at most.
const int messageImageHeightMax = 720;

/// The most ids one request says were seen.
const int seenAtOnce = 100;

/// The address of a link, in bytes, at most.
const int messageLinkLimit = 512;

/// HTTPS, in ASCII, no user or password, a host that is a name or an address
/// (L-5.9-45).
final RegExp _link = RegExp(
  r'^https://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])'
  r'(:[0-9]{1,5})?(?:[/?#][!-\[\]-~]*)?$',
);

/// The host of a link, in lower case and with its port when it has one, to show
/// beside its label before anything opens (L-5.9-44). `null` for an address of
/// another form: show no button for it (L-5.9-45).
String? linkHost(Object? url) {
  if (url is! String || url.length > messageLinkLimit) {
    return null;
  }
  final found = _link.firstMatch(url);
  final host = found?.group(1);
  return host == null ? null : '${host.toLowerCase()}${found?.group(2) ?? ''}';
}

/// The texts of a block's runs, one after another; `null` when they are not
/// runs.
String? _runs(Object? holder) {
  final runs = holder is Map ? holder['runs'] : null;
  if (runs is! List) {
    return null;
  }
  final out = StringBuffer();
  for (final run in runs) {
    final text = run is Map ? run['text'] : null;
    if (text is! String) {
      return null;
    }
    out.write(text);
  }
  return out.toString();
}

/// The plain text of a message's blocks (L-5.9-34): what an administrator's app
/// writes as `body`. `null` when a block is of a kind that is not known, or not
/// well formed: show `body` in place of them all (L-5.9-35).
String? plainRich(List<MessageBlock> rich) {
  final out = <String>[];
  for (final block in rich) {
    final items = block.extra['items'];
    switch (block.kind) {
      case 'heading' || 'paragraph':
        final text = _runs(block.extra);
        if (text == null) {
          return null;
        }
        out.add(text);
      case 'list' when items is List:
        final lines = <String>[];
        for (final item in items) {
          final text = _runs(item);
          if (text == null) {
            return null;
          }
          lines.add('- $text');
        }
        out.add(lines.join('\n'));
      default:
        return null;
    }
  }
  return out.join('\n\n');
}

/// Whether a message's image may be [width] by [height] pixels.
bool messageImageSides(int width, int height) =>
    width >= messageImageSideMin &&
    width <= messageImageWidthMax &&
    height >= messageImageSideMin &&
    height <= messageImageHeightMax;

/// The first thing wrong with the bytes [data] of a message's image, before
/// anything decodes them (L-5.9-38); `null` when a client may show it. With a
/// problem it shows the message without it, and no error.
/// `Client.messageImage` reads and checks it.
IconProblem? messageImageProblem(MessageImage image, List<int> data) {
  final (problem, shape) = pictureProblem(
    data,
    size: image.size,
    sha256: image.sha256,
    type: image.type,
    limit: messageImageLimit,
  );
  if (shape == null) {
    return problem;
  }
  return shape.width == image.width &&
          shape.height == image.height &&
          messageImageSides(shape.width, shape.height)
      ? null
      : IconProblem.dimensions;
}

/// What an app can do with a message, now.
final class Abilities {
  /// The kinds of buttons it has, without `get_title` when it downloads nothing.
  final Set<String> actions;

  /// The screens it has, for this device and this user.
  final Set<String> screens;

  /// The most its user lets this server show, `banner` until they allow a
  /// poster for it (L-5.9-30).
  final String most;

  /// Whether the app is opening, the only moment for a poster.
  final bool opening;

  /// Whether a game runs: nothing is shown over it (L-5.9-32).
  final bool playing;

  /// What an app can do: no button unless it says which it has.
  const Abilities({
    this.actions = const {},
    this.screens = const {},
    this.most = 'banner',
    this.opening = false,
    this.playing = false,
  });
}

/// What to show of a message, as [shown] gives it.
final class Shown {
  /// Its level, `info` for one that is not known.
  final String level;

  /// Whether it counts among the unread ones.
  final bool badge;

  /// How it is shown, at most: one of [messageDisplays].
  final String display;

  /// Whether to show its blocks; its `body` otherwise.
  final bool rich;

  /// The places in `message.actions` of the buttons to show.
  final List<int> actions;

  /// Whether to say that telemetry chose it, and lead to stopping that
  /// (L-5.9-50).
  final bool stop;

  /// What to show of a message.
  const Shown({
    required this.level,
    required this.badge,
    required this.display,
    required this.rich,
    required this.actions,
    required this.stop,
  });
}

/// What an app shows of a message of the server: never more than the message
/// asks, nor than its user allows (L-5.9-29).
Shown shown(Message message, Abilities abilities) {
  final said = message.level;
  final level = said != null && messageLevels.contains(said) ? said : 'info';
  final unread = message.read != true;
  final brief = messageDisplays.indexOf('brief');
  final banner = messageDisplays.indexOf('banner');
  var rank = 0;
  if (level != 'quiet' && unread && !abilities.playing) {
    final asked = messageDisplays.indexOf(message.display ?? '');
    final most = messageDisplays.indexOf(abilities.most);
    rank = min(asked < 0 ? brief : asked, most < 0 ? banner : most);
  }
  if (rank > banner && !abilities.opening) {
    rank = banner;
  }
  if (rank > brief && message.expires == null) {
    rank = brief;
  }
  final rich = message.rich;
  final actions = message.actions ?? const <MessageAction>[];
  return Shown(
    level: level,
    badge: unread && level != 'quiet',
    display: messageDisplays[rank],
    rich: rich != null && plainRich(rich) != null,
    actions: [
      for (final (at, action) in actions.indexed)
        if (_usable(action, abilities)) at,
    ],
    stop: message.targeted == true,
  );
}

/// Whether to show a button (L-5.9-42, L-5.9-45).
bool _usable(MessageAction action, Abilities abilities) {
  if (!messageActionKinds.contains(action.kind) ||
      !abilities.actions.contains(action.kind)) {
    return false;
  }
  if (action.kind == 'open_screen') {
    final screen = action.extra['screen'];
    return screen is String &&
        messageScreens.contains(screen) &&
        abilities.screens.contains(screen);
  }
  return action.kind != 'link' || linkHost(action.extra['url']) != null;
}
