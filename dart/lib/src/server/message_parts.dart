// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What an administrator's message may hold beyond a text (SPEC.md § 5.9), on
/// the server's side: what the server's owner offers of it, and its readers.
///
/// Each reader gives back what the text defines, without the rest, or throws a
/// [FormatException] with why: a part is refused, never dropped in silence
/// (L-5.9-26).
library;

import 'dart:convert' show utf8;
import 'dart:typed_data';

import '../generated/models.dart' show MessageBlock;
import '../messages.dart';
import '../profiles.dart' show appIdOk, titleIdOk;
import '../vocabulary.dart' show isHomebrewId, isLowerSha256, isPlatform;

/// What a server takes in its administrators' messages beyond a text, each part
/// of which its owner may turn off (L-5.9-24): what `limits` announces. All of
/// it by default; [MessageParts.none] is a text alone.
final class MessageParts {
  /// Whether it takes the level `quiet` (`limits.message_levels`).
  final bool quiet;

  /// The ways to be shown (`limits.message_displays`), among
  /// [messageDisplays].
  final List<String> displays;

  /// The most blocks of a text in blocks (`limits.message_rich`), 1 to 64, or
  /// 0 for none.
  final int rich;

  /// The most bytes of an image (`limits.message_image`), 65536 to 524288, or 0
  /// for none.
  final int image;

  /// The kinds of buttons (`limits.message_actions`), among
  /// [messageActionKinds].
  final List<String> actions;

  /// Whether the accounts that agree may say which messages they saw
  /// (`limits.message_views`).
  final bool views;

  /// Everything, but for what is said otherwise.
  const MessageParts({
    this.quiet = true,
    this.displays = messageDisplays,
    this.rich = 32,
    this.image = messageImageLimit,
    this.actions = messageActionKinds,
    this.views = true,
  });

  /// A text alone, with the levels `info` and `important`.
  const MessageParts.none()
    : this(
        quiet: false,
        displays: const [],
        rich: 0,
        image: 0,
        actions: const [],
        views: false,
      );

  /// The levels a message may have.
  List<String> get levels => [
    for (final level in messageLevels)
      if (quiet || level != 'quiet') level,
  ];

  /// What is wrong with them: the field, and why; `null` when nothing is.
  (String, String)? get problem {
    for (final (name, values, known) in [
      ('displays', displays, messageDisplays),
      ('actions', actions, messageActionKinds),
    ]) {
      if (values.toSet().length != values.length ||
          !values.every(known.contains)) {
        return ('message_parts.$name', 'among ${known.join(', ')}, each once');
      }
    }
    if (rich < 0 || rich > 64) {
      return ('message_parts.rich', '1 to 64 blocks, or 0 (SPEC.md § 5.9)');
    }
    if (image != 0 && (image < 65536 || image > messageImageLimit)) {
      return (
        'message_parts.image',
        '65536 to $messageImageLimit bytes, or 0 (SPEC.md § 5.9)',
      );
    }
    return null;
  }
}

/// The parts of a message, as a server keeps them.
typedef ReadParts = ({
  String? display,
  List<Map<String, Object?>>? rich,
  String? image,
  List<Map<String, Object?>>? actions,
});

const int _buttons = 3;
const int _runsMax = 64;
const int _itemsMax = 32;
const int _labelBytes = 80;
final RegExp _choice = RegExp(r'^[a-z0-9_-]{1,32}$');

/// Whether [text] has no control character, but for line feeds with [lines].
bool _clean(String text, {bool lines = false}) => !text.runes.any(
  (c) => (c < 0x20 && !(lines && c == 0x0a)) || (c >= 0x7f && c < 0xa0),
);

List<Map<String, Object?>> _objects(
  Object? value,
  String what,
  int least,
  int most,
) {
  if (value is! List || value.length < least || value.length > most) {
    throw FormatException('$what is a list of $least to $most.');
  }
  return [
    for (final item in value)
      item is Map<String, Object?>
          ? item
          : throw FormatException('$what is a list of objects.'),
  ];
}

List<Map<String, Object?>> _readRuns(
  Map<String, Object?> holder, {
  bool lines = false,
}) {
  final out = <Map<String, Object?>>[];
  final whole = StringBuffer();
  for (final run in _objects(holder['runs'], 'runs', 1, _runsMax)) {
    final text = run['text'];
    final bold = run.containsKey('bold') ? run['bold'] : false;
    if (text is! String || text.isEmpty || !_clean(text, lines: lines)) {
      throw const FormatException(
        'A run has a text, not empty, without control characters; a line feed '
        'is for a paragraph.',
      );
    }
    if (bold is! bool) {
      throw const FormatException('bold is true or false.');
    }
    out.add({'text': text, if (bold) 'bold': true});
    whole.write(text);
  }
  if (whole.toString().trim().isEmpty) {
    throw const FormatException('The runs are blank together.');
  }
  return out;
}

/// The blocks of `rich`, [blocks] at most, whose plain text is [body]
/// (L-5.9-34).
List<Map<String, Object?>> readRich(Object? value, int blocks, String body) {
  final out = <Map<String, Object?>>[];
  for (final block in _objects(value, 'rich', 1, blocks)) {
    final kind = block['kind'];
    out.add(switch (kind) {
      'heading' || 'paragraph' => {
        'kind': kind,
        'runs': _readRuns(block, lines: kind == 'paragraph'),
      },
      'list' => {
        'kind': kind,
        'items': [
          for (final item in _objects(block['items'], 'items', 1, _itemsMax))
            <String, Object?>{'runs': _readRuns(item)},
        ],
      },
      _ => throw const FormatException(
        'A block is a heading, a paragraph or a list.',
      ),
    });
  }
  if (plainRich([for (final b in out) MessageBlock.fromJson(b)]) != body) {
    throw const FormatException('The plain text of rich is not body.');
  }
  return out;
}

String _readLabel(Object? value) {
  if (value is! String ||
      !_clean(value) ||
      value.trim().isEmpty ||
      utf8.encode(value).length > _labelBytes) {
    throw const FormatException(
      'A label is one line of $_labelBytes bytes at most, not blank.',
    );
  }
  return value;
}

/// What a button opens, by its platform and its id at [key].
String _readNamed(
  Map<String, Object?> action,
  String key,
  String why,
  bool Function(String platform, String id) ok,
) {
  final platform = action['platform'];
  final id = action[key];
  if (platform is! String ||
      id is! String ||
      !isPlatform(platform) ||
      !ok(platform, id)) {
    throw FormatException(why);
  }
  return id;
}

Map<String, Object?> _readAction(Map<String, Object?> action) {
  final kind = action['kind'];
  switch (kind) {
    case 'open_title' || 'get_title':
      final titleId = _readNamed(
        action,
        'title_id',
        '$kind needs a platform and a title_id.',
        titleIdOk,
      );
      return {
        'kind': kind,
        'platform': action['platform'],
        'title_id': titleId,
        if (kind == 'get_title' && action['app_id'] != null)
          'app_id': _readNamed(
            action,
            'app_id',
            "app_id is an app's id.",
            appIdOk,
          ),
      };
    case 'open_homebrew':
      final homebrew = _readNamed(
        action,
        'homebrew',
        "open_homebrew needs a platform and a homebrew's id.",
        (_, id) => isHomebrewId(id),
      );
      return {
        'kind': kind,
        'platform': action['platform'],
        'homebrew': homebrew,
      };
    case 'open_screen':
      final screen = action['screen'];
      if (!messageScreens.contains(screen)) {
        throw FormatException('screen is ${messageScreens.join(', ')}.');
      }
      return {'kind': kind, 'screen': screen};
    case 'answer':
      final ids = <String>{};
      final choices = <Map<String, Object?>>[];
      for (final choice in _objects(action['choices'], 'choices', 2, 4)) {
        final id = choice['id'];
        if (id is! String || !_choice.hasMatch(id) || !ids.add(id)) {
          throw const FormatException(
            'Each choice has an id of its own: 1 to 32 lower-case letters, '
            'digits, _ and -.',
          );
        }
        choices.add({'id': id, 'label': _readLabel(choice['label'])});
      }
      return {'kind': kind, 'choices': choices};
    default: // a link
      final url = action['url'];
      final label = action['label'];
      if (linkHost(url) == null) {
        throw const FormatException(
          'url is an HTTPS address, in ASCII, of $messageLinkLimit bytes at '
          'most, without a user or a password.',
        );
      }
      return {
        'kind': kind,
        'url': url,
        if (label != null) 'label': _readLabel(label),
      };
  }
}

/// 1 to 3 buttons of [kinds], an answer once at most (L-5.9-46).
List<Map<String, Object?>> readActions(Object? value, List<String> kinds) {
  final out = <Map<String, Object?>>[];
  for (final action in _objects(value, 'actions', 1, _buttons)) {
    if (!kinds.contains(action['kind'])) {
      throw FormatException(
        'This server takes these buttons: ${kinds.join(', ')}.',
      );
    }
    out.add(_readAction(action));
  }
  if (out.where((a) => a['kind'] == 'answer').length > 1) {
    throw const FormatException('A message asks for one answer at most.');
  }
  return out;
}

/// What an administrator's message holds beyond its text, of what this server
/// offers; a [FormatException] for the rest.
ReadParts readParts(
  Map<String, Object?> doc,
  MessageParts offered, {
  required String body,
  required String level,
  required bool ends,
}) {
  for (final (part, on) in [
    ('display', offered.displays.isNotEmpty),
    ('rich', offered.rich > 0),
    ('image', offered.image > 0),
    ('actions', offered.actions.isNotEmpty),
  ]) {
    if (doc[part] != null && !on) {
      throw FormatException('This server takes no $part in a message.');
    }
  }
  final display = doc['display'];
  if (display is! String? ||
      (display != null && !offered.displays.contains(display))) {
    throw FormatException('display is one of ${offered.displays.join(', ')}.');
  }
  if ((display == 'banner' || display == 'poster') && !ends) {
    throw const FormatException('A banner or a poster needs expires.');
  }
  if (level == 'quiet' && display != null && display != 'list') {
    throw const FormatException('A quiet message stays in the list.');
  }
  final image = doc['image'];
  final sha256 = image is Map ? image['sha256'] : null;
  if (image != null && !(sha256 is String && isLowerSha256(sha256))) {
    throw const FormatException(
      'image is {sha256}, that of an image sent before.',
    );
  }
  final rich = doc['rich'];
  final actions = doc['actions'];
  return (
    display: display,
    rich: rich == null ? null : readRich(rich, offered.rich, body),
    image: sha256 is String ? sha256 : null,
    actions: actions == null ? null : readActions(actions, offered.actions),
  );
}

// An image, read from its structure without decoding a pixel.

const List<int> _pngMagic = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const int _ihdr = 0x49484452;
const int _idat = 0x49444154;
const int _iend = 0x49454e44;
const int _actl = 0x6163544c;

final Uint32List _crcTable = Uint32List.fromList([
  for (var n = 0; n < 256; n++)
    Iterable<int>.generate(
      8,
    ).fold(n, (c, _) => c & 1 == 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1),
]);

int _crc32(Uint8List data, int from, int to) {
  var crc = 0xffffffff;
  for (var i = from; i < to; i++) {
    crc = _crcTable[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  }
  return crc ^ 0xffffffff;
}

/// The width and height of a whole, still PNG: its chunks, their CRC, IEND
/// last.
(int, int) _pngSize(Uint8List data) {
  final view = ByteData.sublistView(data);
  (int, int)? size;
  var pixels = false;
  var at = _pngMagic.length;
  while (at + 12 <= data.length) {
    final length = view.getUint32(at);
    final kind = view.getUint32(at + 4);
    final end = at + 12 + length;
    if (end > data.length) {
      break;
    }
    if (_crc32(data, at + 4, end - 4) != view.getUint32(end - 4)) {
      throw const FormatException('a PNG chunk whose CRC is wrong');
    }
    if ((size == null) != (kind == _ihdr)) {
      throw const FormatException('a PNG has one IHDR, its first chunk');
    }
    switch (kind) {
      case _ihdr:
        if (length != 13) {
          throw const FormatException('an IHDR is 13 bytes');
        }
        size = (view.getUint32(at + 8), view.getUint32(at + 12));
      case _actl:
        throw const FormatException('an animated PNG');
      case _idat:
        pixels = true;
      case _iend:
        if (!pixels || size == null) {
          throw const FormatException('a PNG without pixels');
        }
        return size;
    }
    at = end;
  }
  throw const FormatException('a PNG cut short');
}

/// The width and height of a JPEG, from its frame header; its scan and its end
/// marker must be there.
(int, int) _jpegSize(Uint8List data) {
  final view = ByteData.sublistView(data);
  (int, int)? size;
  var at = 2;
  while (at + 4 <= data.length && data[at] == 0xff) {
    final marker = data[at + 1];
    if (marker == 0xff) {
      at++; // a fill byte
      continue;
    }
    final length = view.getUint16(at + 2);
    final end = at + 2 + length;
    if (length < 2 || end > data.length) {
      break;
    }
    // A frame's header; DHT, JPG and DAC are not
    if (marker >= 0xc0 &&
        marker <= 0xcf &&
        marker != 0xc4 &&
        marker != 0xc8 &&
        marker != 0xcc) {
      if (length < 8 || size != null) {
        throw const FormatException('a JPEG has one frame header');
      }
      size = (view.getUint16(at + 7), view.getUint16(at + 5));
    }
    if (marker == 0xda) {
      // The scan: what follows is pixels, up to the end marker
      for (var i = end; size != null && i + 1 < data.length; i++) {
        if (data[i] == 0xff && data[i + 1] == 0xd9) {
          return size;
        }
      }
      break;
    }
    at = end;
  }
  throw const FormatException('a JPEG cut short, or not one');
}

bool _starts(Uint8List data, List<int> bytes) {
  if (data.length < bytes.length) {
    return false;
  }
  for (var i = 0; i < bytes.length; i++) {
    if (data[i] != bytes[i]) {
      return false;
    }
  }
  return true;
}

/// The type, width and height of an image a message may hold (L-5.9-36): a
/// whole PNG or JPEG, not animated, 64 by 64 to 1280 by 720 pixels; a
/// [FormatException] for another.
(String, int, int) readImage(Uint8List data) {
  final String type;
  final (int, int) size;
  if (_starts(data, _pngMagic)) {
    (type, size) = ('image/png', _pngSize(data));
  } else if (_starts(data, const [0xff, 0xd8, 0xff])) {
    (type, size) = ('image/jpeg', _jpegSize(data));
  } else {
    throw const FormatException('neither a PNG nor a JPEG');
  }
  final (width, height) = size;
  if (!messageImageSides(width, height)) {
    throw FormatException(
      '${width}x$height: from ${messageImageSideMin}x$messageImageSideMin to '
      '${messageImageWidthMax}x$messageImageHeightMax pixels',
    );
  }
  return (type, width, height);
}
