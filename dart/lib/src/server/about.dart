// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a server says of itself in its handshake (SPEC.md § 4.2, `about`): its
/// provider, a text, an icon, its website and the page where a person signs in
/// to their account.
library;

import 'dart:typed_data';

import '../error.dart' show DocumentException;
import '../generated/models.dart' show About, ServerIcon, Website;
import '../icon.dart';
import '../limits.dart' as limits;
import 'library.dart' show LibraryFile;

bool _https(String url) {
  final parts = Uri.tryParse(url);
  return parts != null &&
      parts.scheme == 'https' &&
      parts.host.isNotEmpty &&
      parts.userInfo.isEmpty &&
      !url.codeUnits.any((c) => c <= 0x20 || c == 0x7f) &&
      limits.utf8Length(url) <= limits.stringBytes;
}

/// Whether [text] is one line for people within [limit] bytes: not blank, no
/// control character.
bool lineOk(String text, int limit) =>
    text.trim().isNotEmpty &&
    !text.contains('\n') &&
    limits.printable(text, limit) == text;

/// The language a text given by language ([texts]) is served in to a caller
/// that accepts [wanted], the best first (L-2.2-1): one it has, the same tag or
/// the same first part (`fr` for `fr-CA`), else English, else [fallback], else
/// its first.
String languageOf(
  Map<String, String> texts,
  List<String> wanted,
  String fallback,
) {
  for (final asked in wanted) {
    final tag = asked.toLowerCase();
    for (final have in texts.keys) {
      if (have.toLowerCase() == tag) {
        return have;
      }
    }
    for (final have in texts.keys) {
      if (have.toLowerCase().split('-').first == tag.split('-').first) {
        return have;
      }
    }
  }
  for (final tag in ['en', fallback]) {
    if (texts.containsKey(tag)) {
      return tag;
    }
  }
  return texts.keys.first;
}

/// The server's `about` (SPEC.md § 4.2).
///
/// It is public, with or without a token (L-4.2-11): put in it only what the
/// server's owner chose to publish (L-4.2-12).
///
/// ```dart
/// ServerAbout(
///   provider: 'Camille',
///   texts: {'en': "The family's shelf.", 'fr': "L'étagère de la famille."},
///   icon: await File('shelf.png').readAsBytes(),
///   website: 'https://shelf.example.org/',
/// )
/// ```
final class ServerAbout {
  /// Who runs the server.
  final String? provider;

  /// A text about it, in the server's language.
  final String? text;

  /// The text by language (`{'en': …, 'fr': …}`), instead of [text]: each
  /// caller gets the one its `Accept-Language` asks for.
  final Map<String, String>? texts;

  /// The bytes of its icon: a PNG or a JPEG, not animated, square, of 64 to
  /// 512 pixels a side and 256 KiB at most (L-4.2-13).
  final Uint8List? icon;

  /// Its website, HTTPS.
  final String? website;

  /// The page where a person signs in to their account, HTTPS.
  final String? accountUrl;

  /// The icon as served, `null` without one.
  final LibraryFile? iconFile;

  final ImageShape? _shape;

  ServerAbout._(
    this.provider,
    this.text,
    this.texts,
    this.icon,
    this.website,
    this.accountUrl,
    this.iconFile,
    this._shape,
  );

  /// What a server says of itself.
  ///
  /// Throws a [DocumentException] for a field that is not as SPEC.md § 4.2
  /// asks.
  factory ServerAbout({
    String? provider,
    String? text,
    Map<String, String>? texts,
    List<int>? icon,
    String? website,
    String? accountUrl,
  }) {
    if (provider != null && !lineOk(provider, limits.nameBytes)) {
      throw const DocumentException(
        '${limits.nameBytes} bytes at most, without control characters',
        'about.provider',
      );
    }
    if (text != null && texts != null) {
      throw const DocumentException(
        'give text or texts, not both',
        'about.text',
      );
    }
    final all = [?text, ...?texts?.values];
    if ((texts != null && texts.isEmpty) ||
        all.any(
          (t) => t.isEmpty || limits.printable(t, limits.stringBytes) != t,
        )) {
      throw const DocumentException(
        '${limits.stringBytes} bytes at most in each language, without '
            'control characters',
        'about.text',
      );
    }
    for (final (name, url) in [
      ('about.website', website),
      ('about.account_url', accountUrl),
    ]) {
      if (url != null && !_https(url)) {
        throw DocumentException('an HTTPS address', name);
      }
    }
    LibraryFile? file;
    ImageShape? shape;
    final bytes = icon == null ? null : Uint8List.fromList(icon);
    if (bytes != null) {
      shape = imageShape(bytes);
      file = LibraryFile.fromBytes(bytes, contentType: shape?.type ?? '');
      if (shape == null ||
          iconProblem(_describe('', file, shape), bytes) != null) {
        throw const DocumentException(
          'a PNG or a JPEG, not animated, square, of $iconSideMin to '
              '$iconSideMax pixels a side and $iconLimit bytes at most',
          'about.icon',
        );
      }
    }
    return ServerAbout._(
      provider,
      text,
      texts == null ? null : Map<String, String>.unmodifiable(texts),
      bytes,
      website,
      accountUrl,
      file,
      shape,
    );
  }

  static ServerIcon _describe(String url, LibraryFile file, ImageShape shape) =>
      ServerIcon(
        url: url,
        sha256: file.sha256,
        type: shape.type,
        width: shape.width,
        size: file.size,
      );

  /// The icon's name in its address: its SHA-256 and its extension (L-4.2-14).
  String? get iconName {
    final file = iconFile;
    return file == null
        ? null
        : '${file.sha256}.${file.contentType == 'image/png' ? 'png' : 'jpg'}';
  }

  /// The handshake's `about`: its icon at [iconUrl], its text in [language], or
  /// in the first it has when it lacks it.
  About document(String iconUrl, String language) {
    final file = iconFile;
    final shape = _shape;
    final site = website;
    return About(
      provider: provider,
      text: text ?? texts?[language] ?? texts?.values.first,
      icon: file == null || shape == null
          ? null
          : _describe(iconUrl, file, shape),
      website: site == null ? null : Website(url: site, external: true),
      accountUrl: accountUrl,
    );
  }
}
