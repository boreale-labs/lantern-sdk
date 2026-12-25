// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// Who asks for a grant, and for which file.
final class SourceQuery {
  /// The file's SHA-256, lower-case hex.
  final String sha256;

  /// Its size.
  final int size;

  /// The platform the caller named, when it named one.
  final String? platform;

  /// The caller's network address, as the listener gives it
  /// ([ServerRequest.remote]).
  final String? address;

  /// The caller's account; `null` for an anonymous one.
  final String? account;

  /// The caller's device; `null` for an anonymous one.
  final String? deviceId;

  /// Who asks, and for which file.
  const SourceQuery({
    required this.sha256,
    required this.size,
    this.platform,
    this.address,
    this.account,
    this.deviceId,
  });
}

/// Names the mirrors that hold a file, in the order to try them. Name only one
/// that was checked to hold these bytes (L-19.7-2), and [spread] them so that a
/// thousand devices that ask at once do not all go to the first:
///
/// ```dart
/// PeersOptions(sources: (q) => spread(mirrorsThatHold(q.sha256), q))
/// ```
typedef SourceNamer = FutureOr<List<GrantSource>> Function(SourceQuery query);

/// Mirrors that would do as well for this caller, the least busy first and those
/// as busy in an order that differs from one caller, and one file, to the next
/// (L-19.7-19); a device that asks again goes back to its own.
List<GrantSource> spread(List<GrantSource> sources, SourceQuery query) {
  final ranked =
      [
        for (final source in sources)
          (
            source: source,
            busy: switch (source.load) {
              'low' => 0,
              'high' => 2,
              _ => 1,
            },
            mixed: sha256Hex(
              utf8.encode(
                '${query.address ?? ''}\n${query.sha256}\n${source.url}',
              ),
            ),
          ),
      ]..sort((a, b) {
        final busy = a.busy.compareTo(b.busy);
        return busy != 0 ? busy : a.mixed.compareTo(b.mixed);
      });
  return [for (final r in ranked) r.source];
}

/// How a server signs grants (SPEC.md § 19.3): the key, how long a grant lives,
/// and the mirrors its answer names.
final class PeersOptions {
  /// The 32-byte seed of the server's grant key, kept with its secrets: a new
  /// key (random) when `null`, its grants then void at a restart.
  final List<int>? seed;

  /// A grant's lifetime in seconds: 900 at most (600 by default).
  final int lifetime;

  /// Names, in each grant's answer, mirrors that hold the file (SPEC.md
  /// § 19.7): none by default. Those a client may not use are left out
  /// (L-19.7-1), those at a private address too for a caller of another network
  /// (L-19.7-4), and 8 are kept at most. The server goes on serving every file
  /// itself (L-19.7-3). One that throws costs no grant: `onError` is told.
  final SourceNamer? sources;

  /// The options of the family `peers`.
  const PeersOptions({this.seed, this.lifetime = 600, this.sources});
}

final RegExp _sha256Lower = RegExp(r'^[0-9a-f]{64}$');

/// Grants (SPEC.md § 19.3) and chunk indexes (SPEC.md § 22).
extension _PeerRoutes on LanternServer {
  /// The size of the file with this SHA-256 that the caller may read (an app's
  /// or a homebrew package's, of its platform, within its rating cap:
  /// SPEC.md § 5.6); `null` as for a file the server does not have.
  Future<int?> _visibleFile(
    ServerRequest request,
    Caller caller,
    String sha,
  ) async {
    if (!_sha256Lower.hasMatch(sha)) {
      return null;
    }
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final hider = await _hider(caller);
    for (final a in await _allApps()) {
      if (a.sha256 == sha &&
          (platform == null || a.platform == platform) &&
          !hider.hides(a.platform, a.titleId)) {
        return a.size;
      }
    }
    if (_lib.offers('homebrew')) {
      for (final e in await _lib.homebrew(_languages(request))) {
        if ((platform != null && e.platform != platform) ||
            hider.hidesRated(e.ratings)) {
          continue;
        }
        for (final p in packagesOf(e)) {
          if (p.sha256 == sha) {
            return p.size;
          }
        }
      }
    }
    return null;
  }

  /// The `sources` of a grant's answer (SPEC.md § 19.7); `null` for none.
  Future<List<GrantSource>?> _sourcesFor(
    ServerRequest request,
    Caller caller,
    String sha,
    int size,
  ) async {
    final namer = _sourceNamer;
    if (namer == null) {
      return null;
    }
    final address = request.remote;
    final out = <GrantSource>[];
    try {
      final named = await namer(
        SourceQuery(
          sha256: sha,
          size: size,
          platform: _platformOf(request, _query(request), false),
          address: address,
          account: caller.name,
          deviceId: caller.deviceId,
        ),
      );
      // a proxy's address says nothing of who is behind it
      final near =
          address != null && !request.remoteShared && plainHttpToPeer(address);
      for (final source in named) {
        if (!sourceUsable(source)) {
          _failed(
            request,
            DocumentException(
              'a mirror whose address or spki is not one is not named: '
                  '${limits.clip(source.url, 200)}',
              'sources',
            ),
          );
        } else if (near || !plainHttpToPeer(Uri.parse(source.url).host)) {
          out.add(source);
          if (out.length == sourcesLimit) {
            break;
          }
        }
      }
    } on Object catch (error) {
      _failed(request, error);
      return null;
    }
    return out.isEmpty ? null : out;
  }

  /// `GET <base>/v1/grants/sha256/{sha}` (SPEC.md § 19.3): a grant, signed by
  /// the server's key, to read that file from a peer.
  Future<ServerReply> _grant(
    ServerRequest request,
    Caller caller,
    String sha,
  ) async {
    if (!_sha256Lower.hasMatch(sha)) {
      throw ServerProblem.notFound('No such file on this server.');
    }
    final size = await _visibleFile(request, caller, sha);
    if (size == null) {
      throw ServerProblem.notFound(
        'No such file on this server, or not for this caller.',
      );
    }
    final key = await _grantKey!;
    final exp = _now() + _grantLifetime;
    final grant = await signGrant(key, _uid, sha, size, exp);
    final reply = await _jsonReply(
      request,
      200,
      Grant(
        schema: docs.schema,
        sha256: sha,
        size: size,
        grant: grant,
        expires: formatRfc3339(exp),
        sources: await _sourcesFor(request, caller, sha, size),
      ).toJson(),
    );
    reply.headers.set('Cache-Control', 'no-store');
    reply.headers.remove('ETag');
    return reply;
  }

  /// `GET <base>/v1/chunks/sha256/{sha}` (SPEC.md § 22.1): the chunk index of
  /// a file the caller may read, as the library keeps it.
  Future<ServerReply> _chunks(
    ServerRequest request,
    Caller caller,
    String sha,
  ) async {
    if (!_sha256Lower.hasMatch(sha)) {
      throw ServerProblem.notFound(
        'A file is named by its SHA-256, lower-case hex.',
      );
    }
    if (await _visibleFile(request, caller, sha) == null) {
      throw ServerProblem.notFound(
        'No such file on this server, or not for this caller.',
      );
    }
    final raw = await _lib.chunks(sha);
    if (raw == null) {
      throw ServerProblem.notFound(
        'This file has no chunk index: read it whole.',
      );
    }
    // What an address names by its SHA-256 never changes: a long lifetime and
    // immutable, private when the caller's grants decide who may read it
    // (SPEC.md § 14, L-14-5)
    final reply = await _jsonReply(request, 200, null, bytes: raw);
    final kind = request.headers.contains('Authorization')
        ? 'private'
        : 'public';
    reply.headers.set('Cache-Control', '$kind, max-age=31536000, immutable');
    return reply;
  }
}
