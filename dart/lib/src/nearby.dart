// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Where a file is read while its server is away (SPEC.md § 27.6), without its
/// input and output: the server first, then the mirrors of a permit, then the
/// consoles nearby that the server vouches for, and the server again as soon as
/// it answers. What comes is checked against the server's own document, whoever
/// gave it (L-27.6-4). `reader.dart` goes by it, the client asks.
library;

import 'dart:math';

import 'error.dart';
import 'http.dart' show isLoopback;
import 'offline.dart';
import 'peers.dart' show Peer, nearPeer;
import 'problem.dart';

/// The consoles nearby that are asked for their card, of which [_consoles] at
/// most then give the file (L-19.5-2).
const int _candidates = 8;
const int _consoles = 2;

/// The bytes per second below which a holder gives nothing worth waiting for,
/// even alone.
const double _stalled = 1024;

/// A client on its permit tries its server again after this time at the
/// earliest, or after [_serverShare] times what the last try took: a server that
/// lets it wait does not slow the file by more than a tenth.
const double _serverEvery = 60;
const double _serverShare = 10;

/// One that a permit may go to, for one file: a mirror, or a console.
final class NearHolder {
  /// Its address, before `/v1`.
  final String base;

  /// The file there.
  final String url;

  /// The key that the server gave for a mirror.
  final String? spki;

  /// The console, when it is one.
  final Peer? peer;

  /// Whether its connection was checked: [shown] is then what is signed for it.
  bool met = false;

  /// The key it shows; `null` over plain HTTP, on loopback.
  String? shown;

  /// Its time less the client's, in seconds.
  double offset = 0;

  /// One that was not asked yet.
  NearHolder(this.base, String sha256, {this.spki, this.peer})
    : url = '$base/v1/blobs/sha256/$sha256';
}

/// Who gives one file, and when the server is tried again.
final class Nearby {
  /// The permit, when one is good for the file.
  final KeptPermit? kept;

  /// What it is timed by: seconds that only go up.
  final double Function() _clock;

  final List<NearHolder> _holders = <NearHolder>[];

  /// Asked after the others.
  final List<NearHolder> _slow = <NearHolder>[];

  /// How often the only one left was cut to try the server.
  int _cuts = 0;
  double _asked = 0;

  /// `null` before it failed.
  double? _serverAt;
  NearHolder? _at;

  /// Why the server is away: its last error.
  Exception? _away;

  /// Whom the permit may go to, in order: its mirrors, then [consoles] of the
  /// network, over HTTPS alone (L-27.5-7), when the server lets consoles give;
  /// plain HTTP to a mirror on loopback, for tests. [kept] is `null` when no
  /// permit is good for the file: the server alone is then asked. [link]: the
  /// user opened or joined a link between two devices (§ 19.8), whose consoles
  /// are then asked too (L-19.8-3).
  Nearby(
    this.kept,
    List<Peer> consoles,
    String sha256,
    this._clock, {
    bool link = false,
  }) {
    final permit = kept;
    if (permit == null) {
      return;
    }
    void add(String base, {String? spki, Peer? peer}) {
      if (!_holders.any((h) => h.base == base)) {
        _holders.add(NearHolder(base, sha256, spki: spki, peer: peer));
      }
    }

    for (final mirror in permit.mirrors) {
      final uri = Uri.tryParse(mirror.url);
      if (uri != null &&
          (uri.scheme == 'https' ||
              (uri.scheme == 'http' && isLoopback(uri.host)))) {
        add(mirror.url, spki: mirror.spki);
      }
    }
    if (permit.peers) {
      final able = consoles.where(
        (p) =>
            p.tls &&
            p.uid != null &&
            p.servers.contains(permit.says.uid) &&
            p.url.startsWith('https://') &&
            nearPeer(p.address, tls: true, link: link),
      );
      for (final peer in able.take(_candidates)) {
        add(peer.url, peer: peer);
      }
    }
  }

  /// The holder whose file is at [url].
  NearHolder holderAt(String url) => _holders.firstWhere((h) => h.url == url);

  /// The holders that may still be asked, those [left] apart, the slow ones
  /// last. While two consoles that were vouched for give, no other is asked for
  /// its card (L-19.5-2).
  List<NearHolder> holders(bool Function(String url) left) {
    final there = [
      for (final h in _holders)
        if (!left(h.url)) h,
    ];
    final full =
        there.where((h) => h.met && h.peer != null).length >= _consoles;
    return [
      for (final h in there)
        if (!_slow.contains(h) && !(full && !h.met && h.peer != null)) h,
      for (final h in _slow)
        if (there.contains(h)) h,
    ];
  }

  /// The seconds before the server is to be tried again.
  double get serverIn => max(0, (_serverAt ?? 0) - _clock());

  bool get _serverDue => _serverAt == null || serverIn == 0;

  /// The server first (L-27.6-1), which is `null`, and again a minute after it
  /// failed; meanwhile a holder, the same while it serves. [wait] gives the
  /// seconds before one that asked to come back later may be asked again.
  NearHolder? current(
    bool Function(String url) left,
    double Function(String url) wait,
  ) {
    if (_serverDue) {
      _asked = _clock();
      return null;
    }
    final able = holders(left);
    for (final h in able) {
      if (identical(h, _at) && wait(h.url) == 0) {
        return h;
      }
    }
    return _at = able.isEmpty
        ? null
        : able.reduce((a, b) => wait(b.url) < wait(a.url) ? b : a);
  }

  /// Whether a holder found slow, at [rate] bytes per second, is left for
  /// another, or to try the server again, less and less often: what is cut is
  /// asked again. Else it is better than none, unless it hardly gives anything.
  bool leaves(double rate, bool Function(String url) left) =>
      rate < _stalled ||
      holders(left).length > 1 ||
      _clock() >=
          (_serverAt ?? 0) + _serverEvery * (pow(2, min(_cuts, 10)) - 1);

  /// What a holder gives in a minute, [least] bytes at least and [most] at most,
  /// so that the server is tried again in time (L-27.6-1).
  static int longest(double? rate, {required int least, required int most}) =>
      min(most, max(least, min(_serverEvery * (rate ?? 0), most).toInt()));

  /// Whether [error], of the server, has the permit used (L-27.6-1).
  static bool takesOver(Object error) => switch (error) {
    TransportException() => true,
    ProblemException(:final kind, :final status, :final code) =>
      kind != ProblemKind.queued &&
          withoutServer(status, code) == ServerStep.permit,
    _ => false,
  };

  /// The server is away: whether a holder is left.
  bool serverFailed(Exception error, bool Function(String url) left) {
    final now = _clock();
    _serverAt = now + max(_serverEvery, _serverShare * (now - _asked));
    _away = error;
    return holders(left).isNotEmpty;
  }

  /// The holder of [url] was cut for being slow: whether it may be asked again
  /// for this file, after the others.
  bool slowed(String url, double rate, bool Function(String url) left) {
    if (rate < _stalled) {
      return false;
    }
    if (holders(left).length == 1) {
      _cuts++;
    }
    final holder = holderAt(url);
    _at = null;
    _slow
      ..remove(holder)
      ..add(holder);
    return true;
  }

  /// Throws the server's own error when no holder is left and it is not to be
  /// tried again yet.
  void checkSomebody(bool Function(String url) left) {
    final away = _away;
    if (away != null && !_serverDue && holders(left).isEmpty) {
      throw away;
    }
  }
}
