// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// How a file is read from several sources, without its input and output
/// (SPEC.md § 19.7, § 22.5, Annex B.19): the mirrors a grant names, the peers,
/// the public mirrors, and the server last.
///
/// [Route] says which source comes next, leaves the one that lied, refused,
/// stalled or slowed down, and says when a new grant is due. [FileReader] says
/// which bytes to ask for, checks them, chunk by chunk with the server's index
/// or whole at the end without one, and goes on from the last bytes it may
/// keep. The client drives both.
library;

import 'dart:math';
import 'dart:typed_data';

import 'chunks.dart';
import 'digest.dart';
import 'download.dart';
import 'error.dart';
import 'generated/models.dart' show Grant, GrantSource;
import 'later.dart';
import 'nearby.dart';
import 'peers.dart' show Peer, grantContents;
import 'sources.dart';

/// A source slower than this, in bytes per second, is left.
const int slowestSource = 32 * 1024;

/// A grant is asked for again this many seconds before it expires.
const double _renew = 60;

/// The numbers a client reads from its sources by (Annex B.19).
final class Tuning {
  /// What a request asks of a source, unless less is left.
  final int range;

  /// What it asks to measure one: bytes needed next anyway.
  final int measure;

  /// The first sources of a file of this size or more are measured.
  final int measureFrom;

  /// How long a silent source is waited for, and its rate judged over.
  final Duration silence;

  /// The numbers of Annex B.19 by default.
  const Tuning({
    this.range = 64 << 20,
    this.measure = 4 << 20,
    this.measureFrom = 100000000,
    this.silence = const Duration(seconds: 10),
  });
}

/// The numbers the tests set, so that they are not those of Annex B.19.
Tuning? tuningForTests;

/// What a [Place] is.
enum Via {
  /// A mirror the grant names.
  named,

  /// A peer.
  peer,

  /// A public mirror of the file.
  mirror,

  /// The server.
  server,
}

/// Where a file may be read.
final class Place {
  /// The file's address there.
  final String url;

  /// What it is.
  final Via via;

  /// The key its server gave for it, for one the grant names.
  final String? spki;

  /// The peer, for one.
  final Peer? peer;

  /// A place.
  const Place(this.url, this.via, {this.spki, this.peer});

  /// Whether it is sent the grant.
  bool get takesGrant => via == Via.named || via == Via.peer;

  @override
  bool operator ==(Object other) =>
      other is Place && other.url == url && other.via == via;

  @override
  int get hashCode => Object.hash(url, via);
}

/// Where one file is read, one place after another.
final class Route {
  /// What is known of the mirrors.
  final MirrorMemory memory;

  /// Who asked to come back later (Annex B.2).
  final Later later;

  /// The file on its server.
  final Place server;

  /// Who else gives the file, for one that is read while its server may be away
  /// (SPEC.md § 27.6); `null` for any other.
  final Nearby? nearby;

  /// The peers and the public mirrors, tried after the grant's sources.
  final List<Place> _others;

  List<GrantSource> _sources = const <GrantSource>[];
  String? _grant;
  double _renewAt = 0;
  bool _due = false;
  final Set<String> _left = <String>{};

  /// Those that answered `403` once: a second one is final.
  final Set<String> _refused = <String>{};
  String? _current;
  double? _changed;

  /// The first sources, and those of them still to measure.
  List<GrantSource> _first = const <GrantSource>[];
  List<String> _trial = <String>[];

  /// A route to the file at [server], by [others] before it. The server is
  /// waited for, when it says later, for [patience].
  Route(
    String server,
    this._others,
    this.memory, {
    Duration patience = Duration.zero,
    this.nearby,
  }) : server = Place(server, Via.server),
       later = Later(patience, () => memory.now);

  /// Takes a grant, whose sources now count when they are wanted ([named],
  /// L-19.7-12); `null` when the server gave none: what asks for one is then
  /// passed by. [now] is the server's time.
  void granted(Grant? grant, double now, {required bool named}) {
    _due = false;
    _grant = grant?.grant;
    _sources = (named ? grant?.sources : null) ?? const <GrantSource>[];
    if (grant != null) {
      final exp = grantContents(grant.grant)?.exp ?? now;
      _renewAt = exp - min(_renew, (exp - now) / 4);
    }
  }

  /// Whether the last grant is still good at [now], and is kept until its end.
  bool keepGrant(double now) {
    final last = _grant;
    final exp = last == null ? null : grantContents(last)?.exp;
    if (exp == null || now >= exp) {
      return false;
    }
    _due = false;
    _renewAt = exp.toDouble();
    return true;
  }

  /// The grant to send.
  String? get grant => _grant;

  /// Whether to ask the server for another grant before the next request
  /// (L-19.7-12): it is about to expire, or a source refused it.
  bool needsGrant(double now) =>
      (_due || now >= _renewAt) && _places().any((p) => p.takesGrant);

  /// The sources the grant names that may still be tried, in their order.
  List<Place> named() => [
    for (final s in _sources)
      if (!_left.contains(s.url) && !memory.banned(s.url))
        Place(s.url, Via.named, spki: s.spki),
  ];

  /// What may still be asked before the server.
  List<Place> _places() => [
    ...named(),
    for (final p in _others)
      if (!_left.contains(p.url) && (_grant != null || !p.takesGrant)) p,
  ];

  /// Whether the file is not read from [url] any more.
  bool left(String url) => _left.contains(url) || memory.banned(url);

  /// The place to ask: the same while it serves, else the next one, and the
  /// server when none is left. One that asked to come back later is passed by
  /// until then; when all did, the first that may be asked again.
  Place current() {
    if (nearby case final nearby?) {
      final holder = nearby.current(left, later.left);
      return holder == null
          ? server
          : Place(
              holder.url,
              holder.peer == null ? Via.named : Via.peer,
              spki: holder.spki,
              peer: holder.peer,
            );
    }
    final places = _places();
    final free = [
      for (final p in places)
        if (later.left(p.url) == 0) p,
    ];
    final place = free.isEmpty
        ? places.fold(
            server,
            (a, b) => later.left(b.url) < later.left(a.url) ? b : a,
          )
        : free.firstWhere((p) => p.url == _current, orElse: () => free.first);
    if (place.via != Via.server) {
      _current = place.url;
    }
    return place;
  }

  /// Whether a place is only passed by for now: the server is then asked for a
  /// range, and not for all the rest.
  bool get _waiting => _places().any((p) => later.left(p.url) > 0);

  /// The place that is asked next, and the seconds before it may be; `null`
  /// when one may be asked now.
  (Place, double)? get wait {
    if (trial() != null) {
      return null;
    }
    final place = current();
    var left = later.left(place.url);
    if (nearby != null && place.via != Via.server) {
      left = min(left, nearby!.serverIn); // never past the server's next try
    }
    return left > 0 ? (place, left) : null;
  }

  /// Measures the first of the grant's sources, three at most, before one is
  /// kept (L-19.7-20): those whose rate is not known from another file.
  void measure() {
    final open = {for (final p in named()) p.url};
    _first = _sources
        .where((s) => open.contains(s.url))
        .take(measuredLimit)
        .toList();
    if (_first.length < 2) {
      return;
    }
    _trial = [
      for (final s in _first)
        if (memory.rate(s.url) == null) s.url,
    ];
    if (_trial.isEmpty) {
      _choose();
    }
  }

  /// The next source to measure; `null` once each was.
  Place? trial() {
    while (_trial.isNotEmpty) {
      for (final place in named()) {
        if (place.url == _trial.first && later.left(place.url) == 0) {
          return place;
        }
      }
      _tried();
    }
    return null;
  }

  void _tried() {
    _trial.removeAt(0);
    if (_trial.isEmpty) {
      _choose();
    }
  }

  void _choose() {
    final open = {for (final p in named()) p.url};
    final at = chooseSource(
      [for (final s in _first) s.load],
      [
        for (final s in _first)
          open.contains(s.url) ? memory.rate(s.url) : null,
      ],
    );
    if (at != null) {
      _current = _first[at].url;
    }
  }

  /// A range came whole and right, at [rate] bytes per second.
  void served(Place place, double rate) {
    memory.measured(place.url, rate);
    if (_trial.isNotEmpty && _trial.first == place.url) {
      _tried();
    }
  }

  /// Whether a source may be left for being slower than it was: once a minute
  /// at most (L-19.7-22).
  bool get mayChange {
    final changed = _changed;
    return changed == null || memory.now - changed >= changeSeconds;
  }

  /// What comes after a [place] that failed with [error] (L-19.7-9 to
  /// L-19.7-11): one that asks to come back later is passed by until then, the
  /// server too, which is waited for; of any other, nothing more of this file,
  /// nor of another for an hour when it gave other bytes; a `403` first asks for
  /// another grant, once.
  ///
  /// Throws [error] again when the server was the place: nothing comes after
  /// it. While it may be away, [nearby] does, and its error is thrown once
  /// nobody is left. [slow] is the rate at which a place was left for its
  /// slowness, in bytes per second.
  void failed(Place place, Exception error, {double? slow}) {
    final last = place.via == Via.server;
    final others = nearby;
    if (last && others != null && Nearby.takesOver(error)) {
      if (others.serverFailed(error, left)) {
        return;
      }
      throw error;
    }
    final wait = later.holds(
      place.url,
      error,
      server: last,
      patient: others != null,
    );
    if (wait != null) {
      return;
    }
    if (last) {
      throw error;
    }
    if (slow != null &&
        others != null &&
        others.slowed(place.url, slow, left)) {
      return;
    }
    if (error is IntegrityException) {
      if (place.via == Via.named || others != null) {
        memory.lied(place.url);
      }
    } else {
      final status = error is UnexpectedResponseException ? error.status : null;
      if (others == null &&
          place.takesGrant &&
          afterSource(status, intact: false) == AfterSource.grant &&
          _refused.add(place.url)) {
        _due = true;
        return;
      }
      if (slow != null) {
        _changed = memory.now;
      }
    }
    _left.add(place.url);
    others?.checkSomebody(left);
  }
}

/// The bytes [start] to [end], inclusive, to ask of [place].
typedef Ask = ({Place place, int start, int end});

double _rateOf(int bytes, double seconds) => bytes / max(seconds, 1e-6);

/// A file, or a part of it, read by a [Route] from its first byte.
///
/// With the server's index, what it gives is whole chunks, each checked, and a
/// source that fails costs the chunk it was sending. Without one, it gives the
/// bytes as they come, worth nothing until [finish].
final class FileReader {
  /// Where it reads.
  final Route route;
  final Expected _expected;
  final Tuning _tuning;

  /// The offset after its last byte.
  final int _end;

  /// Chunk by chunk, by the server's index (L-22.5-2); `null`: whole, at the
  /// end.
  CheckedChunks? _chunks;
  final CheckedChunks Function()? _again;
  Sha256Sink _whole = Sha256Sink();
  int _size = 0;

  /// What is held was taken unchecked, without an index.
  bool _resumed = false;

  /// The places that gave bytes kept.
  final Set<Place> _served = <Place>{};

  // Of the range asked: its length, what came of it, the seconds it was waited
  // for, and the same since its rate was last judged.
  int _asked = 0;
  int _got = 0;
  double _waited = 0;
  int _windowBytes = 0;
  double _windowSeconds = 0;
  double _best = 0;
  double? _slow;

  FileReader._(this._expected, this._again, this._end, this.route, this._tuning)
    : _chunks = _again?.call();

  /// The whole file.
  factory FileReader(
    Expected expected,
    ChunkList? index,
    Route route, [
    Tuning tuning = const Tuning(),
  ]) {
    // Without an index, nothing would tell which of two sources lied.
    if (index != null && expected.size >= tuning.measureFrom) {
      route.measure();
    }
    return FileReader._(
      expected,
      index == null ? null : () => CheckedChunks(index),
      expected.size,
      route,
      tuning,
    );
  }

  /// The chunks that start at [start] and end before [end], of the file
  /// [index] describes.
  FileReader.part(
    Expected expected,
    ChunkList index,
    int start,
    int end,
    Route route, [
    Tuning tuning = const Tuning(),
  ]) : this._(
         expected,
         () => CheckedChunks.part(index, start, end),
         end,
         route,
         tuning,
       );

  /// Whether each chunk is checked before it is given.
  bool get byChunks => _chunks != null;

  /// Where the bytes kept so far end.
  int get offset => _chunks?.offset ?? _size;

  /// Whether nothing is left to ask.
  bool get finished => offset == _end;

  /// The rate at which the source of the range asked is to be left, in bytes per
  /// second; `null` while it serves well enough.
  double? get slowRate => _slow;

  /// The clock its waits are counted with.
  double get now => route.memory.now;

  /// Takes the chunks an interrupted call left in [sink], each checked again,
  /// and drops what follows them. Without an index it takes everything, worth
  /// nothing until [finish], which starts again when it was not the file's.
  Future<void> resume(DownloadSink sink) async {
    final size = await sink.heldSize();
    if (size == 0) {
      return;
    }
    final chunks = _chunks;
    if (chunks == null) {
      if (size > _expected.size) {
        return sink.reset();
      }
      await for (final data in sink.held()) {
        _whole.add(data);
        _size += data.length;
      }
      _resumed = true;
      return;
    }
    try {
      await for (final data in sink.held()) {
        for (var at = 0; at < data.length;) {
          at = chunks.take(data, at).$2;
        }
      }
    } on IntegrityException {
      // What follows is not the file's
    }
    chunks.forget();
    if (chunks.offset == size) {
      return;
    }
    if (chunks.offset > 0 && sink is TruncatingSink) {
      return sink.truncate(chunks.offset);
    }
    _chunks = _again!();
    await sink.reset();
  }

  /// What to ask, and of which place: 4 MiB of one that is measured, 64 MiB of
  /// a source, to the end of the last chunk they hold, and all that is left of
  /// the server, unless a source may be asked again soon.
  Ask next() {
    final trial = route.trial();
    final place = trial ?? route.current();
    final limit = trial != null
        ? _tuning.measure
        : place.via == Via.server && !route._waiting
        ? _end
        : route.nearby == null
        ? _tuning.range
        : Nearby.longest(
            route.memory.rate(place.url),
            least: _tuning.measure,
            most: _tuning.range,
          );
    final start = offset;
    final chunks = _chunks;
    final int end;
    if (chunks == null) {
      end = min(start + limit, _end);
    } else {
      chunks.forget();
      end = chunks.endOf(limit);
    }
    _asked = end - start;
    _got = 0;
    _waited = 0;
    _windowBytes = 0;
    _windowSeconds = 0;
    _slow = null;
    _best = route.memory.rate(place.url) ?? 0;
    return (place: place, start: start, end: end - 1);
  }

  /// Counts [length] bytes of the range asked, that came after [waited]
  /// seconds: whether the source was already too slow to go on with (Annex
  /// B.19), and these bytes are not to be read.
  ///
  /// Throws an [IntegrityException] for more bytes than asked (L-19.1-3).
  bool came(Ask ask, int length, double waited) {
    if (_slow != null) {
      return true;
    }
    _got += length;
    _waited += waited;
    if (_got > _asked) {
      throw IntegrityException(
        '${ask.place.url}: more than the $_asked bytes asked for',
      );
    }
    _windowBytes += length;
    _windowSeconds += waited;
    if (_windowSeconds * 1e6 < _tuning.silence.inMicroseconds) {
      return false;
    }
    final rate = _rateOf(_windowBytes, _windowSeconds);
    _windowBytes = 0;
    _windowSeconds = 0;
    if (ask.place.via != Via.server &&
        (rate < slowestSource || (rate < _best / 2 && route.mayChange)) &&
        (route.nearby?.leaves(rate, route.left) ?? true)) {
      _slow = rate;
    }
    _best = max(_best, rate);
    return false;
  }

  /// What may be kept of [data] from [at] on, once it is checked, and where to
  /// go on in it: a whole chunk with an index, the bytes as they come without
  /// one, `null` when more is needed.
  ///
  /// Throws an [IntegrityException] for a chunk that is not the server's, of
  /// which nothing is given (L-22.5-4).
  (Uint8List?, int) take(Ask ask, Uint8List data, int at) {
    final chunks = _chunks;
    if (chunks != null) {
      final taken = chunks.take(data, at);
      if (taken.$1 != null) {
        _gave(ask.place);
      }
      return taken;
    }
    final rest = Uint8List.sublistView(data, at);
    _whole.add(rest);
    _size += rest.length;
    _gave(ask.place);
    return (rest, data.length);
  }

  void _gave(Place place) {
    _served.add(place);
    route.later.came(place.url);
  }

  /// The range is over.
  ///
  /// Throws a [TransportException] unless all of it came.
  void ended(Ask ask) {
    if (_got != _asked) {
      throw TransportException(
        '${ask.place.url}: $_got of the $_asked bytes asked for',
      );
    }
    if (ask.place.via != Via.server &&
        _got >= min(_tuning.measure, _expected.size)) {
      route.served(ask.place, _rateOf(_got, _waited));
    }
  }

  /// Whether the whole file is its document's; `false` when sources gave it
  /// unchecked, or an earlier call left some of it, and it is not: all is to be thrown away and read again, which
  /// the next call of [next] does without them (L-19.7-9).
  ///
  /// Throws an [IntegrityException] when the server alone answers for it: its
  /// index does not agree with its document (L-22.5-3), or its own bytes do
  /// not.
  bool finish() {
    final chunks = _chunks;
    if (chunks != null) {
      chunks.finish();
      return true;
    }
    final got = _whole.closeHex();
    if (got == _expected.sha256.toLowerCase()) {
      return true;
    }
    final error = IntegrityException(
      'SHA-256 $got, the document says ${_expected.sha256}',
    );
    final others = _served.where((p) => p.via != Via.server).toList();
    // What was resumed tells nothing: no telling whether it was what an earlier
    // call left, or a source now.
    if (!_resumed) {
      if (others.isEmpty) {
        throw error;
      }
      // Of several, no telling which one lied: none serves this file again.
      final alone = _served.length == 1;
      for (final place in others) {
        route.failed(place, alone ? error : TransportException('$error'));
      }
    }
    _resumed = false;
    _served.clear();
    _whole = Sha256Sink();
    _size = 0;
    return false;
  }
}
