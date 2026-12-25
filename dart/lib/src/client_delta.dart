// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// The most that an interrupted call left which is read again as a seed, held in
/// memory as they are.
const int _leftoverLimit = 256 << 20;

/// What a differential download saved (SPEC.md § 22.3).
final class DeltaReport {
  /// The bytes taken from the seeds.
  final int reused;

  /// The bytes read, in [ranges] ranges.
  final int read;

  /// The ranges read.
  final int ranges;

  /// The file's size.
  final int size;

  /// A report.
  const DeltaReport({
    required this.reused,
    required this.read,
    required this.ranges,
    required this.size,
  });
}

/// Differential updates (SPEC.md § 22): a file put together from the bytes the
/// client holds of an older version and the ranges of the new one it lacks,
/// each chunk and then the whole file checked before anything is kept.
extension ClientDeltas on Client {
  /// The bytes of the index [chunks] names (SPEC.md § 22.1), which
  /// [readChunkIndex] then checks. The index is on the server's origin.
  Future<Uint8List> _chunkIndexBytes(ChunksRef chunks) async {
    final target = _onOriginUrl(chunks.url, 'a chunk index');
    final reply = await _send(
      _Call('chunk index', '')
        ..url = target
        ..file = true,
    );
    if (reply.body.length > chunkIndex) {
      throw DocumentException('more than $chunkIndex bytes', 'chunk index');
    }
    return reply.body;
  }

  /// The index [chunks] names, checked (L-22.3-1).
  Future<ChunkList> _chunkIndex(ChunksRef chunks, Expected expected) async =>
      readChunkIndex(
        await _chunkIndexBytes(chunks),
        chunks,
        expected.sha256,
        expected.size,
      );

  /// [_chunkIndex], a maintenance waited for as [ClientOptions.onMaintenance]
  /// says.
  Future<ChunkList> _awaitedIndex(ChunksRef chunks, Expected expected) async {
    while (true) {
      try {
        return await _chunkIndex(chunks, expected);
      } on ProblemException catch (error) {
        if (!_inMaintenance(error)) {
          rethrow;
        }
        final target = _join(chunks.url, 'a chunk index');
        await _waitOver(expected.sha256, target, error);
      }
    }
  }

  /// The answer of the server for the file's bytes [start] to [end],
  /// inclusive, checked but for its body.
  Future<Response> _openRange(
    String target,
    Expected expected,
    int start,
    int end,
  ) async {
    final call = _Call('file', '')
      ..url = target
      ..headers.addAll([
        ('Range', 'bytes=$start-$end'),
        ('Accept', '*/*'),
        if (_queues(target)) (queueHeader, queueCanWait),
      ]);
    final request = await _prepare(call, target);
    final response = await transport.send(request, timeout: _options.timeout);
    _lastSpki = response.spki;
    if (response.status >= 300) {
      Uint8List body;
      try {
        body = await readBody(response.body, _errorBody, 'file');
      } on LanternException {
        body = Uint8List(0);
      }
      throw _fileRefusal(
        target,
        'file',
        response.status,
        response.headers,
        body,
      );
    }
    try {
      _checkRange(target, response, expected, start, end);
    } on LanternException {
      _drop(response);
      rethrow;
    }
    return response;
  }

  /// Saves the file at [url] into [sink] as [download] does, taking from
  /// [seeds], the bytes the caller holds of older versions, each chunk of the
  /// file's index ([chunks], SPEC.md § 22.3) it finds there, and reading the
  /// others as ranges of the file. Each chunk, and then the file, is checked
  /// before the sink commits.
  ///
  /// The whole file is read instead (L-22.3-4), and `null` is returned, when
  /// the client cannot use an index: the file has none, the server withdrew
  /// the family, the index is not usable, no chunk was found in the seeds, or
  /// a range or a chunk failed. Nothing of a failed attempt stays in the sink. A
  /// server that asks to come back later than the client waits is asked for
  /// nothing more: its error is thrown.
  ///
  /// With [sources], what the seeds lack, or the whole file, is read where
  /// [ClientSources.downloadVia] reads: the mirrors the server names in the
  /// file's grant (§ 19.7), the peers, the file's [mirrors], and last the
  /// server. A source that fails a range is left for this file.
  ///
  /// A maintenance of the server (SPEC.md § 4.4) is none of these: it is waited
  /// for as [ClientOptions.onMaintenance] says, and its error is thrown
  /// otherwise. What was put together then stays in the sink, which counts as one
  /// more seed of the next call. This device's turn (§ 25) is waited for as
  /// [ClientOptions.onQueue] says, the same.
  ///
  /// Throws as [download] does, when the whole file is read; a
  /// [PinMismatchException] or an [InsecureTransportException] at once.
  Future<DeltaReport?> downloadWithSeeds(
    String url,
    ChunksRef? chunks,
    Expected expected,
    DownloadSink sink,
    List<Uint8List> seeds, {
    Sources? sources,
    List<Mirror> mirrors = const <Mirror>[],
  }) => _told(() async {
    Future<DeltaReport?> whole() async {
      Future<void> read() async {
        if (sources == null) {
          await _download(url, sink, expected);
        } else {
          await _downloadVia(url, mirrors, expected, sink, sources, chunks);
        }
      }

      final held = await sink.heldSize() > 0;
      try {
        await read();
      } on IntegrityException {
        if (!held) {
          rethrow;
        }
        // What an earlier call left was not the file's: the sink is clean now
        await read();
      }
      return null;
    }

    if (chunks == null || seeds.isEmpty) {
      return whole();
    }
    if (_hello == null) {
      await handshake();
    }
    if (_hello?.features['deltas'] == 0) {
      return whole();
    }
    final ChunkList index;
    try {
      index = await _awaitedIndex(chunks, expected);
    } on PinMismatchException {
      rethrow;
    } on InsecureTransportException {
      rethrow;
    } on _Stopped {
      rethrow;
    } on Exception catch (error) {
      if (_inMaintenance(error)) {
        rethrow;
      }
      return whole(); // no index a client can use (L-22.3-4)
    }
    final leftover = await _leftover(sink, expected.size);
    try {
      final report = await _deltaAttempt(
        url,
        index,
        expected,
        sink,
        [...seeds, ?leftover],
        sources,
        mirrors,
      );
      if (report != null) {
        return report;
      }
    } on PinMismatchException {
      rethrow;
    } on InsecureTransportException {
      rethrow;
    } on Object catch (error) {
      // A source or a chunk failed: what was written is dropped, and the file
      // is read whole (L-22.3-4), unless that would do no better
      if (_inMaintenance(error) || _isQueued(error)) {
        rethrow; // what is there is a seed of the next call
      }
      if (error is _Stopped || isLater(error)) {
        await sink.reset();
        rethrow;
      }
      await sink.reset();
    }
    return whole();
  });

  /// What an interrupted call left in the sink of a file of [size] bytes: its
  /// chunks are checked as any seed's.
  Future<Uint8List?> _leftover(DownloadSink sink, int size) async {
    final held = await sink.heldSize();
    if (held == 0 || held > min(size, _leftoverLimit)) {
      return null;
    }
    final bytes = BytesBuilder();
    await sink.held().forEach(bytes.add);
    return bytes.takeBytes();
  }

  /// One attempt: `null` when it finds nothing to reuse.
  Future<DeltaReport?> _deltaAttempt(
    String url,
    ChunkList index,
    Expected expected,
    DownloadSink sink,
    List<Uint8List> seeds,
    Sources? sources,
    List<Mirror> mirrors,
  ) async {
    final plan = deltaPlan(index, seeds);
    final reused = plan
        .where((p) => p.piece.fromSeed)
        .fold<int>(0, (sum, p) => sum + p.length);
    if (reused == 0) {
      return null;
    }
    final reading = _reading(
      url,
      mirrors,
      expected,
      sources ?? const Sources(),
      sources == null ? _noGrant : await _grantFor(expected, sources),
    );
    await sink.reset();
    var read = 0;
    var ranges = 0;
    await assemble(
      index,
      seeds,
      plan,
      (start, end) async {
        final data = await _readPart(reading, index, start, end);
        ranges++;
        read += data.length;
        return data;
      },
      (piece) => sink.append(piece),
      expected.sha256,
      expected.size,
    );
    await sink.commit();
    return DeltaReport(
      reused: reused,
      read: read,
      ranges: ranges,
      size: expected.size,
    );
  }

  /// The file's bytes [start] to [end], inclusive, by a route: each chunk is
  /// checked as it comes, and a source that fails is left for the next one,
  /// which is asked for the rest alone.
  Future<Uint8List> _readPart(
    _Reading reading,
    ChunkList index,
    int start,
    int end,
  ) async {
    final data = BytesBuilder(copy: false);
    final reader = FileReader.part(
      reading.expected,
      index,
      start,
      end + 1,
      reading.route,
      reading.tuning,
    );
    await reading.read(reader, (chunk) async => data.add(chunk));
    return data.takeBytes();
  }

  /// An app's file saved with the chunks [seeds] hold of an older version (see
  /// [downloadWithSeeds]). The system is checked before the chunk index is
  /// read, as [downloadApp] does.
  ///
  /// [system] is the device's system version, dotted, in the profile's
  /// numbering (`17.0.2`): with it, an app that asks for a newer system
  /// (`min_system`, SPEC.md § 6.1) is checked before anything is downloaded
  /// (L-6.1-8) and [onSystem] is told, with both versions; it answers `false`
  /// to stop. With none, a floor goes on and an exact version is refused
  /// (L-6.1-9). Throws a [SystemTooOldException] for an app not downloaded.
  /// [sources]: where to read from before the server.
  Future<DeltaReport?> downloadAppWithSeeds(
    App app,
    DownloadSink sink,
    List<Uint8List> seeds, {
    String? system,
    SystemAsk? onSystem,
    Sources? sources,
  }) async {
    await checkSystemBeforeDownload(app.minSystem, system, onSystem);
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadWithSeeds(
      app.file,
      app.chunks,
      Expected(sha256: app.sha256, size: app.size),
      sink,
      seeds,
      sources: sources,
      mirrors: app.mirrors ?? const <Mirror>[],
    );
  }

  /// A homebrew package's file saved with the chunks [seeds] hold of an older
  /// version, after the checks of [checkPackage] (manifest, signature) and
  /// before a byte is written. [sources]: where to read from before the server.
  ///
  /// Throws a [DocumentException] or an [IntegrityException] from the
  /// package's checks, then as [downloadWithSeeds].
  Future<DeltaReport?> downloadPackageWithSeeds(
    Homebrew entry,
    Package package,
    DownloadSink sink,
    List<Uint8List> seeds, {
    Sources? sources,
  }) async {
    await checkPackage(entry, package);
    if (package.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadWithSeeds(
      package.file,
      package.chunks,
      Expected(sha256: package.sha256, size: package.size),
      sink,
      seeds,
      sources: sources,
      mirrors: package.mirrors ?? const <Mirror>[],
    );
  }
}
