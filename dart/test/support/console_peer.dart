// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Another console that has a library's files (SPEC.md § 19.4): it gives one to
// who holds a grant of its server's, or a permit that its Holder admits (§ 27.4),
// its chunk index too, and its card (§ 27.5).

import 'dart:convert';
import 'dart:io';
import 'dart:math' show max, min;
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';

import '../../example/_demo_library.dart' show demoBase, demoUid;

/// The `uid` a [ConsolePeer] announces.
const String consoleUid = '6b0e2f7a-4c1d-4e5b-9a38-7d2c5f1e0b94';

/// The console.
final class ConsolePeer {
  /// The bytes it has, by SHA-256.
  final Map<String, Uint8List> files = {};

  /// Their chunk indexes.
  final Map<String, Uint8List> indexes = {};

  /// The grant keys it knows, by its servers' `uid`.
  final Map<String, String> keys;

  /// The requests a second that it answers to one address.
  final int rate;

  /// Admits who holds a permit; `null` for a peer that takes none.
  Holder? holder;

  /// Its server's word for its certificate, when its [holder] keeps none.
  String? card;

  final Map<String, int> _asked = {};
  final Stopwatch _second = Stopwatch()..start();

  ConsolePeer._(this.keys, this.rate);

  /// A peer that has every app of [library], and their chunk indexes.
  static Future<ConsolePeer> of(
    LanternLibrary library,
    SigningKey grants, {
    int rate = 30,
  }) async {
    final peer = ConsolePeer._({demoUid: toBase64(grants.publicKey)}, rate);
    for (final app in await library.apps()) {
      final file = await library.file(app.file.split('/').last);
      final data = BytesBuilder();
      await file.open(0, file.size).forEach(data.add);
      peer.files[app.sha256] = data.takeBytes();
      final index = await library.chunks(app.sha256);
      if (index != null) {
        peer.indexes[app.sha256] = index;
      }
    }
    return peer;
  }

  static ServerReply _answer(int status, String kind, List<int> body) =>
      ServerReply(
        status,
        Headers.of({'Content-Type': kind, 'Content-Length': '${body.length}'}),
        BytesBody(Uint8List.fromList(body)),
      );

  static ServerReply _refuse(int status, String code) {
    final reply = _answer(
      status,
      'application/problem+json',
      utf8.encode(
        jsonEncode({
          'schema': 1,
          'type': 'about:blank',
          'title': code,
          'status': status,
          'code': code,
        }),
      ),
    );
    if (status == 429) {
      reply.headers.set('Retry-After', '1');
    }
    return reply;
  }

  // The bytes that a Range of one part asks; null without one to serve.
  static (int, int)? _part(String? header, int size) {
    final m = RegExp(r'^bytes=(\d*)-(\d*)$').firstMatch(header ?? '');
    if (m == null || size == 0) {
      return null;
    }
    final last = int.tryParse(m[2]!);
    final start = int.tryParse(m[1]!);
    if (start == null) {
      return last == null ? null : (max(0, size - last), size - 1);
    }
    final end = min(last ?? size - 1, size - 1);
    return start <= end ? (start, end) : null;
  }

  /// A file as it is, or the part of it that is asked.
  static ServerReply serve(
    String? range,
    String sha,
    Uint8List data, {
    required bool index,
  }) {
    final kind = index ? 'application/json' : 'application/octet-stream';
    final part = _part(range, data.length);
    final ServerReply reply;
    if (part == null) {
      reply = _answer(200, kind, data);
    } else {
      final (start, end) = part;
      reply = _answer(206, kind, data.sublist(start, end + 1));
      reply.headers.set('Content-Range', 'bytes $start-$end/${data.length}');
    }
    if (!index) {
      reply.headers.set('Repr-Digest', formatDigest(sha)!);
    }
    return reply;
  }

  bool _busy(String address) {
    if (_second.elapsedMilliseconds >= 1000) {
      _second.reset();
      _asked.clear();
    }
    return (_asked[address] = (_asked[address] ?? 0) + 1) > rate;
  }

  Future<ServerReply> _route(ServerRequest request) async {
    if (_busy(request.remote ?? '')) {
      return _refuse(429, 'slow_down');
    }
    const v1 = '$demoBase/v1/';
    final path = request.path.startsWith(v1)
        ? request.path.substring(v1.length)
        : '';
    final card = holder?.card ?? this.card;
    if (path == 'offline/cards/$demoUid' && card != null) {
      return _answer(
        200,
        'application/json',
        utf8.encode(jsonEncode({'schema': 1, 'card': card})),
      );
    }
    final index = path.startsWith('chunks/sha256/');
    if (!index && !path.startsWith('blobs/sha256/')) {
      return _refuse(404, 'not_found');
    }
    final sha = path.split('/').last;
    if (holder != null && request.headers.contains(permitHeader)) {
      final refused = await holder!.refuse(request, sha);
      if (refused != null) {
        return refused;
      }
    } else {
      final grant = await verifyGrant(
        request.headers[grantHeader] ?? '',
        keys,
        DateTime.now().millisecondsSinceEpoch ~/ 1000,
      );
      if (grant?.sha256 != sha) {
        return _refuse(403, 'forbidden');
      }
    }
    final data = (index ? indexes : files)[sha];
    return data == null
        ? _refuse(404, 'not_found')
        : serve(request.headers['Range'], sha, data, index: index);
  }

  /// The answer to a `GET` or a `HEAD`.
  Future<ServerReply> handle(ServerRequest request) async {
    final reply = await _route(request);
    if (holder != null) {
      reply.headers.set('Date', holder!.date);
    }
    return request.method == 'HEAD'
        ? ServerReply(reply.status, reply.headers)
        : reply;
  }

  /// Listens over plain HTTP, on loopback.
  Future<HttpServer> listen() async {
    final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    Future<void> answer(HttpRequest request) async {
      final headers = Headers();
      request.headers.forEach((name, all) => headers.set(name, all.join(', ')));
      final reply = await handle(
        ServerRequest(
          method: request.method,
          path: request.uri.path,
          query: request.uri.query,
          headers: headers,
          remote: request.connectionInfo?.remoteAddress.address,
        ),
      );
      final out = request.response..statusCode = reply.status;
      for (final (name, value) in reply.headers.entries) {
        out.headers.set(name, value);
      }
      if (request.method != 'HEAD') {
        out.add(await reply.bytes());
      }
      await out.close();
    }

    http.listen((request) => answer(request).onError((_, _) {}));
    return http;
  }

  /// Answers the datagrams that ask for peers (SPEC.md § 19.5), for one that
  /// listens on [port] in plain HTTP.
  static Future<RawDatagramSocket> announce(int port) async {
    final socket = await RawDatagramSocket.bind(
      InternetAddress.loopbackIPv4,
      0,
    );
    final said = utf8.encode(
      jsonEncode({
        'schema': 1,
        'lantern': 'peer',
        'uid': consoleUid,
        'name': 'Attic',
        'port': port,
        'tls': false,
        'base': demoBase,
        'slots': 2,
        'servers': [demoUid],
      }),
    );
    socket.listen((event) {
      final asked = event == RawSocketEvent.read ? socket.receive() : null;
      if (asked == null) {
        return;
      }
      if (jsonDecode(utf8.decode(asked.data)) case {
        'lantern': 'discover',
        'peers': true,
      }) {
        socket.send(said, asked.address, asked.port);
      }
    });
    return socket;
  }
}
