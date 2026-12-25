// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A [LanternServer] as a `shelf` handler: mount it where the application
/// serves, behind whatever middleware it uses, over TLS or not (SPEC.md § 2).
///
/// ```dart
/// final handler = lanternHandler(server);
/// await shelf_io.serve(handler, '127.0.0.1', 8090);
/// ```
library;

import 'dart:io' as io;
import 'dart:typed_data';

import 'package:shelf/shelf.dart' as shelf;

import 'server.dart';
import 'src/transport.dart' show Headers;

/// The handler that answers every request [server] owns ([LanternServer.owns])
/// and passes the others on, as `Response.notFound` does: put it first in a
/// `Cascade` to let the application answer the rest.
///
/// [secure] says whether the requests came over TLS (a proxy that ends it
/// says so by `X-Forwarded-Proto`, which this handler does not read: say it).
///
/// [trustedProxies] are the networks of the reverse proxies in front of the
/// server (`['10.0.0.0/8']`): the limits by address then count a client by its
/// `X-Forwarded-For` address, as far as these proxies vouch for it
/// ([TrustedProxies]). None by default.
shelf.Handler lanternHandler(
  LanternServer server, {
  bool? secure,
  Iterable<String> trustedProxies = const [],
}) {
  final proxies = TrustedProxies(trustedProxies);
  return (shelf.Request request) async {
    if (!server.owns(request.requestedUri.path)) {
      return shelf.Response.notFound('Not found');
    }
    final (body, fault) = await readRequestBody(
      server,
      request.read(),
      declared: request.contentLength,
    );
    final reply = await server.handle(
      _asked(request, proxies, secure, body: body, fault: fault),
    );
    // Part of the body is still on the wire: answer, then hang up
    return _answered(reply, hangUp: fault != null);
  };
}

/// For a handler of the application's own, before it answers: `null` when
/// [family] (one of the handshake's features) goes on, else the answer to
/// return, the 503 of the server's maintenance or the 401 of a token it does not
/// know ([LanternServer.checkOpen], with [file] and [length] too). The request's
/// body is left unread. [secure] and [trustedProxies] are as in
/// [lanternHandler].
///
/// ```dart
/// Future<shelf.Response> covers(shelf.Request request) async =>
///     await checkOpen(server, request, 'library') ?? await answer(request);
/// ```
Future<shelf.Response?> checkOpen(
  LanternServer server,
  shelf.Request request,
  String family, {
  String? file,
  int length = 0,
  bool? secure,
  Iterable<String> trustedProxies = const [],
}) async {
  final reply = await server.checkOpen(
    _asked(request, TrustedProxies(trustedProxies), secure),
    family,
    file: file,
    length: length,
  );
  return reply == null ? null : _answered(reply);
}

ServerRequest _asked(
  shelf.Request request,
  TrustedProxies proxies,
  bool? secure, {
  Uint8List? body,
  BodyFault? fault,
}) {
  final headers = Headers();
  // Every value of a repeated header, not the one `headers` joins with ", "
  request.headersAll.forEach((name, values) {
    for (final value in values) {
      headers.add(name, value);
    }
  });
  final info = request.context['shelf.io.connection_info'];
  final (remote, :shared) = proxies.caller(
    info is io.HttpConnectionInfo ? info.remoteAddress.address : null,
    headers,
  );
  return ServerRequest(
    method: request.method,
    path: request.requestedUri.path,
    query: request.requestedUri.query,
    headers: headers,
    body: body,
    bodyFault: fault,
    secure: secure ?? request.requestedUri.scheme == 'https',
    remote: remote,
    remoteShared: shared,
  );
}

shelf.Response _answered(ServerReply reply, {bool hangUp = false}) =>
    shelf.Response(
      reply.status,
      headers: <String, String>{
        for (final (name, value) in reply.headers.entries) name: value,
        if (hangUp) 'connection': 'close',
      },
      body: switch (reply.body) {
        EmptyBody() => null,
        BytesBody(:final bytes) => bytes,
        StreamBody(:final stream) || LiveBody(:final stream) => stream,
      },
    );
