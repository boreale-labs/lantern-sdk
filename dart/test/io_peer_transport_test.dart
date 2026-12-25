// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The transport to peers over real TLS (SPEC.md § 19.6): the certificate is
// read after the handshake alone, and a request goes only over a connection
// whose certificate is the one allowed.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

Future<ProcessResult> openssl(List<String> args) async {
  try {
    return await Process.run('openssl', args);
  } on ProcessException {
    return ProcessResult(0, 127, '', 'no openssl');
  }
}

/// A self-signed certificate and its key, in [dir]; `null` without openssl.
Future<(String, String)?> certificate(Directory dir, String name) async {
  final cert = '${dir.path}/$name.pem';
  final key = '${dir.path}/$name.key';
  final made = await openssl([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-nodes', '-days', '2', '-subj', '/CN=peer.example.org', //
    '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', key, '-out', cert,
  ]);
  return made.exitCode == 0 ? (cert, key) : null;
}

void main() {
  late Directory dir;
  late HttpServer server;
  late String url;
  late String spki;
  late String cert;
  late String other;
  var ready = false;

  setUpAll(() async {
    dir = await Directory.systemTemp.createTemp('lantern-peer-');
    final a = await certificate(dir, 'a');
    final b = await certificate(dir, 'b');
    if (a == null || b == null) {
      return;
    }
    final context = SecurityContext()
      ..useCertificateChain(a.$1)
      ..usePrivateKey(a.$2);
    server = await HttpServer.bindSecure('127.0.0.1', 0, context);
    server.listen((request) {
      request.response
        ..write('hello')
        ..close();
    });
    url = 'https://127.0.0.1:${server.port}/lantern';
    spki = spkiSha256Pem(File(a.$1).readAsStringSync());
    cert = a.$1;
    other = spkiSha256Pem(File(b.$1).readAsStringSync());
    ready = true;
  });

  tearDownAll(() async {
    if (ready) {
      await server.close(force: true);
    }
    await dir.delete(recursive: true);
  });

  Request get() => Request(method: 'GET', url: '$url/x', headers: Headers());

  test('shows the key of the certificate, whoever vouches for it', () async {
    if (!ready) {
      markTestSkipped('openssl is not here');
      return;
    }
    expect(await IoPeerTransport().presentedKey(url), spki);
  });

  test('sends nothing over a key that was not allowed', () async {
    if (!ready) {
      markTestSkipped('openssl is not here');
      return;
    }
    final transport = IoPeerTransport();
    await expectLater(
      transport.send(get(), timeout: const Duration(seconds: 5)),
      throwsA(isA<TransportException>()),
    );
    transport.allowKey(url, other);
    await expectLater(
      transport.send(get(), timeout: const Duration(seconds: 5)),
      throwsA(isA<LanternException>()),
    );
  });

  test('sends over the key that was allowed', () async {
    if (!ready) {
      markTestSkipped('openssl is not here');
      return;
    }
    final transport = IoPeerTransport()..allowKey(url, spki);
    final answer = await transport.send(
      get(),
      timeout: const Duration(seconds: 5),
    );
    expect(answer.status, 200);
    expect(utf8.decode(await readBody(answer.body, 100, 'body')), 'hello');
  });

  // L-27.6-8: a mirror without a key of the server's is signed for by the one it
  // shows, which a `HEAD` gives
  test('a mirror that a CA vouches for shows its key', () async {
    if (!ready) {
      markTestSkipped('openssl is not here');
      return;
    }
    final transport = IoSourceTransport(ca: [File(cert).readAsBytesSync()]);
    addTearDown(() => transport.close(force: true));
    final answer = await transport.send(
      Request(method: 'HEAD', url: '$url/x', headers: Headers()),
      timeout: const Duration(seconds: 5),
    );
    expect((answer.status, answer.spki), (200, spki));
  });

  test('a server that never answers is given up in time', () async {
    final hole = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    hole.listen((_) {}); // its handshake never ends
    addTearDown(hole.close);
    final transport = IoTransport();
    addTearDown(() => transport.close(force: true));
    final clock = Stopwatch()..start();
    await expectLater(
      transport.send(
        Request(
          method: 'GET',
          url: 'https://127.0.0.1:${hole.port}/x',
          headers: Headers(),
        ),
        timeout: const Duration(milliseconds: 300),
      ),
      throwsA(isA<TransportException>()),
    );
    expect(clock.elapsed, lessThan(const Duration(seconds: 10)));
  });

  test('an address that does not speak TLS gives no key', () async {
    await expectLater(
      IoPeerTransport(
        timeout: const Duration(seconds: 2),
      ).presentedKey('https://127.0.0.1:1/lantern'),
      throwsA(isA<TransportException>()),
    );
  });
}
