// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The hybrid post-quantum TLS exchange (SPEC.md § 2, L-2-12, a SHOULD).
//
// `dart:io` takes its TLS from the BoringSSL built into the Dart SDK and has
// no way to set the groups (dart-lang/sdk#63670), so whether the exchange is
// offered is the SDK's. This test runs where CI starts
// `tools/pq-tls-server.sh` (a server that takes only X25519MLKEM768) and sets
// LANTERN_PQ_TLS_URL: a client that does not offer the group fails the
// handshake, so an SDK that loses it turns the job red. (A body is not read:
// `openssl s_server -www` waits for the client's close_notify before it ends
// one.)
//
// Found by this test: Dart 3.10.0, the oldest supported, does not offer the
// group (the handshake is refused); Dart 3.14.2 does. The CI matrix sets the
// variable for the SDKs that do.

import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

void main() {
  final url = Platform.environment['LANTERN_PQ_TLS_URL'];

  test(
    'a transport reaches a server that takes only the hybrid post-quantum '
    'exchange',
    () async {
      final transport = IoTransport(verify: false);
      try {
        final response = await transport.send(
          Request(method: 'GET', url: url!, headers: Headers()),
          timeout: const Duration(seconds: 10),
        );
        expect(response.status, 200);
      } finally {
        transport.close(force: true);
      }
    },
    skip: url == null || url.isEmpty
        ? 'LANTERN_PQ_TLS_URL is not set: no server that takes only '
              'X25519MLKEM768'
        : false,
  );
}
