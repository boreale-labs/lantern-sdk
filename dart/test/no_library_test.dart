// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A server with no library (SPEC.md § 6): it serves homebrew and keeps saves,
// and holds no game.

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/served.dart';

Future<Running> shelf({required bool homebrew}) async {
  final library = MemoryLibrary('/api/lantern', hasLibrary: false);
  if (homebrew) {
    final bytes = blob('night', 64);
    final manifest = [
      ManifestEntry(
        path: '/switch/org.example.nightlight/org.example.nightlight.nro',
        size: 64,
        sha256: '0' * 64,
      ),
    ];
    await library.addHomebrew(
      Homebrew(
        id: 'org.example.nightlight',
        platform: 'switch',
        name: 'Night Light',
        version: '1',
        build: 1,
        package: Package(
          file: 'package',
          format: 'nro',
          size: bytes.length,
          sha256: LibraryFile.fromBytes(bytes).sha256,
          manifestSha256: manifestDigest(manifest),
          manifest: manifest,
        ),
      ),
      {'package': LibraryFile.fromBytes(bytes)},
    );
  }
  final running = await start(library: library, public: true);
  addTearDown(running.stop);
  return running;
}

void main() {
  // L-6-1, L-6-2, L-6-4
  test('no library: its routes are 404, homebrew files are served', () async {
    final running = await shelf(homebrew: true);
    final hello = await raw(running, 'GET', '/.well-known/lantern');
    final features = hello.json['features']! as Map<String, Object?>;
    for (final family in ['library', 'changes', 'sections']) {
      expect(features[family], 0, reason: family);
    }
    expect(features['homebrew'], 1);
    for (final path in ['apps', 'changes', 'sections']) {
      final reply = await raw(running, 'GET', '/api/lantern/v1/$path');
      expect(reply.status, 404, reason: path);
    }
    final entry = await raw(
      running,
      'GET',
      '/api/lantern/v1/homebrew/org.example.nightlight',
      headers: {'Lantern-Platform': 'switch'},
    );
    final package = entry.json['package']! as Map<String, Object?>;
    final file = Uri.parse(package['file']! as String).path;
    expect((await raw(running, 'GET', file)).status, 200);
    expect((await raw(running, 'HEAD', file)).status, 200);
  });

  test('no file when no family names one', () async {
    final running = await shelf(homebrew: false);
    final reply = await raw(running, 'GET', '/api/lantern/v1/files/f_nothing');
    expect(reply.status, 404);
  });
}
