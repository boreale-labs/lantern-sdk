// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The system version an app asks of the device (SPEC.md § 6.1, Annex A.1): the
// test vectors of `vectors/min-system.json`, and the check that comes before
// a download (L-6.1-8, L-6.1-9).

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';

Map<String, Object?> vectors() {
  final file = File('../spec/vectors/min-system.json');
  if (!file.existsSync()) {
    throw StateError('git submodule update --init');
  }
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

void main() {
  final doc = vectors();
  final cases = (doc['cases']! as List<Object?>).cast<Map<String, Object?>>();

  test('a packed RequiredSystemVersion reads as its dotted version', () {
    for (final p
        in (doc['packing']! as List<Object?>).cast<Map<String, Object?>>()) {
      expect(
        systemVersionFromPacked(p['value']! as int),
        p['version'],
        reason: '${p['value']}',
      );
    }
  });

  group('the decision and its words (L-6.1-8, L-6.1-9)', () {
    for (final c in cases) {
      test('${c['name']}', () {
        // A min_system the model cannot read is read as none: the app is
        // installed as it would be without the field
        final app = App.fromJson({
          'id': 'a_sys',
          'platform': 'switch',
          'title_id': '0100ABCD00010000',
          'app_id': '0100ABCD00010000',
          'type': 'base',
          'version_code': 0,
          'size': 100,
          'format': 'nsp',
          'sha256': '0' * 64,
          'file': 'x',
          'min_system': ?(c['app']! as Map<String, Object?>)['min_system'],
        });
        final want = app.minSystem;
        final found = checkMinSystem(want, c['device'] as String?);
        expect(found.decision.name, c['decision']);
        expect(found.says, c['says']);
      });
    }
  });

  group('before the download', () {
    App app(bool exact) => App.fromJson({
      'id': 'a_sys',
      'platform': 'switch',
      'title_id': '0100ABCD00010000',
      'app_id': '0100ABCD00010000',
      'type': 'base',
      'version_code': 0,
      'size': 0,
      'format': 'nsp',
      'sha256': '0' * 64,
      'file': 'x',
      'min_system': {'version': '18.1.0', 'exact': exact},
    });

    test('says so, and goes on or stops as the user answers', () async {
      final said = <String>[];
      await checkSystemBeforeDownload(app(false).minSystem, '17.0.2', (
        c,
      ) async {
        said.add(c.says);
        return null;
      });
      expect(said, ['system 18.1.0 or later; this device has 17.0.2']);
      await expectLater(
        checkSystemBeforeDownload(
          app(false).minSystem,
          '17.0.2',
          (_) async => false,
        ),
        throwsA(isA<SystemTooOldException>()),
      );
    });

    test(
      'with no one to ask, a floor goes on and an exact version stops',
      () async {
        await checkSystemBeforeDownload(app(false).minSystem, '17.0.2', null);
        await expectLater(
          checkSystemBeforeDownload(app(true).minSystem, '17.0.2', null),
          throwsA(isA<SystemTooOldException>()),
        );
      },
    );

    test(
      'says nothing without the device version, or when it is met',
      () async {
        var asked = false;
        Future<bool?> ask(SystemCheck _) async => asked = true;
        await checkSystemBeforeDownload(app(true).minSystem, null, ask);
        await checkSystemBeforeDownload(app(true).minSystem, 'x.y', ask);
        await checkSystemBeforeDownload(app(true).minSystem, '18.1.0', ask);
        expect(asked, isFalse);
      },
    );

    test('a download stops before a byte is read', () async {
      final script = Scripted((request, _) => throw StateError('no request'));
      final client = Client(
        'https://lib.example.org/api/lantern',
        script,
        options(),
      );
      await expectLater(
        client.downloadApp(app(true), MemorySink(), system: '17.0.0'),
        throwsA(isA<SystemTooOldException>()),
      );
      expect(script.sent, isEmpty);
    });
  });
}
