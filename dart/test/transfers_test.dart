// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What slows a download (SPEC.md § 5.10, § 6.7, vectors/transfers.json), and
// the Lantern-Pace of a server.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/served.dart';

final Map<String, Object?> _vectors =
    jsonDecode(File('../spec/vectors/transfers.json').readAsStringSync())
        as Map<String, Object?>;

List<Map<String, Object?>> _cases(String key) {
  final cases = (_vectors[key]! as List<Object?>).cast<Map<String, Object?>>();
  expect(cases, isNotEmpty);
  return cases;
}

Duration _time(Object? seconds) =>
    Duration(microseconds: ((seconds! as num) * 1e6).round());

Download _done(Object? measured, [String week = '2026-W52']) {
  final d = measured! as Map<String, Object?>;
  final spent = d['spent']! as Map<String, Object?>;
  final (link, storage) = (d['link'] as String?, d['storage'] as String?);
  return Download(
    bytes: d['bytes']! as int,
    lasted: _time(d['seconds']),
    spent: {
      for (final MapEntry(:key, :value) in spent.entries)
        SlowCause.values.byName(key): _time(value),
    },
    week: week,
    link: link == null ? null : TransferLink.values.byName(link),
    bars: d['bars'] as int?,
    storage: storage == null ? null : TransferStorage.values.byName(storage),
  );
}

final DateTime _thursday = DateTime(2026, 12, 24);

/// What a server with [pace] answers to a request for its first file.
Future<Raw> _ask(
  Pacer pace, {
  bool token = true,
  String method = 'GET',
  String? range,
  List<Object>? errors,
}) async {
  final library = await demoLibrary();
  final running = await start(
    library: library,
    pairs: true,
    public: true,
    pace: pace,
    onError: (_, error) => errors?.add(error),
  );
  addTearDown(running.stop);
  const secret = 'fictional-token-of-mila-0123456789abcdef';
  running.tokens.insert(
    tokenHash(secret),
    TokenRecord(
      id: 'd_1',
      account: 'mila',
      device: 'console',
      scopes: const ['library'],
      created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
    ),
  );
  return raw(
    running,
    method,
    (await library.apps()).first.file,
    headers: {
      'Origin': demoOrigin,
      if (token) 'Authorization': 'Bearer $secret',
      'Range': ?range,
    },
  );
}

void main() {
  // L-6.7-7
  test('the vectors of the header', () {
    for (final c in _cases('pace')) {
      final pace = Pace.parse(c['value'] as String?);
      expect(
        pace == null
            ? null
            : {
                'word': pace.word.name,
                'on': ?pace.on?.name,
                'for': ?pace.endsIn?.inSeconds,
              },
        c['reads'],
        reason: '${c['name']}',
      );
    }
  });

  // L-5.10-62
  test('the vectors of the causes', () {
    for (final c in _cases('causes')) {
      expect(
        _done(c['download']).slowedBy?.name,
        c['cause'],
        reason: '${c['name']}',
      );
    }
  });

  // L-5.10-60 L-5.10-61
  test('the vectors of the sections', () {
    for (final c in _cases('sections')) {
      final made = transfersSection([
        for (final d in c['downloads']! as List<Object?>) _done(d),
      ], _thursday);
      expect(made.toJson(), {
        'first_week': '2026-W49',
        'last_week': '2026-W52',
        'groups': c['groups'],
      }, reason: '${c['name']}');
    }
  });

  // L-5.10-63
  test('the vectors of what a server receives', () {
    for (final c in _cases('received')) {
      Object? read() => readTelemetry({
        'consent': 'A' * 16,
        'uses': ['view'],
        'app': {'name': 'Shelf', 'version': '1.0'},
        'transfers': c['transfers'],
      }).transfers?.toJson();
      if (c['kept'] case final Object kept) {
        expect(read(), kept, reason: '${c['name']}');
      } else {
        expect([c['status'], c['code']], [400, 'bad_request']);
        expect(read, throwsA(isA<DocumentException>()), reason: '${c['name']}');
      }
    }
  });

  test('a header is read as it was written', () {
    for (final (pace, value) in const [
      (Pace.busy(), 'busy'),
      (Pace.cold(), 'cold'),
      (Pace.limited(), 'limited'),
      (Pace.limited(on: PaceOn.device), 'limited;on=device'),
      (
        Pace.limited(on: PaceOn.account, endsIn: Duration(days: 7)),
        'limited;on=account;for=604800',
      ),
    ]) {
      expect(pace.value, value);
      expect(Pace.parse(value), pace);
      expect(Pace.parse(value).hashCode, pace.hashCode);
    }
    for (final ends in const [
      Duration.zero,
      Duration(milliseconds: 900),
      Duration(days: 7, seconds: 1),
    ]) {
      expect(() => Pace.limited(endsIn: ends).value, throwsRangeError);
    }
  });

  test('a section covers this week and the three before, over a new year', () {
    const measured = {
      'bytes': 1000000000,
      'seconds': 100,
      'spent': {'network': 90},
    };
    final kept = [
      for (final week in ['2026-W48', '2026-W49', '2026-W52'])
        _done(measured, week),
    ];
    expect(transfersSection(kept, _thursday).groups.single.downloads, 2);
    final next = transfersSection(kept, DateTime(2027, 1, 5));
    expect(
      (next.firstWeek, next.lastWeek, next.groups.single.downloads),
      ('2026-W51', '2027-W01', 1),
    );
  });

  test('the bytes waited for count as what the server said', () {
    expect(SlowCause.of(null), SlowCause.network);
    expect(SlowCause.of(const Pace.limited()), SlowCause.limited);
    expect(SlowCause.of(const Pace.busy()), SlowCause.busy);
    expect(SlowCause.of(const Pace.cold()), SlowCause.cold);
  });

  // L-5.10-4
  test('it leaves for a user who agreed to it alone', () {
    const app = ClientApp(name: 'ExampleShelf', version: '2.7.0');
    final section = transfersSection(const [], _thursday);
    for (final agreed in [true, false]) {
      final telemetry = const HandshakeTelemetry(
        sections: ['system', 'transfers'],
        uses: ['view'],
      );
      final kept = TelemetryPlan(
        telemetry,
        null,
      ).answered(sections: ['system', if (agreed) 'transfers'], uses: ['view']);
      final made = TelemetryPlan(
        telemetry,
        null,
        kept,
      ).document(app, transfers: section)!;
      expect(made.transfers?.toJson(), agreed ? section.toJson() : null);
      expect(made.refused, agreed ? isEmpty : ['transfers']);
    }
  });

  group('a server that says what slows a file', () {
    const limited = Pace.limited(
      on: PaceOn.account,
      endsIn: Duration(hours: 1),
    );

    // L-6.7-1
    test('with the file or a part of it, and to a page too', () async {
      final asked = <PaceQuery>[];
      Future<Pace?> pace(PaceQuery query) async {
        asked.add(query);
        return limited;
      }

      for (final (range, status) in [(null, 200), ('bytes=0-9', 206)]) {
        final got = await _ask(pace, range: range);
        expect(got.status, status);
        expect(got.headers['lantern-pace'], 'limited;on=account;for=3600');
        expect(
          got.headers['access-control-expose-headers'],
          contains(paceHeader),
        );
      }
      final query = asked.first;
      expect(query.sha256, hasLength(64));
      expect(query.size, isPositive);
      expect(
        (query.account, query.deviceId, query.address),
        ('mila', 'd_1', '127.0.0.1'),
      );
    });

    // L-6.7-3
    test('whose limit it is, to nobody without a token', () async {
      final got = await _ask((_) => limited, token: false);
      expect(got.status, 200);
      expect(got.headers['lantern-pace'], 'limited;for=3600');
    });

    // L-6.7-2
    test('nothing for a HEAD, nor when nothing slows', () async {
      final head = await _ask((_) => fail('asked'), method: 'HEAD');
      expect(head.headers, isNot(contains('lantern-pace')));
      final free = await _ask((_) => null);
      expect(free.headers, isNot(contains('lantern-pace')));
    });

    test('one that fails costs no file; a problem is the answer', () async {
      for (final pace in <Pacer>[
        (_) => throw StateError('no meter'),
        (_) => const Pace.limited(endsIn: Duration.zero),
      ]) {
        final errors = <Object>[];
        final got = await _ask(pace, errors: errors);
        expect(got.status, 200);
        expect(got.headers, isNot(contains('lantern-pace')));
        expect(errors, hasLength(1));
      }
      final later = await _ask(
        (_) =>
            throw ServerProblem(429, 'slow_down', 'Later.')
              ..headers.add(('Retry-After', '30')),
      );
      expect((later.status, later.headers['retry-after']), (429, '30'));
    });
  });
}
