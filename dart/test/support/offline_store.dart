// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What a store of permits does, whatever keeps it (SPEC.md § 27): the same test
// for the one in memory and for the one in a file (dart/sqlite).

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

(String, int?, String, String, int, int, String) _whole(StoredPermit p) =>
    (p.device, p.id, p.platform ?? '', p.key, p.iat, p.exp, p.root);

(String, String, int) _card(StoredCard c) => (c.peer, c.device, c.exp);

void _same(Withdrawn found, int iat, Map<String, int> k, Map<String, int> f) {
  expect((found.iat, found.keys.length), (iat, k.length));
  expect(found.keys, k);
  expect(found.files, f);
}

/// Checks the stores that [open] gives, a new one each time.
Future<void> checkOfflineStore(OfflineStore Function() open) async {
  final one = '11' * 32;
  final two = '22' * 32;
  final listed = [one, two];
  final permit = StoredPermit(
    device: 'd_1',
    key: 'k1',
    iat: 1000,
    exp: 2000,
    root: 'aa' * 32,
  );
  final other = StoredPermit(
    device: 'd_2',
    platform: 'switch',
    key: 'k2',
    iat: 1000,
    exp: 2000,
    root: permit.root,
  );

  // A permit is followed until it is dropped (L-27.3-2)
  var store = open();
  await store.change((state) {
    expect(state.permits(), isEmpty);
    expect(state.files(permit.root), isEmpty);
    state
      ..add(permit, listed)
      ..add(other, listed);
  });
  await store.change((state) {
    final kept = state.permits();
    expect(kept, hasLength(2));
    expect(kept[0].id, greaterThanOrEqualTo(1));
    expect(kept[1].id, greaterThan(kept[0].id));
    final first = permit.copyWith(id: kept[0].id);
    final second = other.copyWith(id: kept[1].id);
    expect(kept.map(_whole), [_whole(first), _whole(second)]);
    state.dropPermit(first);
    expect(state.permits().map(_whole), [_whole(second)]);
    expect(state.files(permit.root), listed);
    state.dropPermit(second);
    expect(state.permits(), isEmpty);
    expect(state.files(permit.root), isEmpty);
    state.add(permit, const []);
    expect(
      state.permits().single.id,
      greaterThan(second.id),
      reason: 'an id is never given twice',
    );
  });

  // What is withdrawn is put later, never earlier (L-27.3-2, L-27.3-4)
  await open().change((state) {
    _same(state.withdrawn(), 0, {}, {});
    state
      ..withdraw(Withdrawn(iat: 10, keys: const {'k1': 10}, files: {one: 5}))
      ..withdraw(const Withdrawn(iat: 12, keys: {'k1': 9, 'k2': 12}));
    expect(state.withdrawn().keys['k1'], 10);
    state.forgetWithdrawn(13, 5);
    expect(state.withdrawnAt(), 12);
    state.forgetWithdrawn(13, 11);
    expect(state.withdrawnAt(), 13);
    _same(state.withdrawn(), 13, {'k2': 12}, {});
  });

  // A change that fails leaves nothing
  store = open();
  await expectLater(
    () async => store.change((state) {
      state
        ..add(permit, listed)
        ..withdraw(const Withdrawn(iat: 10, keys: {'k1': 10}))
        ..keepCard(const StoredCard(peer: 'p1', device: 'd_1', exp: 100));
      throw StateError('no');
    }),
    throwsStateError,
  );
  await store.change((state) {
    expect(state.permits(), isEmpty);
    expect(state.cards(), isEmpty);
    expect(state.files(permit.root), isEmpty);
    expect(state.withdrawnAt(), 0);
  });

  // Cards, and an account's value (L-27.5-2, L-27.1-4)
  await open().change((state) {
    for (final (peer, exp) in [('p2', 100), ('p1', 100), ('p1', 200)]) {
      state.keepCard(StoredCard(peer: peer, device: 'd_1', exp: exp));
    }
    expect(state.cards().map(_card), [('p1', 'd_1', 200), ('p2', 'd_1', 100)]);
    state.dropCard('p1');
    expect(state.cards().map(_card), [('p2', 'd_1', 100)]);
    expect(state.account('lea', 'a_1'), 'a_1');
    expect(state.account('lea', 'a_2'), 'a_1');
    expect(state.account('ada', 'a_3'), 'a_3');
    state.forgetAccount('lea');
    expect(state.account('lea', 'a_4'), 'a_4');
  });
}
