// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:io';

import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol_sqlite/lantern_protocol_sqlite.dart';

/// How many new files are made together.
const int rounds = 20;

/// Opens a store once, so that SQLite is loaded before the clock starts.
void warmUp() {
  final folder = Directory.systemTemp.createTempSync('lantern-warm');
  SqliteActivity.open('${folder.path}/activity').close();
  folder.deleteSync(recursive: true);
}

/// From [start] (milliseconds of the clock, which every process reads alike),
/// opens a new file of [folder] every 50 ms and keeps the item [name] in it.
void openTogether(String folder, String name, int start) {
  for (var round = 0; round < rounds; round++) {
    final wait = start + 50 * round - DateTime.now().millisecondsSinceEpoch;
    if (wait > 0) {
      sleep(Duration(milliseconds: wait));
    }
    final store = SqliteActivity.open('$folder/$round');
    store.add(
      StoredActivity(
        id: name,
        user: 'lea',
        kind: 'save',
        time: 1,
        device: 'console',
        deviceId: 'd_$name',
      ),
      0,
    );
    store.close();
  }
}
