// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// One of the processes that make the same new files at the same moment
// (store_file_test.dart): it says it is ready, reads when to start, and keeps
// an item in each file.

import 'dart:convert';
import 'dart:io';

import 'together.dart';

Future<void> main(List<String> arguments) async {
  final [folder, name] = arguments;
  warmUp();
  stdout.writeln('ready');
  final start = await stdin
      .transform(utf8.decoder)
      .transform(const LineSplitter())
      .first;
  openTogether(folder, name, int.parse(start));
}
