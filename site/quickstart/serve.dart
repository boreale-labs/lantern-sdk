import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/shelf.dart';
import 'package:shelf/shelf_io.dart' as shelf;

Future<void> main() async {
  final library = MemoryLibrary('/api/lantern')
    ..addAppBytes(
      App(
        id: '',
        name: 'Frost Garden',
        platform: 'switch',
        titleId: '0100ABCD00010000',
        appId: '0100ABCD00010000',
        type: 'base',
        versionCode: 0,
        size: 0,
        format: 'nsp',
        sha256: '',
        file: '',
      ),
      utf8.encode('a made-up game'),
    );
  final server = LanternServer(
    library,
    ServerOptions(
      uid: '3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f',
      name: 'My shelf',
    ),
  );
  await shelf.serve(lanternHandler(server), '127.0.0.1', 8080);
}
