import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';

Future<void> main() async {
  final transport = IoTransport();
  final library = await StaticLibrary.open(
    TransportSource(transport, 'https://lantern.boreale.dev/demo/'),
  );
  print(library.handshake.name);
  for (final app in await library.apps('switch')) {
    print('${app.type} ${app.name}');
  }
  transport.close();
}
