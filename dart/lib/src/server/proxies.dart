// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The address of a client behind reverse proxies. The limits of pairing, of
/// event streams and of remembered signatures count by address: behind a proxy
/// the connection's address is the proxy's, so every client would share one
/// allowance. `X-Forwarded-For` is believed only from the proxies the operator
/// names, and only as far as they vouch for it (the rightmost address no
/// trusted proxy owns): a client's own header never chooses its address.
library;

import 'dart:io' as io;
import 'dart:typed_data';

import '../discovery.dart' show isLocalAddress;
import '../error.dart';
import '../limits.dart' show clip;
import '../transport.dart' show Headers;

/// An IPv4-mapped IPv6 address as the IPv4 one, any other as it is.
Uint8List _plain(Uint8List raw) =>
    raw.length == 16 &&
        raw.take(10).every((b) => b == 0) &&
        raw[10] == 0xff &&
        raw[11] == 0xff
    ? raw.sublist(12)
    : raw;

/// The bytes of the address in [text], which may have a port, brackets or a
/// zone; `null` for anything else.
Uint8List? _address(String text) {
  var address = text.trim();
  final end = address.indexOf(']');
  if (address.startsWith('[') && end > 0) {
    address = address.substring(1, end);
  } else if (':'.allMatches(address).length == 1) {
    address = address.substring(0, address.indexOf(':'));
  }
  final zone = address.indexOf('%');
  final parsed = io.InternetAddress.tryParse(
    zone < 0 ? address : address.substring(0, zone),
  );
  return parsed == null ? null : _plain(parsed.rawAddress);
}

String _text(Uint8List raw) => io.InternetAddress.fromRawAddress(raw).address;

/// The networks (`10.0.0.0/8`, `192.0.2.7`, `::1`) of the proxies in front of
/// the server.
final class TrustedProxies {
  final List<(Uint8List, int)> _networks;

  /// The proxies of [networks]. Throws a [DocumentException] for one that is
  /// not an address or a network.
  TrustedProxies([Iterable<String> networks = const []])
    : _networks = [for (final network in networks) _network(network)];

  static (Uint8List, int) _network(String network) {
    final parts = network.split('/');
    final raw = parts.first.contains('%')
        ? null
        : io.InternetAddress.tryParse(parts.first)?.rawAddress;
    final most = (raw?.length ?? 0) * 8;
    final bits = switch (parts) {
      [_] => most,
      [_, final text] when RegExp(r'^\d{1,3}$').hasMatch(text) => int.parse(
        text,
      ),
      _ => -1,
    };
    if (raw == null || bits < 0 || bits > most) {
      throw DocumentException(
        '"${clip(network, 80)}" is not an address or a network, such as '
            '10.0.0.0/8',
        'trusted_proxies',
      );
    }
    final plain = _plain(raw);
    // the addresses compared are IPv4 ones
    return plain.length < raw.length && bits >= 96
        ? (plain, bits - 96)
        : (raw, bits);
  }

  bool _trusts(Uint8List address) => _networks.any((network) {
    final (base, bits) = network;
    if (base.length != address.length) {
      return false;
    }
    for (var i = 0; i * 8 < bits; i++) {
      final left = bits - i * 8;
      final mask = left >= 8 ? 0xff : (0xff << (8 - left)) & 0xff;
      if ((base[i] ^ address[i]) & mask != 0) {
        return false;
      }
    }
    return true;
  });

  /// Who asks, for a connection from [remote], and whether that address is
  /// known to be a proxy's, which many clients share
  /// ([ServerRequest.remoteShared]): `remote` itself, unless it is a trusted
  /// proxy; then the rightmost address of `X-Forwarded-For` that is not a
  /// trusted proxy's, or the proxy's, shared, when there is none or one is
  /// unreadable.
  ///
  /// With no proxy named, a local address that forwards for another is one all
  /// the same: its header is not believed, but it is known to be shared. A
  /// client from outside cannot pass for one, its address not being local. A
  /// connection without an address (a Unix socket) is shared too.
  (String?, {bool shared}) caller(String? remote, Headers headers) {
    final peer = remote == null ? null : _address(remote);
    if (peer == null) {
      return (remote, shared: true);
    }
    final address = _text(peer);
    if (_networks.isEmpty) {
      final forwards =
          headers.contains('X-Forwarded-For') || headers.contains('Forwarded');
      return (address, shared: forwards && isLocalAddress(address));
    }
    if (!_trusts(peer)) {
      return (address, shared: false);
    }
    final hops = [
      for (final (name, value) in headers.entries)
        if (name.toLowerCase() == 'x-forwarded-for') ...value.split(','),
    ];
    for (final hop in hops.reversed) {
      final client = _address(hop);
      if (client == null) {
        break; // not an address: nothing past it can be believed
      }
      if (!_trusts(client)) {
        return (_text(client), shared: false);
      }
    }
    return (address, shared: true);
  }
}
