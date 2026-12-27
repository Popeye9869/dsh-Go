import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

const _channel = MethodChannel('dsh/runtime');

/// A trust decision covers one HTTPS origin. URL paths are deliberately
/// omitted: TLS verifies the peer before sending the HTTP path.
String? relayOrigin(String address) {
  final url = Uri.tryParse(address.trim());
  if (url == null ||
      url.scheme != 'https' ||
      url.userInfo.isNotEmpty ||
      url.host.isEmpty ||
      url.host.contains('%') ||
      url.port < 1 ||
      url.port > 65535) {
    return null;
  }
  return url.origin;
}

class RelayCertificate {
  RelayCertificate(this.origin, Map<Object?, Object?> data)
    : subject = data['subject']! as String,
      ca = data['ca']! as bool,
      expires = DateTime.fromMillisecondsSinceEpoch(data['expires']! as int),
      der = data['der']! as Uint8List;

  final String origin;
  final String subject;
  final bool ca;
  final DateTime expires;
  final Uint8List der;

  String get fingerprint =>
      sha256.convert(der).bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join(':').toUpperCase();

  static Future<List<RelayCertificate>> list() async {
    final entries = await _channel.invokeListMethod<Map>('relayCertificate', {'operation': 'list'});
    return [for (final data in entries!) RelayCertificate(data['origin'] as String, data)];
  }

  static Future<RelayCertificate> inspect(String origin, Uint8List bytes) async {
    final data = await _channel.invokeMapMethod<Object?, Object?>('relayCertificate', {
      'operation': 'inspect',
      'bytes': bytes,
    });
    return RelayCertificate(origin, data!);
  }

  Future<void> save() =>
      _channel.invokeMethod('relayCertificate', {'operation': 'save', 'origin': origin, 'bytes': der});

  Future<void> remove() => _channel.invokeMethod('relayCertificate', {'operation': 'remove', 'origin': origin});
}

Future<Uint8List?> _lookup(String origin) =>
    _channel.invokeMethod<Uint8List>('relayCertificate', {'operation': 'lookup', 'origin': origin});

http.Client modelHttpClient() => Platform.isAndroid ? RelayModelClient(_lookup) : http.Client();

/// Tavern creates a client for each model operation. Keep custom roots out
/// of the default context and never follow a redirect using a relay's CA.
class RelayModelClient extends http.BaseClient {
  RelayModelClient(this.lookup);

  final Future<Uint8List?> Function(String origin) lookup;
  final _clients = <http.Client>[];
  bool _closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final url = request.url;
    final der = url.scheme == 'https' ? await lookup(url.origin) : null;
    if (_closed) throw http.ClientException('Client closed', url);
    final http.Client client;
    if (der == null) {
      client = http.Client();
    } else {
      final pem = '-----BEGIN CERTIFICATE-----\n${base64Encode(der)}\n-----END CERTIFICATE-----\n';
      final context = SecurityContext()..setTrustedCertificatesBytes(ascii.encode(pem));
      client = IOClient(HttpClient(context: context));
      request.followRedirects = false;
    }
    _clients.add(client);
    return client.send(request);
  }

  @override
  void close() {
    _closed = true;
    for (final client in _clients) {
      client.close();
    }
    _clients.clear();
  }
}
