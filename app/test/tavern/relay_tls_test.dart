// Keep these out of the widget suite: the widget binding replaces HTTP.
import 'dart:io';
import 'dart:typed_data';

import 'package:dsh_app/runtime/relay_certificates.dart';
import 'package:dsh_app/tavern/tavern_channels.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Tavern discovers models over signed TLS and never reuses a trust decision across ports', () async {
    final dir = await Directory.systemTemp.createTemp('relay-tls-');
    addTearDown(() => dir.delete(recursive: true));
    Future<void> openssl(List<String> args) async {
      final result = await Process.run('openssl', args, workingDirectory: dir.path);
      expect(result.exitCode, 0, reason: result.stderr.toString());
    }

    await openssl([
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=Test',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
      '-addext',
      'basicConstraints=CA:FALSE',
      '-keyout',
      'key.pem',
      '-out',
      'cert.pem',
    ]);
    await openssl(['x509', '-in', 'cert.pem', '-outform', 'DER', '-out', 'cert.der']);
    final context = SecurityContext()
      ..useCertificateChain('${dir.path}/cert.pem')
      ..usePrivateKey('${dir.path}/key.pem');
    var redirected = false;
    Future<String> listen() async {
      final server = await HttpServer.bindSecure(InternetAddress.loopbackIPv4, 0, context);
      addTearDown(() => server.close(force: true));
      server.listen((request) async {
        if (request.uri.path == '/redirect') {
          await request.response.redirect(Uri.parse('/elsewhere'));
        } else {
          if (request.uri.path == '/elsewhere') redirected = true;
          request.response.write('{"data":[{"id":"test-model"}]}');
          await request.response.close();
        }
      });
      return 'https://127.0.0.1:${server.port}';
    }

    final origin = await listen();
    final other = await listen();
    Uint8List? trusted;
    final client = RelayModelClient((address) async => address == origin ? trusted : null);
    addTearDown(client.close);
    await expectLater(client.get(Uri.parse(origin)), throwsA(isA<HandshakeException>()));
    trusted = await File('${dir.path}/cert.der').readAsBytes();
    expect(await fetchTavernModels('$origin/v1', null, client: client), ['test-model']);
    expect((await client.get(Uri.parse('$origin/redirect'))).statusCode, HttpStatus.movedTemporarily);
    expect(redirected, isFalse);
    await expectLater(client.get(Uri.parse(other)), throwsA(isA<HandshakeException>()));
    trusted = null;
    await expectLater(client.get(Uri.parse(origin)), throwsA(isA<HandshakeException>()));
  });
}
