import 'dart:typed_data';

import 'package:dsh_app/runtime/relay_certificates.dart';
import 'package:dsh_app/state/android_features.dart';
import 'package:dsh_app/ui/providers/relay_certificates_page.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show MethodChannel, PlatformException;
import 'package:flutter_test/flutter_test.dart';

import '../shell/golden_harness.dart' show goldenApp;

final class _File extends PlatformFile {
  _File(this.bytes);
  final Uint8List bytes;

  @override
  Stream<Uint8List> readAsByteStream() async* {
    yield bytes;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => throw UnsupportedError(invocation.memberName.toString());
}

class _Picker extends FilePickerPlatform {
  Uint8List? next;
  int picks = 0;
  @override
  Future<PlatformFile?> pickFile({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    picks++;
    return next == null ? null : _File(next!);
  }
}

void main() {
  test('origin covers one HTTPS host and port, ignoring API paths', () {
    expect(relayOrigin(' HTTPS://Example.COM:443/v1/models '), 'https://example.com');
    expect(relayOrigin('https://[::1]:9443/v1'), 'https://[::1]:9443');
    for (final url in ['http://example.com', 'example.com', 'https://u:p@example.com', 'https://', 'https://a:65536']) {
      expect(relayOrigin(url), isNull, reason: url);
    }
  });

  for (final os in ['android', 'ios', 'ohos']) {
    testWidgets('only Android hosts the relay certificate settings ($os)', (tester) async {
      await tester.pumpWidget(
        goldenApp(
          home: const Scaffold(body: RelayCertificatesTile()),
          brightness: Brightness.light,
          overrides: [operatingSystemProvider.overrideWithValue(os)],
        ),
      );
      expect(find.text('中转 HTTPS 证书'), os == 'android' ? findsOneWidget : findsNothing);
    });
  }

  testWidgets('preview, cancel, confirm, replace and remove on a narrow phone', (tester) async {
    tester.view.physicalSize = const Size(360, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final previous = FilePickerPlatform.instance;
    final picker = _Picker();
    FilePickerPlatform.instance = picker;
    addTearDown(() => FilePickerPlatform.instance = previous);

    const origin = 'https://relay.example:9443';
    final calls = <String>[];
    final writes = <String>[];
    final saved = <Map<String, Object>>[];
    Map<String, Object> describe(Uint8List bytes) => {
      'der': bytes,
      'subject': 'CN=Example',
      'ca': true,
      'expires': DateTime(2040).millisecondsSinceEpoch,
    };
    const channel = MethodChannel('dsh/runtime');
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'relayCertificate');
      final args = call.arguments as Map;
      calls.add(args['operation'] as String);
      switch (args['operation']) {
        case 'list':
          return saved;
        case 'inspect':
          final bytes = args['bytes'] as Uint8List;
          if (bytes.isEmpty) throw PlatformException(code: 'relay_certificate_invalid');
          if (bytes.first == 0) throw PlatformException(code: 'relay_certificate_time');
          return describe(bytes);
        case 'save':
          saved
            ..clear()
            ..add({...describe(args['bytes'] as Uint8List), 'origin': origin});
        case 'remove':
          saved.clear();
        default:
          fail('unknown operation');
      }
      expect(args['origin'], origin);
      writes.add(args['operation'] as String);
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    await tester.pumpWidget(
      goldenApp(
        home: const RelayCertificatesPage(address: '$origin/v1'),
        brightness: Brightness.light,
      ),
    );
    await tester.pumpAndSettle();
    Future<void> tap(Finder finder) async {
      await tester.ensureVisible(finder);
      await tester.pumpAndSettle();
      await tester.tap(finder);
      await tester.pump();
      await tester.pumpAndSettle();
    }

    final pick = find.text('选择证书文件');
    expect(tester.widget<TextField>(find.byType(TextField)).controller!.text, origin);
    await tester.enterText(find.byType(TextField), 'http://relay.example');
    await tap(pick);
    expect(find.textContaining('请输入完整的 HTTPS 地址'), findsOneWidget);
    expect(picker.picks, 0);
    await tester.enterText(find.byType(TextField), origin);
    await tap(pick);
    picker.next = Uint8List(65537);
    await tap(pick);
    expect(find.textContaining('64 KiB'), findsOneWidget);
    expect(calls, ['list'], reason: 'oversized files never reach the platform channel');
    picker.next = Uint8List(0);
    await tap(pick);
    expect(find.textContaining('无法验证'), findsOneWidget);
    picker.next = Uint8List(1);
    await tap(pick);
    expect(find.textContaining('证书尚未生效或已过期'), findsOneWidget);
    picker.next = Uint8List.fromList([1, 2, 3]);
    await tap(pick);
    expect(find.textContaining('SHA-256\n03:90:58:C6:F2:C0:CB:49'), findsOneWidget);
    await tap(find.text('取消'));
    expect(writes, isEmpty);
    await tap(pick);
    await tap(find.widgetWithText(FilledButton, '信任证书'));
    expect(writes, ['save']);
    await tap(find.text(origin));
    await tap(find.text('关闭'));
    expect(tester.widget<TextField>(find.byType(TextField)).controller!.text, origin);
    await tester.enterText(find.byType(TextField), '$origin/v2');
    picker.next = Uint8List.fromList([4]);
    await tap(pick);
    await tap(find.widgetWithText(FilledButton, '替换证书'));
    expect(saved.single['der'], [4]);
    await tap(find.byTooltip('删除'));
    await tap(find.widgetWithText(FilledButton, '删除'));
    expect(writes, ['save', 'save', 'remove']);
    expect(saved, isEmpty);
  });
}
