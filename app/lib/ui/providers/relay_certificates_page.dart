import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../l10n/l10n.dart';
import '../../runtime/relay_certificates.dart';
import '../../state/android_features.dart';
import '../common/app_dialog.dart';
import '../settings/settings_widgets.dart';
import '../shell/page_frame.dart';
import '../theme/app_icons.dart';
import 'provider_widgets.dart';

class RelayCertificatesTile extends ConsumerWidget {
  const RelayCertificatesTile({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (ref.watch(operatingSystemProvider) != 'android') return const SizedBox.shrink();
    return SettingsSection(
      children: [
        SettingsTile(
          icon: AppIcons.lock,
          title: context.l10n.relayCertificates,
          onTap: () => Navigator.of(context).push(RelayCertificatesPage.route()),
        ),
      ],
    );
  }
}

class RelayCertificatesPage extends StatefulWidget {
  const RelayCertificatesPage({super.key, this.address = ''});

  static Route<void> route([String address = '']) =>
      MaterialPageRoute<void>(builder: (_) => RelayCertificatesPage(address: address));

  final String address;

  @override
  State<RelayCertificatesPage> createState() => _RelayCertificatesPageState();
}

class _RelayCertificatesPageState extends State<RelayCertificatesPage> {
  late final _address = TextEditingController(text: relayOrigin(widget.address) ?? '');
  List<RelayCertificate> _certificates = [];
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _run(_reload);
  }

  @override
  void dispose() {
    _address.dispose();
    super.dispose();
  }

  Future<void> _reload() async {
    _certificates = await RelayCertificate.list();
  }

  Future<void> _run(Future<void> Function() action) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await action();
    } catch (e) {
      if (!mounted) return;
      final l10n = context.l10n;
      _error = switch (e) {
        PlatformException(code: 'relay_certificate_invalid') || FormatException() => l10n.relayCertificateError,
        PlatformException(code: 'relay_certificate_time') => l10n.relayTimeError,
        _ => l10n.relayStorageError,
      };
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pick() async {
    final origin = relayOrigin(_address.text);
    if (origin == null) {
      _error = context.l10n.relayAddressError;
      return;
    }
    FocusScope.of(context).unfocus();
    final file = await FilePicker.pickFile();
    if (file == null || !mounted) return;
    final bytes = BytesBuilder(copy: false);
    await for (final chunk in file.readAsByteStream()) {
      if (bytes.length + chunk.length > 65536) {
        if (mounted) _error = context.l10n.relayFileHint;
        return;
      }
      bytes.add(chunk);
    }
    if (!mounted) return;
    final certificate = await RelayCertificate.inspect(origin, bytes.takeBytes());
    if (!mounted) return;
    final replacing = _certificates.any((c) => c.origin == origin);
    if (!await _confirm(certificate, replacing ? context.l10n.relayReplace : context.l10n.relayTrust) || !mounted) {
      return;
    }
    await certificate.save();
    if (!mounted) return;
    _address.clear();
    await _reload();
  }

  Future<bool> _confirm(RelayCertificate cert, String action, {bool remove = false}) async {
    final l10n = context.l10n;
    return await showAppDialog<bool>(
          context: context,
          builder: (dialog) => AlertDialog(
            scrollable: true,
            title: Text(action),
            content: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 12,
              children: [
                Text(cert.origin, style: Theme.of(context).textTheme.titleMedium),
                Text(remove ? l10n.relayRemoveHint : l10n.relayVerifyHint),
                Text(cert.subject),
                Text(_summary(cert)),
                SelectableText(
                  'SHA-256\n${cert.fingerprint}',
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                ),
              ],
            ),
            actions: [
              TextButton(onPressed: () => Navigator.pop(dialog, false), child: Text(l10n.commonCancel)),
              FilledButton(onPressed: () => Navigator.pop(dialog, true), child: Text(action)),
            ],
          ),
        ) ??
        false;
  }

  String _summary(RelayCertificate cert) {
    final l10n = context.l10n;
    final date = MaterialLocalizations.of(context).formatCompactDate(cert.expires);
    return '${cert.ca ? 'CA' : l10n.relayServerCert} · ${l10n.relayExpiry(date)}';
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return AppPage.list(
      title: l10n.relayCertificates,
      children: [
        SettingsSection(
          footer: Text(l10n.relayTrustHint),
          children: [
            FormFieldGroup(
              children: [
                FormFieldBlock(
                  label: 'Base URL',
                  error: _error,
                  helper: l10n.relayFileHint,
                  child: TextField(
                    controller: _address,
                    enabled: !_busy,
                    keyboardType: TextInputType.url,
                    autocorrect: false,
                    onChanged: (_) {
                      if (_error != null) setState(() => _error = null);
                    },
                    decoration: const InputDecoration(hintText: 'https://relay.example.com:8443/v1'),
                  ),
                ),
              ],
            ),
            SettingsTile(icon: AppIcons.add, title: l10n.relayImport, onTap: _busy ? null : () => _run(_pick)),
          ],
        ),
        if (_certificates.isNotEmpty)
          SettingsSection(
            title: l10n.relayTrustedHosts,
            children: [
              for (final cert in _certificates)
                SettingsTile(
                  title: cert.origin,
                  subtitle: _summary(cert),
                  trailing: IconButton(
                    tooltip: l10n.commonDelete,
                    icon: const Icon(AppIcons.delete),
                    onPressed: _busy
                        ? null
                        : () => _run(() async {
                            if (!await _confirm(cert, l10n.commonDelete, remove: true)) return;
                            await cert.remove();
                            if (mounted) await _reload();
                          }),
                  ),
                  onTap: _busy
                      ? null
                      : () {
                          _address.text = cert.origin;
                          showAppDialog<void>(
                            context: context,
                            builder: (dialog) => AlertDialog(
                              scrollable: true,
                              title: Text(cert.origin),
                              content: SelectableText(
                                '${cert.subject}\n${_summary(cert)}\n\nSHA-256\n${cert.fingerprint}',
                              ),
                              actions: [
                                TextButton(onPressed: () => Navigator.pop(dialog), child: Text(l10n.commonClose)),
                              ],
                            ),
                          );
                        },
                ),
            ],
          ),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 32),
          child: Text(l10n.relayScope, style: Theme.of(context).textTheme.bodySmall),
        ),
      ],
    );
  }
}
