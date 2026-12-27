// Run with DSH_PREFIX pointing at the Android build's dsh-prefix. Exercise
// the packaged import paths, real TLS and Node's own fetch, without the Internet.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer as createProxy } from 'node:http';
import { createServer } from 'node:https';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { withRelayTrust } from '../boot/relay-trust.mjs';

test('plain HTTP, an empty store and an explicit dispatcher keep the original fetch', async () => {
  const passthrough = withRelayTrust((url, init) => [url, init], '/does-not-exist');
  const init = { dispatcher: {}, redirect: 'manual' };
  for (const url of ['http://localhost/', 'https://example.com/']) {
    assert.deepEqual(await passthrough(url), [url, undefined]);
    assert.deepEqual(await passthrough(url, init), [url, init]);
  }
});

const prefix = process.env.DSH_PREFIX;
test('Android relay trust stays on the selected origin across renewal, redirection and removal', {
  skip: !prefix && 'set DSH_PREFIX to the installed DSH tree',
}, async t => {
  const root = mkdtempSync(join(tmpdir(), 'dsh-relay-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const file = join(root, 'trust.json');
  const module = join(root, 'dsh-go', 'relay-trust.mjs');
  mkdirSync(join(root, 'dsh-go'));
  symlinkSync(resolve(prefix), join(root, 'dsh'), 'dir');
  copyFileSync(new URL('../boot/relay-trust.mjs', import.meta.url), module);
  const relay = (await import(pathToFileURL(module))).withRelayTrust(fetch, file);
  const run = (...args) => execFileSync('openssl', args, { cwd: root, stdio: 'pipe' });
  const read = name => readFileSync(join(root, name));
  const anchor = name => new X509Certificate(read(name + '.crt')).raw.toString('base64');
  const keypair = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'];
  run('req', '-x509', ...keypair, '-days', '2', '-subj', '/CN=Test CA', '-addext', 'basicConstraints=critical,CA:TRUE',
    '-keyout', 'ca.key', '-out', 'ca.crt');
  run('req', '-x509', ...keypair, '-days', '2', '-subj', '/CN=Self', '-addext', 'basicConstraints=CA:FALSE',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', 'self.key', '-out', 'self.crt');
  function issue(name, ip, days = '1') {
    writeFileSync(join(root, 'ext'), 'subjectAltName=IP:' + ip + ',DNS:relay.test\n');
    run('req', '-new', ...keypair, '-subj', '/CN=Test', '-keyout', name + '.key', '-out', 'server.csr');
    run('x509', '-req', '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
      '-days', days, '-extfile', 'ext', '-out', name + '.crt');
  }
  issue('first', '127.0.0.1');
  issue('renewal', '127.0.0.1');
  issue('wrong-host', '127.0.0.2');
  issue('expired', '127.0.0.1', '0');
  const credentials = name => ({ key: read(name + '.key'), cert: read(name + '.crt') });
  let redirects = 0;
  async function listen(callback) {
    const server = createServer(credentials('first'), callback);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => { server.closeAllConnections(); server.close(); });
    return [server, 'https://127.0.0.1:' + server.address().port];
  }
  const [, other] = await listen((_, res) => { redirects++; res.end(); });
  const [server, origin] = await listen((req, res) => {
    if (req.url === '/v1/models') return res.end(JSON.stringify({ data: [{ id: 'relay-model' }] }));
    if (req.url === '/redirect') return res.writeHead(307, { Location: other }).end();
    res.write('hello');
    setImmediate(() => res.end(' stream'));
  });
  const set = name => writeFileSync(file, JSON.stringify(name ? { [origin]: anchor(name) } : {}));
  const ok = async () => assert.equal(await (await relay(new Request(origin + '/stream'))).text(), 'hello stream');
  await assert.rejects(relay(origin));
  set('ca');
  await ok();
  await assert.rejects(fetch(origin));
  await assert.rejects(relay(other));
  await assert.rejects(relay(origin + '/redirect'));
  assert.equal((await relay(origin + '/redirect', { redirect: 'manual' })).status, 307);
  assert.equal(redirects, 0);
  server.setSecureContext(credentials('renewal'));
  await ok();
  for (const name of ['wrong-host', 'expired', 'self']) {
    server.setSecureContext(credentials(name));
    await assert.rejects(relay(origin));
  }
  set('self');
  await ok();
  // The agent channel probe uses global fetch with manual redirects.
  const { listChannelModels } = await import('../bridge/dsh-go-bridge/lib/agents/channels.js');
  const probe = () => listChannelModels({ endpoints: { openai: origin + '/v1' }, key: 'test' });
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = relay;
  assert.deepEqual(await probe(), ['relay-model']);
  set(null);
  await assert.rejects(probe(), /unreachable/);
  await assert.rejects(relay(origin));

  // DSH bypasses loopback. A reserved test name sent through our local
  // CONNECT tunnel exercises the real proxy policy without a DNS lookup.
  const proxy = createProxy();
  let tunnels = 0;
  proxy.on('connect', (request, client, head) => {
    assert.equal(request.url, 'relay.test:443');
    tunnels++;
    const peer = connect(server.address().port, '127.0.0.1', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      peer.write(head);
      client.pipe(peer).pipe(client);
    });
    client.on('close', () => peer.destroy());
  });
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  t.after(() => proxy.close());
  const { installProxyFromEnvironment } = await import(pathToFileURL(join(root,
    'dsh/node_modules/@deepseek-ai/dsh-http-proxy/lib/index.js')));
  const env = new Map([['HTTPS_PROXY', { value: 'http://127.0.0.1:' + proxy.address().port }]]);
  const dispose = await installProxyFromEnvironment(env, assert.fail);
  t.after(dispose);
  server.setSecureContext(credentials('renewal'));
  writeFileSync(file, JSON.stringify({ 'https://relay.test': anchor('ca') }));
  assert.equal(await (await relay('https://relay.test/stream')).text(), 'hello stream');
  assert.equal(tunnels, 1);
});
