// Android's local DSH and agent gateway both use fetch. The HTTP proxy policy
// may replace the global Undici dispatcher after boot, so choose a transport
// per request and leave other origins and explicit dispatchers alone.
import { X509Certificate } from 'node:crypto';
import { constants, readFileSync } from 'node:fs';

function relayCa(file, origin) {
  try {
    const raw = readFileSync(file, { encoding: 'utf8', flag: constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK });
    const der = JSON.parse(raw)[origin];
    if (typeof der === 'string') return new X509Certificate(Buffer.from(der, 'base64')).toString();
  } catch (error) {
    // A missing or unreadable snapshot must never turn into unverified TLS.
    if (error.code !== 'ENOENT') throw new Error('Cannot read relay trust settings', { code: 'ERR_RELAY_TRUST' });
  }
}

async function relayDispatcher(url, ca) {
  const [{ Agent, ProxyAgent, Dispatcher1Wrapper }, { proxyRouteFor }] = await Promise.all([
    import('../dsh/node_modules/undici/index.js'),
    import('../dsh/node_modules/@deepseek-ai/dsh-http-proxy/lib/index.js'),
  ]);
  const route = proxyRouteFor(url);
  // requestTls is for the target, never the CONNECT proxy.
  const agent = route.proxied
    ? new ProxyAgent({ uri: route.proxy, requestTls: { ca } })
    : new Agent({ connect: { ca } });
  // Node 24's built-in fetch still speaks dispatcher v1. Undici 8 only
  // applies this adapter automatically for the global dispatcher.
  return new Dispatcher1Wrapper(agent);
}

export function withRelayTrust(fetch, file) {
  return async function relayFetch(input, init) {
    const url = URL.parse(input instanceof Request ? input.url : input);
    if (url?.protocol !== 'https:' || init?.dispatcher) return fetch(input, init);
    const ca = relayCa(file, url.origin);
    if (!ca) return fetch(input, init);

    // A new pool makes replacement/removal effective even with keep-alive or
    // TLS resumption. close() drains a streaming response without aborting it.
    const dispatcher = await relayDispatcher(url, ca);
    try {
      const redirect = init?.redirect ?? (input instanceof Request ? input.redirect : undefined);
      return await fetch(input instanceof Request ? input : url, {
        ...init, dispatcher, redirect: redirect === 'manual' ? 'manual' : 'error',
      });
    } finally {
      void dispatcher.close().catch(() => {});
    }
  };
}
