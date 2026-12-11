import { generateKeyPairSync, sign } from 'node:crypto';
import https from 'node:https';
import http from 'node:http';
import { createSecureContext } from 'node:tls';

// A local certificate built with Node only. The key never leaves this test process.
const der = (tag, ...parts) => {
  const data = Buffer.concat(parts.map(p => Buffer.isBuffer(p) ? p : Buffer.from(p)));
  const n = data.length;
  const length = n < 128 ? Buffer.from([n]) : (() => {
    const bytes = []; let value = n;
    while (value) { bytes.unshift(value & 255); value >>>= 8; }
    return Buffer.from([128 | bytes.length, ...bytes]);
  })();
  return Buffer.concat([Buffer.from([tag]), length, data]);
};
const seq = (...p) => der(0x30, ...p);
const oid = bytes => der(6, Buffer.from(bytes));
const algorithm = seq(oid([42, 134, 72, 134, 247, 13, 1, 1, 11]), der(5, []));
const name = seq(der(0x31, seq(oid([85, 4, 3]), der(12, 'example.com'))));
const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicKey = keys.publicKey.export({ type: 'spki', format: 'der' });
function certificateFor(names) {
const tbs = seq(der(0xa0, der(2, [2])), der(2, [1]), algorithm, name,
  seq(der(0x17, '200101000000Z'), der(0x17, '400101000000Z')), name, publicKey,
  der(0xa3, seq(seq(oid([85, 29, 17]), der(4, seq(...names.map(n => der(0x82, n))))))));
const certificate = seq(tbs, algorithm, der(3, Buffer.concat([Buffer.from([0]), sign('sha256', tbs, keys.privateKey)])));
return `-----BEGIN CERTIFICATE-----\n${certificate.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}
const cert = certificateFor(['example.com', 'www.example.com']);
const key = keys.privateKey.export({ type: 'pkcs8', format: 'pem' });

export const goodHeaders = {
  'content-type': 'text/html; charset=utf-8',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=()'
};
export async function fixture(t, { html = '<h1>Local site</h1>', routes = {}, records = {}, addresses = [[93, 184, 216, 34].join('.')], headStatus, delay = 0, wwwOnlyCertificate = false, certificateNames, plainRoutes = {}, plainClosed = false } = {}) {
  const requests = [], queries = [];
  let active = 0, peak = 0;
  const handler = (req, res) => {
    requests.push({ method: req.method, path: req.url, userAgent: req.headers['user-agent'], host: req.headers.host, encrypted: !!req.socket.encrypted });
    active++; peak = Math.max(peak, active); res.on('close', () => active--);
    let route = routes[req.url];
    if (!route) route = req.url === '/' ? { status: 200, headers: goodHeaders, body: html }
      : req.url === '/.well-known/security.txt' ? { status: 200, body: 'Contact: mailto:security@example.com\nExpires: 2039-01-01T00:00:00Z\n' }
      : { status: 200, body: 'ok' };
    if (!req.socket.encrypted) { if (plainClosed) { req.socket.destroy(); return; } route = plainRoutes[req.headers.host] ?? { status: 301, headers: { location: 'https://example.com/' }, body: '' }; }
    const respond = () => { if (!res.destroyed) { res.writeHead(req.method === 'HEAD' && headStatus ? headStatus : route.status, route.headers ?? {}); res.end(route.body ?? ''); } };
    if (delay || route.delay) setTimeout(respond, route.delay ?? delay).unref(); else respond();
  };
  const serverCert = certificateNames ? certificateFor(certificateNames) : cert;
  const wwwCert = wwwOnlyCertificate ? certificateFor(['www.example.com']) : serverCert;
  const secure = https.createServer({ key, cert: serverCert, SNICallback: (host, cb) => cb(null, createSecureContext({ key, cert: host === 'www.example.com' ? wwwCert : serverCert })) }, handler), plain = http.createServer(handler);
  await Promise.all([secure, plain].map(server => new Promise(resolve => server.listen(0, [127, 0, 0, 1].join('.'), resolve))));
  t.after(async () => { secure.closeAllConnections(); plain.closeAllConnections(); await Promise.all([secure, plain].map(s => new Promise(resolve => s.close(resolve)))); });
  const defaults = {
    'MX:example.com': [{ exchange: 'mail.example.com', priority: 10 }],
    'TXT:example.com': [['v=spf1 -all']],
    'TXT:_dmarc.example.com': [['v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:reports@example.com']],
    'TXT:google._domainkey.example.com': [['v=DKIM1; k=rsa; p=' + publicKey.toString('base64')]]
  };
  const missing = () => Object.assign(new Error('No records'), { code: 'ENODATA' });
  const resolver = {
    async resolve4(host) { queries.push(`A:${host}`); return addresses.filter(a => !a.includes(':')); },
    async resolve6(host) { queries.push(`AAAA:${host}`); return addresses.filter(a => a.includes(':')); },
    async resolveMx(host) { const k = `MX:${host}`; queries.push(k); const r = { ...defaults, ...records }[k]; if (r instanceof Error) throw r; if (!r) throw missing(); return r; },
    async resolveTxt(host) { const k = `TXT:${host}`; queries.push(k); const r = { ...defaults, ...records }[k]; if (r instanceof Error) throw r; if (!r) throw missing(); return r; }
  };
  const connect = (url, options, callback) => {
    const tls = url.protocol === 'https:';
    return (tls ? https : http).request({ ...options, headers: { ...options.headers, host: url.host }, hostname: [127, 0, 0, 1].join('.'), port: (tls ? secure : plain).address().port,
      path: `${url.pathname}${url.search}`, servername: url.hostname, ca: url.hostname === 'www.example.com' ? wwwCert : serverCert, lookup: undefined }, callback);
  };
  return { resolver, connect, requests, queries, peak: () => peak };
}
