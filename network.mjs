import { Resolver } from 'node:dns/promises';
import { isIP } from 'node:net';
import https from 'node:https';
import http from 'node:http';
import { domainToASCII } from 'node:url';

export const VERSION = '1.1.0';
export function normalizeDomain(value) {
  if (typeof value !== 'string' || !value || value !== value.trim() || /[/:@\\?#\s]/.test(value)) throw new Error('Supply a domain name only, without a URL or IP address');
  const domain = domainToASCII(value.replace(/\.$/, '').toLowerCase());
  if (!domain || domain.length > 253 || isIP(domain) || !domain.includes('.') || domain.split('.').some(p => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)) || /(?:^|\.)(?:localhost|local|internal|invalid|test|example|onion|arpa)$/.test(domain) || /^\d+$/.test(domain.split('.').at(-1))) throw new Error('Refused private, reserved, invalid, or IP domain');
  return domain;
}
export function publicAddress(address) {
  const family = isIP(address);
  if (family === 4) {
    const [a, b, c] = address.split('.').map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99))) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113));
  }
  if (family === 6) {
    const expanded = new URL(`http://[${address}]/`).hostname.slice(1, -1).toLowerCase();
    // Only ordinary global unicast; exclude transition, protocol-assignment and documentation space.
    const [first, second] = expanded.split(':').map(x => parseInt(x || '0', 16));
    return first >= 0x2000 && first <= 0x3fff && first !== 0x2002 && !(first === 0x2001 && (second <= 0x1ff || second === 0xdb8)) && !(first === 0x3fff && second <= 0xfff);
  }
  return false;
}
const error = (message, code) => Object.assign(new Error(message), { code });
export function createNetwork(domain, options, signal) {
  const ownedResolver = options.resolver ? null : new Resolver({ timeout: 1500, tries: 2 });
  const resolver = options.resolver ?? ownedResolver;
  const timeout = Math.min(options.requestTimeoutMs ?? 8000, 8000);
  const dnsCache = new Map(), addressCache = new Map();
  const requests = [], dnsQueries = [];
  function bounded(work, milliseconds = timeout) {
    return new Promise((resolve, reject) => {
      if (signal.aborted) return reject(error('Whole scan deadline reached', 'SCAN_TIMEOUT'));
      const timer = setTimeout(() => finish(error('Operation exceeded its timeout', 'TIMEOUT')), milliseconds);
      const onAbort = () => finish(error('Whole scan deadline reached', 'SCAN_TIMEOUT'));
      function finish(e, value) { clearTimeout(timer); signal.removeEventListener('abort', onAbort); e ? reject(e) : resolve(value); }
      signal.addEventListener('abort', onAbort, { once: true });
      Promise.resolve().then(work).then(v => finish(null, v), finish);
    });
  }
  function dnsAllowed(host) { return host === domain || host.endsWith(`.${domain}`); }
  async function query(method, rawHost, spfDependency = false) {
    const host = rawHost.toLowerCase().replace(/\.$/, '');
    if (!dnsAllowed(host) && !(spfDependency && ['resolveTxt', 'resolve4', 'resolve6', 'resolveMx'].includes(method))) throw error(`DNS name outside authorized domain: ${host}`, 'DNS_SCOPE');
    const key = `${method}:${host}`;
    if (!dnsCache.has(key)) {
      dnsQueries.push({ method, host, measuredAt: new Date().toISOString() });
      dnsCache.set(key, bounded(() => resolver[method](host)).catch(e => {
        if (['ENODATA', 'ENOTFOUND', 'ENONAME'].includes(e.code)) return [];
        throw e;
      }));
    }
    return dnsCache.get(key);
  }
  function allowed(url) {
    if (!['https:', ...(options.allowHttp ? ['http:'] : [])].includes(url.protocol)) throw error('Plain HTTP is outside this run authorization', 'SCHEME');
    if (![domain, `www.${domain}`].includes(url.hostname) || url.username || url.password || url.port) throw error('URL leaves the scanned domain or its www host, or uses a nonstandard port', 'URL_SCOPE');
  }
  async function addresses(host) {
    if (!addressCache.has(host)) addressCache.set(host, (async () => {
      const answers = await Promise.all([query('resolve4', host), query('resolve6', host)]);
      const list = answers.flat();
      if (!list.length) throw error('No public A or AAAA addresses found', 'NO_ADDRESS');
      if (!list.every(publicAddress)) throw error('Refused private or reserved DNS address', 'PRIVATE_ADDRESS');
      return list.map(address => ({ address, family: isIP(address) }));
    })());
    return addressCache.get(host);
  }
  async function request(url, method = 'GET') {
    allowed(url);
    const started = Date.now();
    const list = await addresses(url.hostname);
    if (signal.aborted) throw error('Whole scan deadline reached', 'SCAN_TIMEOUT');
    return new Promise((resolve, reject) => {
      let req, timer, settled = false;
      let responseEvidence;
      const onAbort = () => finish(error('Whole scan deadline reached', 'SCAN_TIMEOUT'));
      function finish(e, value) {
        if (settled) return; settled = true;
        clearTimeout(timer); signal.removeEventListener('abort', onAbort);
        if (e) { e.response = responseEvidence; req?.destroy(); reject(e); } else resolve(value);
      }
      signal.addEventListener('abort', onAbort, { once: true });
      timer = setTimeout(() => finish(error('Request exceeded 8 second maximum or configured shorter timeout', 'TIMEOUT')), Math.max(1, timeout - (Date.now() - started)));
      const lookup = (_host, opts, cb) => opts?.all ? cb(null, list) : cb(null, list[0].address, list[0].family);
      const requestOptions = { method, agent: false, lookup, signal, headers: { 'User-Agent': 'SiteSecurityCheck/1.0', 'Accept-Encoding': 'identity' } };
      const connect = options.connect ?? ((target, opts, cb) => (target.protocol === 'https:' ? https : http).request(target, opts, cb));
      const entry = { url: url.href, method, measuredAt: new Date().toISOString() }; requests.push(entry);
      try {
        req = connect(url, requestOptions, res => {
          const peer = res.socket.getPeerCertificate?.();
          const certificate = peer && Object.keys(peer).length ? { subject: peer.subject, subjectaltname: peer.subjectaltname, issuer: peer.issuer, valid_from: peer.valid_from, valid_to: peer.valid_to } : null;
          responseEvidence = { url: url.href, statusCode: res.statusCode, headers: res.headers, rawHeaders: res.rawHeaders, certificate, measuredAt: new Date().toISOString() };
          entry.statusCode = res.statusCode;
          let size = 0; const chunks = [];
          if (res.headers['content-encoding'] && res.headers['content-encoding'] !== 'identity') { res.destroy(); return finish(error('Compressed response was not parsed because identity encoding was requested', 'ENCODING')); }
          res.on('data', chunk => { size += chunk.length; if (size > 512 * 1024) { res.destroy(); finish(error('Response exceeded 512 KB body cap', 'BODY_LIMIT')); } else chunks.push(chunk); });
          res.on('end', () => finish(null, { ...responseEvidence, body: Buffer.concat(chunks).toString('utf8'), bytes: size }));
          res.on('error', finish);
          res.on('aborted', () => finish(error('Response body was interrupted', 'BODY_INTERRUPTED')));
        });
        req.on('error', e => {
          if (e.cert) e.certificate = { subject: e.cert.subject, subjectaltname: e.cert.subjectaltname, issuer: e.cert.issuer, valid_from: e.cert.valid_from, valid_to: e.cert.valid_to };
          entry.error = e.code ?? e.message; finish(e);
        });
        req.end();
      } catch (e) { finish(e); }
    });
  }
  async function follow(start, method = 'GET') {
    let url = new URL(start); const chain = []; let secureSeen = url.protocol === 'https:';
    let initialCertificate = null;
    for (let hop = 0; hop <= 5; hop++) {
      let response;
      try { response = await request(url, method); } catch (e) { e.chain = chain; e.initialCertificate = initialCertificate; e.failedUrl = url.href; throw e; }
      if (hop === 0) initialCertificate = response.certificate;
      const item = { url: url.href, statusCode: response.statusCode, location: response.headers.location ?? null, measuredAt: response.measuredAt }; chain.push(item);
      if (![301, 302, 303, 307, 308].includes(response.statusCode)) return { ...response, chain, initialCertificate };
      if (!response.headers.location) throw Object.assign(error('Redirect has no Location header', 'REDIRECT'), { chain, response, initialCertificate });
      let next;
      try { next = new URL(response.headers.location, url); allowed(next); if (secureSeen && next.protocol !== 'https:') throw error('Redirect downgrades HTTPS', 'SCHEME'); }
      catch (cause) { throw Object.assign(error(`Refused redirect: ${cause.message}`, 'REDIRECT'), { chain, response, initialCertificate }); }
      if (hop === 5) throw Object.assign(error('Redirect chain exceeds 5 hops', 'REDIRECT'), { chain, response, initialCertificate });
      secureSeen ||= next.protocol === 'https:'; url = next;
    }
  }
  return { query, querySpf: (method, host) => query(method, host, true), follow, requests, dnsQueries, close() { ownedResolver?.cancel(); } };
}
