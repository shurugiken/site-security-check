import { checkServerIdentity } from 'node:tls';
import { isIP } from 'node:net';
import { createPublicKey } from 'node:crypto';
import { createNetwork, normalizeDomain, VERSION } from './network.mjs';

const ids = ['website', 'certificate', 'security_headers', 'security_txt', 'mixed_content', 'homepage_links', 'mx', 'spf', 'dmarc', 'dkim'];
const selectors = ['selector1', 'selector2', 'google', 'default', 'k1', 's1', 's2', 'mail', 'dkim'];
const result = (status, evidence, explanation) => ({ status, evidence, explanation, measuredAt: new Date().toISOString() });
const unavailable = e => result('warn', { reason: e.message, code: e.code ?? null, chain: e.chain ?? [], response: e.response ? { url: e.response.url, statusCode: e.response.statusCode, headers: e.response.headers } : null }, 'This check could not finish: ' + e.message + '.');
const txt = async (net, host) => (await net.query('resolveTxt', host)).map(parts => parts.join(''));
const spfRecords = records => records.filter(r => /^v=spf1(?:\s|$)/i.test(r));
const tags = record => {
  const output = Object.create(null), duplicates = [];
  for (const part of record.split(';')) { const m = /^\s*([a-z][a-z0-9]*)\s*=\s*(.*?)\s*$/i.exec(part); if (m) { const key = m[1].toLowerCase(); if (Object.hasOwn(output, key)) duplicates.push(key); output[key] = m[2]; } }
  return { values: output, duplicates };
};

function dkimKey(record) {
  const parsed = tags(record), values = parsed.values;
  const data = (values.p ?? '').replace(/\s/g, '');
  const key = { revoked: !data, duplicates: parsed.duplicates, valid: false, algorithm: values.k ?? 'rsa' };
  if (!data || parsed.duplicates.length || (values.v !== undefined && values.v !== 'DKIM1') ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(data)) return key;
  const bytes = Buffer.from(data, 'base64');
  if (bytes.toString('base64').replace(/=+$/, '') !== data.replace(/=+$/, '')) return key;
  if (key.algorithm === 'ed25519') { key.valid = bytes.length === 32; return key; }
  if (key.algorithm !== 'rsa') return key;
  for (const type of ['spki', 'pkcs1']) {
    try {
      const decoded = createPublicKey({ key: bytes, format: 'der', type });
      if (decoded.asymmetricKeyType === 'rsa' && decoded.asymmetricKeyDetails.modulusLength >= 1024) {
        key.valid = true;
        break;
      }
    } catch { /* Try the other common RSA public-key container. */ }
  }
  return key;
}

// A bounded static HTML tokenizer. No scripts, styles, handlers, or instructions execute.
function decode(value) {
  const named = { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', colon: ':', sol: '/', Tab: '\t', NewLine: '\n' };
  return value.replace(/&(#x[0-9a-f]+|#\d+|amp|quot|apos|lt|gt|colon|sol|Tab|NewLine);?/gi, (whole, token) => {
    if (!token.startsWith('#')) return named[token] ?? whole;
    const cp = token[1].toLowerCase() === 'x' ? parseInt(token.slice(2), 16) : Number(token.slice(1));
    return cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCodePoint(cp) : '\ufffd';
  });
}
function htmlTags(body) {
  const output = [];
  const pattern = /<!--|<([a-z][a-z0-9:-]*)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi;
  let m;
  while ((m = pattern.exec(body))) {
    if (m[0] === '<!--') { const end = body.indexOf('-->', pattern.lastIndex); if (end < 0) break; pattern.lastIndex = end + 3; continue; }
    const name = m[1].toLowerCase(), attrs = Object.create(null);
    for (const a of m[2].matchAll(/([^\s=/'"<>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
      const key = a[1].toLowerCase(); if (!Object.hasOwn(attrs, key)) attrs[key] = decode(a[2] ?? a[3] ?? a[4] ?? '');
    }
    output.push({ name, attrs });
    if (['script', 'style', 'textarea', 'title'].includes(name)) {
      const close = new RegExp(`</${name}\\s*>`, 'gi'); close.lastIndex = pattern.lastIndex;
      if (!close.exec(body)) break;
      pattern.lastIndex = close.lastIndex;
    }
  }
  return output;
}
function htmlData(home) {
  if (!home || home.statusCode < 200 || home.statusCode >= 300) throw new Error('A complete successful homepage response is unavailable');
  if (!/\b(?:text\/html|application\/xhtml\+xml)\b/i.test(home.headers['content-type'] ?? '')) throw new Error('Homepage response is not labeled as HTML');
  const nodes = htmlTags(home.body);
  let base = new URL(home.url);
  const baseNode = nodes.find(n => n.name === 'base' && n.attrs.href !== undefined);
  if (baseNode) { try { base = new URL(baseNode.attrs.href, base); } catch { /* Invalid base leaves document URL. */ } }
  return { nodes, base };
}
async function spf(net, domain) {
  const dependencyTxt = async host => (await net.querySpf('resolveTxt', host)).map(parts => parts.join(''));
  const dependencyAddresses = host => Promise.all([net.querySpf('resolve4', host), net.querySpf('resolve6', host)]);
  const records = spfRecords(await txt(net, domain));
  const evidence = { records, exactlyOne: records.length === 1, allQualifier: null, lookupCount: 0, lookupCountComplete: true, policies: [], issues: [], blockedDependencies: [] };
  if (!records.length) return result('warn', evidence, 'No SPF policy was found, so allowed sending servers are not declared.');
  if (records.length > 1) return result('fail', evidence, 'More than 1 SPF policy makes SPF invalid.');
  let invalid = false, incomplete = false;
  async function walk(host, record, ancestors) {
    if (ancestors.includes(host)) { evidence.issues.push(`SPF include or redirect loop at ${host}`); invalid = true; evidence.lookupCountComplete = false; return; }
    const path = [...ancestors, host]; evidence.policies.push({ host, record });
    const terms = record.trim().split(/\s+/).slice(1);
    const all = terms.find(t => /^[+?~-]?all$/i.test(t));
    if (all && !/^[?~-]/.test(all)) { invalid = true; evidence.issues.push(`Permissive all mechanism at ${host}`); }
    if (terms.filter(t => /^[+?~-]?all$/i.test(t)).length > 1) { invalid = true; evidence.issues.push(`Multiple all mechanisms at ${host}`); }
    if (host === domain) evidence.allQualifier = all ? /^[+?~-]/.test(all) ? all[0] : '+' : null;
    const redirects = terms.filter(t => /^redirect=/i.test(t));
    if (redirects.length > 1) { invalid = true; evidence.issues.push(`Multiple redirect modifiers at ${host}`); }
    const evaluatedTerms = [...terms.filter(t => !/^redirect=/i.test(t)), ...redirects];
    for (const term of evaluatedTerms) {
      if (evidence.lookupCount > 10) return;
      const token = term.replace(/^[+?~-]/, '');
      const m = /^(include|a|mx|ptr|exists)(?=[:/]|$)/i.exec(token);
      const redirect = /^redirect=(.*)$/i.exec(token);
      if (/^include$/i.test(token)) { invalid = true; evidence.issues.push(`Missing include target at ${host}`); continue; }
      if (/^all$/i.test(token)) break; // Mechanisms after all, including redirect, are never evaluated.
      if (!m && !redirect) {
        if (/^ip[46]:/i.test(token)) {
          const address = /^(ip4|ip6):([^/]+)(?:\/(\d+))?$/i.exec(token);
          const family = address?.[1].toLowerCase() === 'ip4' ? 4 : 6;
          if (!address || isIP(address[2]) !== family || (address[3] !== undefined && Number(address[3]) > (family === 4 ? 32 : 128))) {
            invalid = true; evidence.issues.push(`Invalid SPF address mechanism at ${host}`);
          }
          continue;
        }
        if (!/^(?:ip4:|ip6:|[a-z][a-z0-9_.-]*=)/i.test(token)) { invalid = true; evidence.issues.push(`Unknown SPF term: ${term}`); }
        continue;
      }
      // redirect is evaluated after the mechanisms, and ignored whenever all exists.
      if (redirect && all) continue;
      evidence.lookupCount++;
      if (evidence.lookupCount > 10) { invalid = true; evidence.lookupCountComplete = false; evidence.issues.push('SPF exceeds the 10 lookup-term limit'); return; }
      const mechanism = redirect ? 'redirect' : m[1].toLowerCase();
      if (mechanism === 'ptr') continue; // Counted term; reverse sender matching needs a sender identity.
      const target = (redirect ? redirect[1] : ['a', 'mx'].includes(mechanism)
        ? token.slice(mechanism.length).replace(/^:/, '').split('/')[0] || host
        : token.slice(token.indexOf(':') + 1)).toLowerCase().replace(/\.$/, '');
      if (!target || target.includes('%') || !/^[a-z0-9_.-]+$/.test(target)) { incomplete = true; evidence.issues.push(`SPF target needs unsupported macro expansion or is invalid: ${target}`); continue; }
      try {
        if (mechanism === 'a') { await dependencyAddresses(target); continue; }
        if (mechanism === 'exists') { await net.querySpf('resolve4', target); continue; }
        if (mechanism === 'mx') {
          const exchanges = await net.querySpf('resolveMx', target);
          if (exchanges.length > 10) { invalid = true; evidence.issues.push(`SPF mx mechanism at ${target} exceeds 10 mail servers`); continue; }
          await Promise.all(exchanges.filter(r => !['', '.'].includes(r.exchange)).map(r => dependencyAddresses(r.exchange)));
          continue;
        }
        const nested = spfRecords(await dependencyTxt(target));
        if (nested.length !== 1) { invalid = true; evidence.issues.push(`${target} has ${nested.length} SPF policies`); continue; }
        await walk(target, nested[0], path);
      } catch (e) { incomplete = true; evidence.blockedDependencies.push({ host: target, reason: e.message, code: e.code ?? null }); }
    }
  }
  await walk(domain, records[0], []);
  evidence.lookupCountComplete &&= !incomplete;
  if (invalid || evidence.allQualifier === '+') return result('fail', evidence, 'The SPF policy is invalid, exceeds 10 DNS lookup terms, or allows every sender.');
  if (incomplete) return result('warn', evidence, 'The SPF lookup count is incomplete because a dependency could not be queried or DNS failed.');
  if (evidence.allQualifier === '~') return result('pass', evidence, 'Exactly 1 SPF policy was found within 10 DNS lookup terms; mail from unapproved senders is marked, not refused.');
  if (evidence.allQualifier === '?' || evidence.allQualifier === null && !/\bredirect=/i.test(records[0])) return result('warn', evidence, 'SPF is published but does not end with a firm rejection of other senders.');
  return result('pass', evidence, 'Exactly 1 SPF policy was found and its evaluated DNS lookup-term count is within 10.');
}

export async function scan(input, options = {}) {
  options = { ...options, allowHttp: options.allowHttp !== false };
  const domain = normalizeDomain(input), startedAt = new Date().toISOString();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.min(options.scanTimeoutMs ?? 60000, 60000));
  const net = createNetwork(domain, options, controller.signal), checks = new Map();
  const measuredNow = () => options.now ? new Date(options.now).getTime() : Date.now();
  async function check(id, work) { try { checks.set(id, { id, ...await work() }); } catch (e) { checks.set(id, { id, ...unavailable(e) }); } }
  let home = null, homeError = null;
  const web = (async () => {
    await check('website', async () => {
      try { home = await net.follow(`https://${domain}/`); } catch (e) { homeError = e; }
      const probes = options.allowHttp ? await Promise.all([domain, `www.${domain}`].map(async host => {
        try { const response = await net.follow(`http://${host}/`); return { response, evidence: { url: response.url, statusCode: response.statusCode, chain: response.chain } }; }
        catch (error) { return { error, evidence: { reason: error.message, code: error.code ?? null, chain: error.chain ?? [], response: error.response ? { url: error.response.url, statusCode: error.response.statusCode, headers: error.response.headers } : null } }; }
      })) : [];
      const evidence = { https: home ? { url: home.url, statusCode: home.statusCode, chain: home.chain } : { error: homeError.message, code: homeError.code ?? null, chain: homeError.chain ?? [] },
        http: probes[0]?.evidence ?? { reason: 'Plain HTTP was disabled by the caller', chain: [] },
        httpWww: probes[1]?.evidence ?? { reason: 'Plain HTTP was disabled by the caller', chain: [] } };
      if (homeError) return { ...(['REDIRECT', 'CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID'].includes(homeError.code) ? result('fail', evidence, 'The HTTPS homepage could not be reached safely.') : result('warn', evidence, 'The HTTPS homepage could not be measured because the request failed.')) };
      if (home.statusCode < 200 || home.statusCode >= 400) return result('fail', evidence, `The HTTPS homepage returned HTTP ${home.statusCode}.`);
      if (!options.allowHttp) return result('warn', evidence, 'HTTPS was measured, but the HTTP to HTTPS redirect could not be checked because plain HTTP was not authorized.');
      if (probes.some(p => p.error?.code === 'REDIRECT')) return result('fail', evidence, 'A plain HTTP redirect left the allowed hosts, downgraded HTTPS, or exceeded the redirect limit.');
      // A rejected body cannot erase headers proving content was served on plain HTTP.
      if (probes.some(p => p.error?.response && new URL(p.error.response.url).protocol === 'http:' &&
        (![301, 302, 303, 307, 308].includes(p.error.response.statusCode) || !p.error.response.headers.location))) return result('fail', evidence, 'Plain HTTP on the domain or its www host did not redirect to HTTPS; its response body could not be read.');
      if (probes.some(p => p.response && (new URL(p.response.url).protocol !== 'https:' || p.response.chain.length < 2))) return result('fail', evidence, 'Plain HTTP on the domain or its www host did not redirect to HTTPS.');
      if (probes.some(p => p.response && (p.response.statusCode < 200 || p.response.statusCode >= 400))) return result('fail', evidence, 'A plain HTTP redirect reached an HTTPS error response.');
      if (probes.some(p => p.error)) return result('warn', evidence, 'The HTTPS homepage is reachable, but plain HTTP on the domain or its www host is closed or unavailable, so its redirect could not be verified.');
      return result('pass', evidence, 'The HTTPS homepage is reachable and plain HTTP on the domain and its www host redirects to HTTPS.');
    });
    await check('certificate', async () => {
      const cert = home?.initialCertificate ?? homeError?.initialCertificate ?? home?.certificate ?? homeError?.response?.certificate ?? homeError?.certificate;
      const tlsFailure = ['CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_NOT_YET_VALID'].includes(homeError?.code);
      if (!cert) {
        if (['CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_NOT_YET_VALID'].includes(homeError?.code)) return result('fail', { error: homeError.message, code: homeError.code }, 'The TLS certificate is expired, not yet valid, or does not cover this domain.');
        throw new Error('TLS certificate details are unavailable because HTTPS did not complete');
      }
      const coversDomain = !checkServerIdentity(domain, cert), validFrom = new Date(cert.valid_from), validTo = new Date(cert.valid_to);
      if (!Number.isFinite(validFrom.getTime()) || !Number.isFinite(validTo.getTime())) throw new Error('Certificate validity dates could not be parsed');
      const daysLeft = Math.floor((validTo.getTime() - measuredNow()) / 86400000);
      const evidence = { host: domain, subject: cert.subject, alternateNames: cert.subjectaltname, coversDomain, issuer: cert.issuer, validFrom: validFrom.toISOString(), validTo: validTo.toISOString(), daysLeft,
        validationError: tlsFailure ? { code: homeError.code, message: homeError.message, url: homeError.failedUrl ?? null, certificate: homeError.certificate ?? null } : null };
      if (tlsFailure || !coversDomain || validTo.getTime() <= measuredNow() || validFrom.getTime() > measuredNow()) return result('fail', evidence, 'A certificate for this domain or an allowed redirect host failed its identity or validity check.');
      return result(daysLeft < 21 ? 'warn' : 'pass', evidence, daysLeft < 21 ? `The certificate expires in ${daysLeft} days, under the 21 day warning threshold.` : `The certificate covers this domain and expires in ${daysLeft} days.`);
    });
    await check('security_headers', async () => {
      const response = home ?? homeError?.response;
      if (!response || new URL(response.url).protocol !== 'https:') throw new Error('Final HTTPS homepage response headers are unavailable');
      if ([301, 302, 303, 307, 308].includes(response.statusCode)) throw Object.assign(new Error('Final homepage headers are unavailable because a redirect could not be followed safely'), { chain: homeError?.chain ?? [], response });
      const names = ['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy'];
      const headers = Object.fromEntries(names.map(name => [name, response.headers[name] ?? null]));
      const hsts = /(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)/i.exec(headers['strict-transport-security'] ?? '');
      const hstsMaxAge = hsts ? Number(hsts[1]) : null;
      const frameAncestors = /(?:^|;)\s*frame-ancestors\s+([^;]+)/i.exec(headers['content-security-policy'] ?? '')?.[1] ?? null;
      const issues = [];
      if (!(hstsMaxAge > 0)) issues.push('HSTS is missing or has no positive max-age');
      for (const name of ['content-security-policy', 'referrer-policy', 'permissions-policy']) if (!headers[name]?.trim()) issues.push(`${name} is missing`);
      if (headers['x-content-type-options']?.trim().toLowerCase() !== 'nosniff') issues.push('X-Content-Type-Options is missing or is not nosniff');
      if (!/^(DENY|SAMEORIGIN)$/i.test(headers['x-frame-options'] ?? '') && (!frameAncestors || /(?:^|\s)\*(?:\s|$)/.test(frameAncestors))) issues.push('Frame restrictions are missing or allow every origin');
      return result(issues.length ? 'warn' : 'pass', { url: response.url, statusCode: response.statusCode, headers, hstsMaxAge, frameAncestors, issues }, issues.length ? 'Some recommended homepage security headers are missing or weak.' : 'All requested homepage security headers are present with basic protective values.');
    });
    await check('security_txt', async () => {
      const response = await net.follow(`https://${domain}/.well-known/security.txt`);
      const expires = [...response.body.matchAll(/^Expires:\s*(.*?)\s*$/gmi)].map(m => m[1]);
      const timestamp = expires.length === 1 && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(expires[0]) ? Date.parse(expires[0]) : NaN;
      const present = response.statusCode === 200 && !/<!doctype\s+html|<html\b/i.test(response.body) && !/\btext\/html\b/i.test(response.headers['content-type'] ?? '');
      const evidence = { url: response.url, statusCode: response.statusCode, present, expires, expired: Number.isFinite(timestamp) ? timestamp < measuredNow() : null, chain: response.chain };
      if (response.statusCode >= 500 || response.statusCode === 401 || response.statusCode === 403) return result('warn', evidence, 'The server did not allow security.txt to be measured.');
      if (!present) return result('warn', evidence, 'A security.txt contact file was not found at the standard address.');
      if (!Number.isFinite(timestamp)) return result('warn', evidence, 'The security.txt file is present but lacks 1 readable Expires date.');
      return result(timestamp < measuredNow() ? 'fail' : 'pass', evidence, timestamp < measuredNow() ? 'The security.txt Expires date has passed.' : 'The security.txt file is present and its Expires date has not passed.');
    });
    await check('mixed_content', async () => {
      const { nodes, base } = htmlData(home); const resources = [];
      for (const { name, attrs } of nodes) {
        const candidates = [];
        if (['script', 'img', 'iframe'].includes(name) && attrs.src) candidates.push(['src', attrs.src]);
        if (name === 'link' && /(?:^|\s)stylesheet(?:\s|$)/i.test(attrs.rel ?? '') && attrs.href) candidates.push(['href', attrs.href]);
        if (name === 'form' && attrs.action) candidates.push(['action', attrs.action]);
        if (['img', 'source'].includes(name) && attrs.srcset) for (const part of attrs.srcset.split(',')) candidates.push(['srcset', part.trim().split(/\s+/)[0]]);
        for (const [attribute, value] of candidates) { try { const url = new URL(value, base); if (url.protocol === 'http:') resources.push({ element: name, attribute, url: url.href }); } catch { /* Invalid resource URLs are not fetched. */ } }
      }
      return result(resources.length ? 'fail' : 'pass', { resources: resources.slice(0, 10), found: resources.length, listed: Math.min(resources.length, 10) }, resources.length ? 'The homepage references resources or form actions over plain HTTP.' : 'No plain HTTP resources or form actions were found in the static homepage HTML.');
    });
    await check('homepage_links', async () => {
      const { nodes, base } = htmlData(home), urls = new Set(), skippedUrls = new Set();
      let excludedInsecure = 0;
      for (const node of nodes) {
        if (node.name !== 'a' || node.attrs.href === undefined || !node.attrs.href.trim() || node.attrs.href.startsWith('#')) continue;
        try { const url = new URL(node.attrs.href, base); url.hash = ''; if (![domain, `www.${domain}`].includes(url.hostname) || url.username || url.password || url.port) continue; if (['http:', 'https:'].includes(url.protocol) && url.pathname.startsWith('/cdn-cgi/')) { skippedUrls.add(url.href); continue; } if (url.protocol !== 'https:') { if (url.protocol === 'http:') excludedInsecure++; continue; } urls.add(url.href); } catch { /* Ignore malformed links. */ }
      }
      const selected = [...urls].slice(0, 30), checked = []; let next = 0;
      async function worker() {
        while (next < selected.length && !controller.signal.aborted) {
          const url = selected[next++];
          try { let response = await net.follow(url, 'HEAD'); let method = 'HEAD'; if ([405, 501].includes(response.statusCode)) { response = await net.follow(url, 'GET'); method = 'GET'; } checked.push({ url, finalUrl: response.url, method, statusCode: response.statusCode, chain: response.chain }); }
          catch (e) { checked.push({ url, statusCode: null, error: e.message, code: e.code ?? null, chain: e.chain ?? [] }); }
        }
      }
      await Promise.all([worker(), worker()]);
      const broken = checked.filter(r => r.statusCode === 404 || r.statusCode >= 500), incomplete = checked.filter(r => r.error || [401, 403, 429].includes(r.statusCode));
      const evidence = { found: urls.size, limit: 30, excludedInsecure, skipped: [...skippedUrls].map(url => ({ url, reason: 'Managed by the hosting network, not a site page' })), checked, broken, unmeasured: selected.length - checked.length };
      if (broken.length) return result('fail', evidence, `${broken.length} sampled homepage links returned 404 or a server error.`);
      if (incomplete.length || checked.length < selected.length || excludedInsecure) return result('warn', evidence, 'Some sampled links could not be measured within the request policy or deadline.');
      return result('pass', evidence, `${checked.length} sampled same-site links had no 404 or server errors.`);
    });
  })();
  const mail = [
    check('mx', async () => { const records = await net.query('resolveMx', domain); const nullMx = records.some(r => r.priority === 0 && ['', '.'].includes(r.exchange)); return result(!records.length || nullMx ? 'warn' : 'pass', { records, nullMx }, !records.length || nullMx ? 'No receiving mail server is advertised, which can be intentional for a domain that receives no mail.' : 'Mail receiving servers and their priorities are published.'); }),
    check('spf', () => spf(net, domain)),
    check('dmarc', async () => {
      const records = (await txt(net, `_dmarc.${domain}`)).filter(r => /^v=DMARC1(?:\s*;|$)/i.test(r));
      const parsed = tags(records[0] ?? ''), v = parsed.values, policy = v.p?.toLowerCase() ?? null, subdomainPolicy = v.sp?.toLowerCase() ?? policy;
      const percent = v.pct === undefined ? 100 : /^\d+$/.test(v.pct) ? Number(v.pct) : null;
      const reportAddresses = [v.rua, v.ruf].filter(Boolean).flatMap(value => value.split(',').map(s => s.trim())).filter(Boolean), hasReportAddress = reportAddresses.some(s => /^mailto:[^@\s]+@[^\s]+$/i.test(s));
      const evidence = { records, policy, subdomainPolicy, percent, hasReportAddress, reportAddresses, duplicates: parsed.duplicates };
      if (!records.length) return result('warn', evidence, 'No DMARC policy was found to guide handling of forged mail.');
      if (records.length !== 1 || parsed.duplicates.length || !['none', 'quarantine', 'reject'].includes(policy) || !['none', 'quarantine', 'reject'].includes(subdomainPolicy) || percent === null || percent > 100) return result('fail', evidence, 'The published DMARC policy has duplicate records, invalid tags, or an invalid percentage.');
      const weak = policy === 'none' || subdomainPolicy === 'none' || percent < 100 || !hasReportAddress;
      return result(weak ? 'warn' : 'pass', evidence, weak ? 'DMARC is published but monitoring, coverage, or reporting is incomplete.' : 'DMARC requests enforcement for all messages and includes a report address.');
    }),
    check('dkim', async () => {
      const answers = await Promise.all(selectors.map(async selector => { try { const records = await txt(net, `${selector}._domainkey.${domain}`); const keys = records.filter(r => /(?:^|;)\s*p\s*=/i.test(r)); return { selector, records, exists: records.length > 0, keys: keys.map(dkimKey) }; } catch (e) { return { selector, exists: null, records: [], error: e.message }; } }));
      const found = answers.filter(a => a.exists), usable = found.filter(a => a.keys.some(k => k.valid));
      const evidence = { tried: selectors, found: found.map(a => a.selector), answers };
      if (!found.length) return result('warn', evidence, 'No common DKIM selector was found, and the actual selector is not public knowledge.');
      if (!usable.length) return result('warn', evidence, 'Common DKIM selectors exist but their key records are missing, revoked, or invalid.');
      if (answers.some(a => a.error)) return result('warn', evidence, 'A DKIM key was found but some selector DNS queries could not finish.');
      return result('pass', evidence, 'A public DKIM key was found under a common selector; message signatures were not tested.');
    })
  ];
  try { await Promise.all([web, ...mail]); } finally { clearTimeout(timer); controller.abort(); net.close(); }
  const ordered = ids.map(id => checks.get(id) ?? { id, ...unavailable(new Error('Whole scan deadline reached')) });
  const counts = { pass: 0, warn: 0, fail: 0 }; ordered.forEach(c => counts[c.status]++);
  const output = { domain, startedAt, endedAt: new Date().toISOString(), scannerVersion: VERSION, policy: { httpAllowed: !!options.allowHttp, dnsScope: 'scanned domain and its subdomains; TXT, A, AAAA and MX for SPF dependencies in any domain', webHosts: [domain, `www.${domain}`], requestTimeoutMs: Math.min(options.requestTimeoutMs ?? 8000, 8000), bodyCapBytes: 524288, scanTimeoutMs: Math.min(options.scanTimeoutMs ?? 60000, 60000), maxRedirectHops: 5, linkLimit: 30, linkConcurrency: 2 }, counts, checks: ordered, activity: { requests: net.requests, dnsQueries: net.dnsQueries }, truncatedValues: [] };
  function cap(value, path = '') {
    if (typeof value === 'string') { if (value.length > 500) { output.truncatedValues.push(path.slice(0, 500)); return value.slice(0, 500); } return value; }
    if (Array.isArray(value)) return value.map((v, i) => cap(v, `${path}/${i}`));
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, v]) => [key.slice(0, 500), cap(v, `${path}/${key}`)]));
    return value;
  }
  return cap(output);
}
