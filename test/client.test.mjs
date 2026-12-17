import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  MlabClient,
  VERSION,
  detectTarget,
  reportUrl,
  MlabError,
  AuthenticationError,
  ForbiddenError,
  QuotaError,
  InputError,
  NotFoundError,
  MaintenanceError,
  NetworkError,
  ScanFailedError,
  ScanTimeoutError,
} from '../dist/esm/index.js';

/** A fetch that answers from a queue of handlers and records every call. */
function mock(...handlers) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url, init, headers: new Headers(init.headers) });
    if (init.signal?.aborted) throw init.signal.reason ?? new Error('aborted');
    const h = handlers.length > 1 ? handlers.shift() : handlers[0];
    return typeof h === 'function' ? h(url, init) : h.clone();
  };
  return { fetch, calls };
}

const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

const client = (fetch, extra = {}) => new MlabClient({ apiKey: 'k_test', fetch, timeoutMs: 2000, ...extra });

// ---------------------------------------------------------------- transport

test('sends `Authorization: token <key>` to <root>/api/v1 with encoded params', async () => {
  const m = mock(json({ ip: '8.8.8.8' }));
  const r = await client(m.fetch).lookupIp('8.8.8.8');
  assert.equal(r.ip, '8.8.8.8');
  assert.equal(m.calls[0].url, 'https://mlab.sh/api/v1/scan/ip?ip=8.8.8.8');
  assert.equal(m.calls[0].headers.get('authorization'), 'token k_test');
  assert.match(m.calls[0].headers.get('user-agent'), /^mlab-sh-node\/2\.0\.0/);
});

test('the key comes from MLAB_API_KEY and the base URL is configurable for self-hosted instances', async () => {
  const m = mock(json({}));
  process.env.MLAB_API_KEY = 'from_env';
  try {
    const c = new MlabClient({ fetch: m.fetch, baseUrl: 'http://localhost:8080/' });
    await c.lookupUrl('http://a b/?x=1&y', { resolve: true });
    assert.equal(m.calls[0].headers.get('authorization'), 'token from_env');
    assert.equal(m.calls[0].url, 'http://localhost:8080/api/v1/scan/url?url=http%3A%2F%2Fa%20b%2F%3Fx%3D1%26y&resolve=1');
    assert.equal(c.hasApiKey, true);
  } finally {
    delete process.env.MLAB_API_KEY;
  }
});

test('no key: no Authorization header, and the key never shows in JSON', async () => {
  const m = mock(json({}));
  const c = new MlabClient({ fetch: m.fetch, apiKey: '' });
  await c.lookupMac('00:11:22:33:44:55');
  assert.equal(m.calls[0].headers.get('authorization'), null);
  assert.ok(!JSON.stringify(client(m.fetch)).includes('k_test'));
});

test('401 with a key says unknown, expired or revoked (90-day default)', async () => {
  const m = mock(json({ error: 'Unauthorized' }, 401));
  const err = await client(m.fetch).lookupIp('1.1.1.1').catch((e) => e);
  assert.ok(err instanceof AuthenticationError);
  assert.ok(err instanceof MlabError);
  assert.equal(err.status, 401);
  assert.equal(err.kind, 'auth');
  assert.match(err.message, /expired or revoked/);
  assert.match(err.message, /90 days/);
  assert.equal(m.calls.length, 1, 'a 401 is not retried');
});

test('401 without a key points at MLAB_API_KEY', async () => {
  const m = mock(json({ error: 'Unauthorized' }, 401));
  const err = await new MlabClient({ fetch: m.fetch, apiKey: '' }).lookupHashes(['a']).catch((e) => e);
  assert.ok(err instanceof AuthenticationError);
  assert.match(err.message, /MLAB_API_KEY/);
});

test('403 keeps the server message and names the missing scope', async () => {
  const msg = "This API key does not have the 'scan.domain' permission (Domain scans). An owner or admin can add it in the organization settings.";
  const m = mock(json({ error: msg }, 403));
  const err = await client(m.fetch).scanDomain('example.com').catch((e) => e);
  assert.ok(err instanceof ForbiddenError);
  assert.equal(err.message, msg);
  assert.equal(err.scope, 'scan.domain');
});

test('429 is a QuotaError with Retry-After and the quota headers; a long wait is not sat through', async () => {
  const headers = { 'retry-after': '3600', 'x-ratelimit-limit': '100', 'x-ratelimit-remaining': '0', 'x-ratelimit-resource': 'ip', 'x-ratelimit-window': '86400' };
  const m = mock(json({ error: 'IP lookup limit reached.' }, 429, headers));
  const c = client(m.fetch);
  const err = await c.lookupIp('1.1.1.1').catch((e) => e);
  assert.ok(err instanceof QuotaError);
  assert.equal(err.retryAfter, 3600);
  assert.deepEqual(err.quota, { limit: 100, remaining: 0, resource: 'ip', windowSeconds: 86400 });
  assert.deepEqual(c.lastQuota, err.quota);
  assert.equal(m.calls.length, 1);
});

test('a short Retry-After on a GET is waited out', async () => {
  const m = mock(json({ error: 'slow down' }, 429, { 'retry-after': '0' }), json({ ip: '1.1.1.1' }));
  const r = await client(m.fetch).lookupIp('1.1.1.1');
  assert.equal(r.ip, '1.1.1.1');
  assert.equal(m.calls.length, 2);
});

test('quota headers of a successful scan land in lastQuota', async () => {
  const m = mock(json({ ip: '1.1.1.1' }, 200, { 'x-ratelimit-limit': '500', 'x-ratelimit-remaining': '42', 'x-ratelimit-resource': 'ip', 'x-ratelimit-window': '86400' }));
  const c = client(m.fetch);
  await c.lookupIp('1.1.1.1');
  assert.deepEqual(c.lastQuota, { limit: 500, remaining: 42, resource: 'ip', windowSeconds: 86400 });
});

test('400 bodies are classified like mlab-cli: quota, maintenance, input, not found', async () => {
  const cases = [
    ['Scan limit reached. Please try again later.', QuotaError],
    ['Service temporarily unavailable for maintenance. Please try again later.', MaintenanceError],
    ['Provided domain is invalid.', InputError],
    ['No scan found for the provided domain.', NotFoundError],
  ];
  for (const [message, Cls] of cases) {
    const m = mock(json({ error: message }, 400));
    const err = await client(m.fetch).getDomainReport('x.com').catch((e) => e);
    assert.ok(err instanceof Cls, `${message} -> ${err.constructor.name}`);
    assert.equal(err.message, message);
    assert.equal(err.status, 400);
  }
});

test('a GET is retried on network errors and 5xx, then fails as a NetworkError', async () => {
  const m = mock(() => {
    throw new TypeError('fetch failed');
  });
  const err = await client(m.fetch).lookupIp('1.1.1.1').catch((e) => e);
  assert.ok(err instanceof NetworkError);
  assert.equal(err.kind, 'network');
  assert.equal(m.calls.length, 3);

  const m2 = mock(json({}, 502), json({ ip: '2.2.2.2' }));
  assert.equal((await client(m2.fetch).lookupIp('2.2.2.2')).ip, '2.2.2.2');
  assert.equal(m2.calls.length, 2);
});

test('a POST is never replayed: it would spend the quota twice', async () => {
  const m = mock(json({ error: 'upstream' }, 502));
  const err = await client(m.fetch).scanDomain('example.com').catch((e) => e);
  assert.ok(err instanceof MlabError);
  assert.equal(err.status, 502);
  assert.equal(m.calls.length, 1);
});

test('a request past timeoutMs is a NetworkError', async () => {
  const hang = (_url, init) =>
    new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))));
  const err = await client(mock(hang).fetch, { timeoutMs: 20, maxRetries: 0 }).lookupIp('1.1.1.1').catch((e) => e);
  assert.ok(err instanceof NetworkError);
  assert.match(err.message, /timed out/);
});

test('AbortSignal cancels a request with the caller’s reason, without retrying', async () => {
  const hang = (_url, init) =>
    new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason)));
  const m = mock(hang);
  const ctrl = new AbortController();
  const p = client(m.fetch).lookupIp('1.1.1.1', { signal: ctrl.signal });
  ctrl.abort(new Error('user cancelled'));
  await assert.rejects(p, /user cancelled/);
  assert.equal(m.calls.length, 1);

  const pre = AbortSignal.abort();
  await assert.rejects(client(mock(json({})).fetch).getSsl('x.com', { signal: pre }), (e) => e.name === 'AbortError');
});

// ---------------------------------------------------------------- endpoints

test('bulk lookups, crypto chain and IOC options map to the documented payloads', async () => {
  const m = mock(json({ results: [] }));
  const c = client(m.fetch);
  await c.lookupHashes(['a', 'b']);
  await c.lookupCrypto('0x742d35Cc6634C0532925a3b844Bc454e4438f44e', { chain: 'eth' });
  await c.lookupCryptoAddresses(['x', 'y'], { chain: 'btc' });
  await c.extractIocs('see 1.2.3.4', { risk: 'deep', country: 'fr' });
  await c.lookupEmail('a@b.co');
  await c.lookupPhone('+33 6 12');
  await c.captureNetwork('https://x.com');
  const [h, cr, crb, ioc, em, ph, net] = m.calls;
  assert.equal(h.url, 'https://mlab.sh/api/v1/scan/hash');
  assert.equal(h.init.method, 'POST');
  assert.equal(h.headers.get('content-type'), 'application/json');
  assert.deepEqual(JSON.parse(h.init.body), { hashes: ['a', 'b'] });
  assert.equal(cr.url, 'https://mlab.sh/api/v1/scan/crypto?address=0x742d35Cc6634C0532925a3b844Bc454e4438f44e&chain=eth');
  assert.deepEqual(JSON.parse(crb.init.body), { addresses: ['x', 'y'], chain: 'btc' });
  assert.equal(ioc.url, 'https://mlab.sh/api/v1/scan/ioc?risk=deep&country=fr');
  assert.deepEqual(JSON.parse(ioc.init.body), { text: 'see 1.2.3.4' });
  assert.equal(em.url, 'https://mlab.sh/api/v1/scan/email?email=a%40b.co');
  assert.equal(ph.url, 'https://mlab.sh/api/v1/scan/phone?number=%2B33%206%2012');
  assert.equal(net.url, 'https://mlab.sh/api/v1/scan/domain/loadnetworkrequest?url=https%3A%2F%2Fx.com');
  await assert.rejects(c.extractIocs('   '), InputError);
});

test('analyzeBash posts base64 then reads the stored report', async () => {
  const m = mock(json({ status: 'ok', sha256: 'abc' }), json({ file: { filename: 'x.sh' }, suspicious: [] }));
  const r = await client(m.fetch).analyzeBash('curl x | sh', { filename: 'x.sh' });
  assert.equal(r.file.filename, 'x.sh');
  assert.deepEqual(JSON.parse(m.calls[0].init.body), { content_b64: Buffer.from('curl x | sh').toString('base64'), filename: 'x.sh' });
  assert.equal(m.calls[1].url, 'https://mlab.sh/api/v1/scan/file/bash?sha256=abc');
});

test('getLimits reads the four counters', async () => {
  const m = mock((url) => {
    const t = url.split('/').pop();
    return json({ scan_type: t, remaining: 1, total: 2 });
  });
  const all = await client(m.fetch).getLimits();
  assert.deepEqual(Object.keys(all), ['domain', 'ip', 'file', 'crypto']);
  assert.equal(all.file.scan_type, 'file');
  assert.ok(m.calls.every((c) => c.url.startsWith('https://mlab.sh/api/v1/limit/')));
});

test('whoami refuses the anonymous greeting', async () => {
  const ok = await client(mock(json({ auth: 'api_key', organization: 'Acme', plan: 'pro' })).fetch).whoami();
  assert.equal(ok.organization, 'Acme');
  await assert.rejects(client(mock(json({ message: 'Hello!' })).fetch).whoami(), AuthenticationError);
});

test('uploadFile posts multipart to the site root, from a path or bytes', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mlab-sdk-'));
  const path = join(dir, 'sample.exe');
  writeFileSync(path, 'MZ\x90\x00');
  const m = mock(json({ success: true, sha256: 'f00' }));
  const c = client(m.fetch, { baseUrl: 'https://mlab.example/' });
  const r = await c.uploadFile(path);
  assert.equal(r.sha256, 'f00');
  assert.equal(m.calls[0].url, 'https://mlab.example/upload/file');
  assert.equal(m.calls[0].headers.get('authorization'), 'token k_test');
  const file = m.calls[0].init.body.get('file');
  assert.equal(file.name, 'sample.exe');
  assert.equal(await file.text(), readFileSync(path, 'utf8'));

  await c.uploadFile(new Uint8Array([1, 2, 3]), { filename: 'b.bin' });
  assert.equal(m.calls[1].init.body.get('file').name, 'b.bin');
});

test('the upload error shape {error: {code, message}} is understood', async () => {
  const m = mock(json({ success: false, error: { code: 413, message: 'file_too_large' } }, 413));
  const err = await client(m.fetch).uploadFile(new Uint8Array([1])).catch((e) => e);
  assert.ok(err instanceof MlabError);
  assert.equal(err.message, 'file_too_large');
  assert.equal(err.status, 413);
});

// ---------------------------------------------------------------- wait helpers

const fast = { intervalMs: 1, maxIntervalMs: 2 };

test('waitForDomainScan follows the status to success and returns the v2 report', async () => {
  const seen = [];
  const m = mock(
    json({ status: 'pending' }),
    json({ status: 'scanning', done: 1, total: 4 }),
    json({ error: 'boom' }, 503), // transient: tolerated
    json({ error: 'boom' }, 503),
    json({ error: 'boom' }, 503),
    json({ status: 'success' }),
    json({ schema: 'domain-report/2', domain: 'x.com', status: 'completed', score: { value: 80, grade: 'B' }, findings: [] }),
  );
  const r = await client(m.fetch, { maxRetries: 0 }).waitForDomainScan('x.com', { ...fast, onProgress: (s) => seen.push(s.status) });
  assert.equal(r.schema, 'domain-report/2');
  assert.deepEqual(seen, ['pending', 'scanning', 'success']);
  assert.equal(m.calls.at(-1).url, 'https://mlab.sh/api/v1/scan/domain/report?domain=x.com');
});

test('waitForDomainScan throws ScanFailedError when the report says failed', async () => {
  const m = mock(json({ status: 'success' }), json({ schema: 'domain-report/2', status: 'failed', findings: [] }));
  await assert.rejects(client(m.fetch).waitForDomainScan('x.com', fast), ScanFailedError);
});

test('waitForDomainScan stops on a 4xx instead of polling it forever', async () => {
  const m = mock(json({ error: 'No scan found for the provided domain.' }, 400));
  await assert.rejects(client(m.fetch).waitForDomainScan('x.com', fast), NotFoundError);
  assert.equal(m.calls.length, 1);
});

test('waitForDomainScan gives up with ScanTimeoutError', async () => {
  const m = mock(json({ status: 'pending' }));
  const err = await client(m.fetch).waitForDomainScan('x.com', { timeoutMs: 30, intervalMs: 5 }).catch((e) => e);
  assert.ok(err instanceof ScanTimeoutError);
  assert.match(err.message, /last status: pending/);
});

test('waitForDomainScan honours the AbortSignal between polls', async () => {
  const ctrl = new AbortController();
  const p = client(mock(json({ status: 'pending' })).fetch).waitForDomainScan('x.com', { intervalMs: 10_000, signal: ctrl.signal });
  ctrl.abort(new Error('stop'));
  await assert.rejects(p, /stop/);
});

test('waitForFileScan treats 404 as pending, returns completed or partial, throws on failed', async () => {
  const m = mock(json({ error: 'Not found' }, 404), json({ status: 'running', tools_done: 1, tools_total: 3 }), json({ status: 'completed', file: { sha256: 'f' } }));
  const r = await client(m.fetch).waitForFileScan('f', fast);
  assert.equal(r.status, 'completed');
  assert.equal(m.calls.length, 3);

  const partial = await client(mock(json({ status: 'partial', file: {} })).fetch).waitForFileScan('f', fast);
  assert.equal(partial.status, 'partial');

  const failed = mock(json({ status: 'failed', error: { kind: 'scan_failed', message: 'The scan could not be completed.' } }));
  const err = await client(failed.fetch).waitForFileScan('f', fast).catch((e) => e);
  assert.ok(err instanceof ScanFailedError);
  assert.equal(err.message, 'The scan could not be completed.');
});

// ---------------------------------------------------------------- companion hosts

test('vuln host: bearer token, raw manifest body, cooldown 429 replayed, error-in-200 raised', async () => {
  const m = mock(json({ error: 'cooldown', message: 'Retry in 0 seconds.' }, 429, { 'retry-after': '0' }), json({ results: [], count: 3 }));
  const c = client(m.fetch, { vulnToken: 'vt' });
  const r = await c.vuln.scanManifest('{"lockfileVersion":3}', { filename: 'package-lock.json' });
  assert.equal(r.count, 3);
  assert.equal(m.calls.length, 2);
  assert.equal(m.calls[0].url, 'https://vuln.mlab.sh/api/v2/scan?filename=package-lock.json');
  assert.equal(m.calls[0].headers.get('authorization'), 'Bearer vt');
  assert.equal(m.calls[0].headers.get('content-type'), 'application/octet-stream');

  const bad = mock(json({ error: 'invalid_cve_id' }));
  await assert.rejects(client(bad.fetch).cve.get('nope'), InputError);
});

test('vuln.query accepts a purl or ecosystem/name and rejects anything else', async () => {
  const m = mock(json({ vulns: [] }));
  const c = client(m.fetch);
  await c.vuln.query('pkg:npm/lodash', { version: '4.17.20' });
  await c.vuln.query('crates.io/time', { allVersions: true });
  await c.vuln.query('pkg:npm/%40scope/x@1.0.0?arch=x');
  assert.deepEqual(JSON.parse(m.calls[0].init.body), { package: { purl: 'pkg:npm/lodash' }, version: '4.17.20' });
  assert.deepEqual(JSON.parse(m.calls[1].init.body), { package: { ecosystem: 'crates.io', name: 'time' } });
  assert.equal(m.calls.length, 3);
  assert.throws(() => c.vuln.query('lodash'), InputError);
  assert.throws(() => c.vuln.query('crates.io/time'), InputError, 'no version = every version: opt-in');
  assert.throws(() => c.vuln.query('pkg:npm/@scope/x'), InputError, 'a scope @ is not a version');
});

test('cve search maps filters to the host’s parameter names; exports come back as text', async () => {
  const m = mock(json({ total_results: 0, cves: [] }), new Response('id,description\nCVE-1,x\n'));
  const c = client(m.fetch, { cveBaseUrl: 'http://vuln.localhost' });
  await c.cve.search('openssl', { severity: 'HIGH', dateStart: '2025-01-01', minCvss: 7.5, kevOnly: true, page: 2, limit: 50 });
  assert.equal(m.calls[0].url, 'http://vuln.localhost/api/v1/cve?q=openssl&severity=HIGH&dateStart=2025-01-01&minCvss=7.5&kevOnly=1&page=2&limit=50');
  assert.equal(m.calls[0].headers.get('authorization'), null, 'the mlab key never goes to the CVE host');
  const csv = await c.cve.export('openssl', { format: 'csv' });
  assert.equal(typeof csv, 'string');
  assert.equal(m.calls[1].url, 'http://vuln.localhost/export/csv?q=openssl');
});

test('cve.forCpe sends the exact-version CPE and refuses a versionless one', async () => {
  const m = mock(json({ total_results: 0, cves: [] }));
  const c = client(m.fetch, { cveBaseUrl: 'http://vuln.localhost' });
  await c.cve.forCpe('cpe:2.3:a:php:php:8.4.28', { kevOnly: true });
  assert.equal(m.calls[0].url, 'http://vuln.localhost/api/v1/cve?kevOnly=1&cpe=cpe%3A2.3%3Aa%3Aphp%3Aphp%3A8.4.28');
  assert.throws(() => c.cve.forCpe('cpe:2.3:a:php:php:*'), InputError);
  assert.throws(() => c.cve.forCpe('php'), InputError);
});

test('actors: origin and updated_since, CVE lookups upper-cased, JSONL export is text', async () => {
  const m = mock(json({ items: [], total: 0, offset: 0, limit: 50 }), json({ actors: [] }), new Response('{"slug":"apt28"}\n'));
  const c = client(m.fetch);
  await c.actors.list({ origin: 'Russia', updatedSince: '2026-01-01T00:00:00Z', limit: 50 });
  await c.actors.byCve('cve-2024-3094');
  const jsonl = await c.actors.export({ format: 'jsonl' });
  assert.equal(m.calls[0].url, 'https://actors.mlab.sh/api/v1/actors?origin=Russia&updated_since=2026-01-01T00%3A00%3A00Z&limit=50');
  assert.equal(m.calls[1].url, 'https://actors.mlab.sh/api/v1/cves/CVE-2024-3094/actors');
  assert.equal(jsonl, '{"slug":"apt28"}\n');
});

// ---------------------------------------------------------------- routing

test('detectTarget recognises every shape mlab search does', () => {
  const cases = {
    'CVE-2024-3094': 'cve',
    'cve-2024-3094': 'cve',
    '8.8.8.8': 'ip',
    '2606:4700::1111': 'ip',
    '00:11:22:33:44:55': 'mac',
    '00-11-22-33-44-55': 'mac',
    'abuse@example.com': 'email',
    d41d8cd98f00b204e9800998ecf8427e: 'hash',
    '0x742d35Cc6634C0532925a3b844Bc454e4438f44e': 'crypto',
    bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq: 'crypto',
    '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa': 'crypto',
    'https://example.com/login': 'url',
    'example.com/x': 'url',
    '+33612345678': 'phone',
    'example.com': 'domain',
    '1.2.3': 'unknown',
    '': 'unknown',
  };
  for (const [input, want] of Object.entries(cases)) assert.equal(detectTarget(input), want, input);
  assert.equal(reportUrl('cve-2024-3094'), 'https://vuln.mlab.sh/cve/CVE-2024-3094');
  assert.equal(reportUrl('https://x.com/a'), 'https://mlab.sh/url?q=https%3A%2F%2Fx.com%2Fa');
  assert.equal(reportUrl('???'), undefined);
});

test('search routes a domain to its report and never launches a scan', async () => {
  const m = mock(json({ schema: 'domain-report/2', status: 'completed' }));
  const c = client(m.fetch);
  const r = await c.search(' example.com ');
  assert.equal(r.target, 'domain');
  assert.equal(m.calls[0].init.method, 'GET');
  assert.equal(m.calls[0].url, 'https://mlab.sh/api/v1/scan/domain/report?domain=example.com');
  await assert.rejects(c.search('???'), InputError);
  assert.equal(c.reportUrl('8.8.8.8'), 'https://mlab.sh/ip/8.8.8.8');
});

test('VERSION matches package.json', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(VERSION, pkg.version);
});
