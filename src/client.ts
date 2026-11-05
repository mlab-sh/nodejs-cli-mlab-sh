import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { detectTarget, reportUrl, type Target } from './detect.js';
import { AuthenticationError, InputError, MlabError, NetworkError, NotFoundError, ScanFailedError, ScanTimeoutError, type Quota } from './errors.js';
import { ActorsClient, CveClient, enc, ModulesClient, query, VulnClient } from './hosts.js';
import { send, sleep, type CallOptions, type FetchLike, type SendOptions, type Transport } from './http.js';
import type {
  BashReport,
  BulkLookup,
  CryptoLookup,
  CveDetail,
  DomainReport,
  DomainResultsV1,
  DomainScanLaunch,
  DomainStatus,
  EmailLookup,
  FileResults,
  FileToolOutput,
  FileUpload,
  HashLookup,
  Identity,
  IocExtraction,
  IpLookup,
  Limit,
  LimitType,
  MacLookup,
  NetworkCapture,
  PhoneLookup,
  SslCertificate,
  UrlLookup,
} from './types.js';

export const VERSION = '1.0.0';

export const DEFAULT_BASE_URL = 'https://mlab.sh';
export const DEFAULT_CVE_BASE_URL = 'https://vuln.mlab.sh';
export const DEFAULT_ACTORS_BASE_URL = 'https://actors.mlab.sh';

export interface MlabClientOptions {
  /** API key. Defaults to `MLAB_API_KEY`. Lookups work without one at the anonymous quota. */
  apiKey?: string;
  /** Site root of the instance, without `/api/v1`. Defaults to `MLAB_HOSTNAME`, then https://mlab.sh. */
  baseUrl?: string;
  /** CVE / SBOM host. Defaults to `MLAB_CVE_HOSTNAME`, then https://vuln.mlab.sh. */
  cveBaseUrl?: string;
  /** Threat-actor host. Defaults to `MLAB_ACTORS_HOSTNAME`, then https://actors.mlab.sh. */
  actorsBaseUrl?: string;
  /** Personal vuln.mlab.sh token, raises the SBOM scan quota. Defaults to `MLAB_VULN_TOKEN`. */
  vulnToken?: string;
  /** Per-request timeout. Default 60 000 ms. */
  timeoutMs?: number;
  /** Extra attempts for safe (GET) requests on network errors, 5xx and short 429s. Default 2. */
  maxRetries?: number;
  /** A `fetch` implementation (tests, proxies). Defaults to the global one. */
  fetch?: FetchLike;
  /** Appended to the User-Agent, e.g. `my-soar/2.1`. */
  userAgent?: string;
}

export interface WaitOptions extends CallOptions {
  /** Give up after this long. Default 15 minutes. The scan keeps running server-side. */
  timeoutMs?: number;
  /** First poll interval. Default 2000 ms; grows ×1.5 per poll. */
  intervalMs?: number;
  /** Longest poll interval. Default 15 000 ms. */
  maxIntervalMs?: number;
}

export interface DomainWaitOptions extends WaitOptions {
  /** Called with each status answer. */
  onProgress?: (status: DomainStatus) => void;
}

export interface FileWaitOptions extends WaitOptions {
  /** Called with each results answer. */
  onProgress?: (results: FileResults) => void;
}

export type FileInput = string | Blob | Uint8Array | ArrayBuffer;

export interface SearchResult {
  target: Exclude<Target, 'unknown'>;
  result: unknown;
}

const env = (name: string): string | undefined => {
  const v = typeof process !== 'undefined' ? process.env?.[name]?.trim() : undefined;
  return v || undefined;
};

const trimSlash = (u: string) => u.replace(/\/+$/, '');

/** Consecutive transient failures a wait helper tolerates before giving up. */
const MAX_POLL_ERRORS = 5;

const isTransient = (e: unknown) => e instanceof NetworkError || (e instanceof MlabError && e.kind === 'other');

/**
 * Client for the mlab.sh API (`/api/v1`) and its companion hosts.
 *
 * ```ts
 * const mlab = new MlabClient(); // reads MLAB_API_KEY
 * const ip = await mlab.lookupIp('8.8.8.8');
 * ```
 */
export class MlabClient {
  readonly #apiKey?: string;
  readonly #t: Transport;
  /** Site root, e.g. `https://mlab.sh`. */
  readonly baseUrl: string;
  /** `${baseUrl}/api/v1`. */
  readonly apiUrl: string;
  readonly cveBaseUrl: string;
  /** CVE search, detail, feeds and exports on vuln.mlab.sh. */
  readonly cve: CveClient;
  /** Lockfile / SBOM scans and package queries on vuln.mlab.sh. */
  readonly vuln: VulnClient;
  /** Threat actors on actors.mlab.sh. */
  readonly actors: ActorsClient;
  /** The mlab-cli module catalog. */
  readonly modules: ModulesClient;
  /** Quota from the `X-RateLimit-*` headers of the last answer that carried them (scan calls made with a key). */
  lastQuota?: Quota;

  constructor(options: MlabClientOptions = {}) {
    this.#apiKey = (options.apiKey ?? env('MLAB_API_KEY'))?.trim() || undefined;
    this.baseUrl = trimSlash(options.baseUrl ?? env('MLAB_HOSTNAME') ?? DEFAULT_BASE_URL);
    this.apiUrl = `${this.baseUrl}/api/v1`;
    this.cveBaseUrl = trimSlash(options.cveBaseUrl ?? env('MLAB_CVE_HOSTNAME') ?? DEFAULT_CVE_BASE_URL);
    const actorsBaseUrl = trimSlash(options.actorsBaseUrl ?? env('MLAB_ACTORS_HOSTNAME') ?? DEFAULT_ACTORS_BASE_URL);
    const fetchImpl = options.fetch ?? (globalThis.fetch as FetchLike | undefined);
    if (!fetchImpl) throw new MlabError('No fetch implementation: use Node 18+ or pass `fetch`.');
    this.#t = {
      fetch: fetchImpl,
      timeoutMs: options.timeoutMs ?? 60_000,
      maxRetries: Math.max(0, options.maxRetries ?? 2),
      userAgent: `mlab-sh-node/${VERSION}${options.userAgent ? ` ${options.userAgent}` : ''}`,
      onQuota: (q) => {
        this.lastQuota = q;
      },
    };
    const vulnToken = options.vulnToken ?? env('MLAB_VULN_TOKEN');
    this.cve = new CveClient(this.#t, this.cveBaseUrl, vulnToken);
    this.vuln = new VulnClient(this.#t, this.cveBaseUrl, vulnToken);
    this.actors = new ActorsClient(this.#t, actorsBaseUrl);
    this.modules = new ModulesClient(this.#t);
  }

  /** Whether an API key is configured. The key itself is never exposed. */
  get hasApiKey(): boolean {
    return this.#apiKey !== undefined;
  }

  private request<T>(url: string, opts: SendOptions = {}): Promise<T> {
    const headers: Record<string, string> = { ...opts.headers };
    if (this.#apiKey) headers.Authorization = `token ${this.#apiKey}`;
    return send<T>(this.#t, url, { ...opts, headers, keySent: !!this.#apiKey });
  }

  private get<T>(path: string, opts?: CallOptions): Promise<T> {
    return this.request<T>(this.apiUrl + path, { signal: opts?.signal });
  }

  private post<T>(path: string, payload: unknown, opts?: CallOptions): Promise<T> {
    return this.request<T>(this.apiUrl + path, {
      method: 'POST',
      body: JSON.stringify(payload),
      headers: { 'Content-Type': 'application/json' },
      signal: opts?.signal,
    });
  }

  // ---------------------------------------------------------------- account

  /**
   * Check the key: organization and plan. Throws `AuthenticationError` when the
   * key is missing or not recognised (the API greets unknown callers with a 200).
   */
  async whoami(opts?: CallOptions): Promise<Identity> {
    const v = await this.get<Identity>('/', opts);
    if (!v?.organization && v?.auth !== 'api_key') {
      throw new AuthenticationError(this.#apiKey ? 'API key not recognized.' : 'No API key: pass `apiKey` to MlabClient or set MLAB_API_KEY.', {
        body: v,
      });
    }
    return v;
  }

  /** Remaining quota for one scan type. */
  getLimit(type: LimitType, opts?: CallOptions): Promise<Limit> {
    return this.get(`/limit/${enc(type)}`, opts);
  }

  /** Remaining quota for every scan type. */
  async getLimits(opts?: CallOptions): Promise<Record<LimitType, Limit>> {
    const types: LimitType[] = ['domain', 'ip', 'file', 'crypto'];
    const all = await Promise.all(types.map((t) => this.getLimit(t, opts)));
    return Object.fromEntries(types.map((t, i) => [t, all[i]])) as Record<LimitType, Limit>;
  }

  // ---------------------------------------------------------------- lookups

  lookupIp(ip: string, opts?: CallOptions): Promise<IpLookup> {
    return this.get(`/scan/ip${query({ ip })}`, opts);
  }

  /**
   * Static URL analysis. `resolve: true` makes the server actually fetch the
   * link and follow redirects: opt-in, since the URL may be hostile.
   */
  lookupUrl(url: string, opts: { resolve?: boolean } & CallOptions = {}): Promise<UrlLookup> {
    return this.get(`/scan/url${query({ url, resolve: opts.resolve })}`, opts);
  }

  /** MD5, SHA-1 or SHA-256 reputation. */
  lookupHash(hash: string, opts?: CallOptions): Promise<HashLookup> {
    return this.get(`/scan/hash${query({ hash })}`, opts);
  }

  /** Bulk hash lookup. Unusable rows come back in `invalid` / `not_queryable` instead of failing the batch. */
  lookupHashes(hashes: string[], opts?: CallOptions): Promise<BulkLookup<HashLookup>> {
    return this.post('/scan/hash', { hashes }, opts);
  }

  lookupEmail(email: string, opts?: CallOptions): Promise<EmailLookup> {
    return this.get(`/scan/email${query({ email })}`, opts);
  }

  /** E.164 number, with the leading `+`. */
  lookupPhone(number: string, opts?: CallOptions): Promise<PhoneLookup> {
    return this.get(`/scan/phone${query({ number })}`, opts);
  }

  lookupMac(mac: string, opts?: CallOptions): Promise<MacLookup> {
    return this.get(`/scan/mac${query({ mac })}`, opts);
  }

  /**
   * Blockchain address lookup. Pass `chain` only to override detection: an
   * explicit chain short-circuits the server's classification.
   */
  lookupCrypto(address: string, opts: { chain?: string } & CallOptions = {}): Promise<CryptoLookup> {
    return this.get(`/scan/crypto${query({ address, chain: opts.chain })}`, opts);
  }

  lookupCryptoAddresses(addresses: string[], opts: { chain?: string } & CallOptions = {}): Promise<BulkLookup<CryptoLookup>> {
    return this.post('/scan/crypto', opts.chain ? { addresses, chain: opts.chain } : { addresses }, opts);
  }

  /**
   * Extract every indicator from up to 1 MB of text (defanged forms included).
   * `risk` adds SMS threat scoring: `fast` is offline, `deep` makes outbound requests.
   */
  extractIocs(text: string, opts: { risk?: 'fast' | 'deep' | boolean; country?: string } & CallOptions = {}): Promise<IocExtraction> {
    if (!text.trim()) return Promise.reject(new InputError('Nothing to analyse: the text is empty.'));
    const risk = opts.risk === true ? 'true' : opts.risk || undefined;
    return this.post(`/scan/ioc${query({ risk, country: opts.country })}`, { text }, opts);
  }

  /** Analyse a shell script (1 MB max): stores the report, then reads it back. */
  async analyzeBash(content: string | Uint8Array, opts: { filename?: string } & CallOptions = {}): Promise<BashReport> {
    const bytes = typeof content === 'string' ? Buffer.from(content, 'utf8') : Buffer.from(content);
    if (bytes.length === 0) throw new InputError('The script is empty.');
    const posted = await this.post<{ sha256?: string }>(
      '/scan/file/bash',
      { content_b64: bytes.toString('base64'), filename: opts.filename ?? 'script.sh' },
      opts,
    );
    if (!posted?.sha256) throw new MlabError('The API accepted the script but returned no hash.', { body: posted });
    return this.getBashReport(posted.sha256, opts);
  }

  getBashReport(sha256: string, opts?: CallOptions): Promise<BashReport> {
    return this.get(`/scan/file/bash${query({ sha256 })}`, opts);
  }

  /** Load a page in a real browser upstream and list the requests it makes. Slow. */
  captureNetwork(url: string, opts?: CallOptions): Promise<NetworkCapture> {
    return this.get(`/scan/domain/loadnetworkrequest${query({ url })}`, opts);
  }

  getSsl(domain: string, opts?: CallOptions): Promise<SslCertificate[]> {
    return this.get(`/domain/ssl${query({ domain })}`, opts);
  }

  // ---------------------------------------------------------------- domain scans

  /** Launch a domain scan (spends one domain quota unit). Follow it with `waitForDomainScan`. */
  scanDomain(domain: string, opts?: CallOptions): Promise<DomainScanLaunch> {
    return this.post('/scan/domain', { domain }, opts);
  }

  getDomainStatus(domain: string, opts?: CallOptions): Promise<DomainStatus> {
    return this.get(`/scan/domain/status${query({ domain })}`, opts);
  }

  /** The full report, schema `domain-report/2`. */
  getDomainReport(domain: string, opts?: CallOptions): Promise<DomainReport> {
    return this.get(`/scan/domain/report${query({ domain })}`, opts);
  }

  /** The legacy v1 results, frozen upstream. Prefer `getDomainReport`. */
  getDomainResults(domain: string, opts?: CallOptions): Promise<DomainResultsV1> {
    return this.get(`/scan/domain/results${query({ domain })}`, opts);
  }

  /**
   * Poll a launched scan until it stops, then return the v2 report.
   * Throws `ScanFailedError` on a failed scan, `ScanTimeoutError` past `timeoutMs`.
   */
  async waitForDomainScan(domain: string, opts: DomainWaitOptions = {}): Promise<DomainReport> {
    let last = 'pending';
    await this.poll(opts, `domain scan of ${domain}`, () => last, async () => {
      const s = await this.getDomainStatus(domain, opts);
      last = s.status;
      opts.onProgress?.(s);
      if (['failed', 'fail', 'error'].includes(s.status)) throw new ScanFailedError(`The scan of ${domain} failed.`, { body: s });
      return s.status === 'success';
    }, true);
    // The status route says `success` for failed scans too; the report knows.
    const report = await this.getDomainReport(domain, opts);
    if (report.status === 'failed') throw new ScanFailedError(`The scan of ${domain} failed.`, { body: report });
    return report;
  }

  // ---------------------------------------------------------------- file scans

  /**
   * Upload a file for static analysis (10 MB Free, 100 MB paid). A string is a
   * path on disk. The upload lives at the site root (`/upload/file`), not under /api/v1.
   */
  async uploadFile(input: FileInput, opts: { filename?: string } & CallOptions = {}): Promise<FileUpload> {
    let blob: Blob;
    let filename = opts.filename;
    if (typeof input === 'string') {
      blob = new Blob([await readFile(input)]);
      filename ??= basename(input);
    } else if (input instanceof Blob) {
      blob = input;
      filename ??= (input as Blob & { name?: string }).name;
    } else {
      blob = new Blob([input instanceof ArrayBuffer ? input : new Uint8Array(input)]);
    }
    const form = new FormData();
    form.append('file', blob, filename || 'upload.bin');
    return this.request<FileUpload>(`${this.baseUrl}/upload/file`, { method: 'POST', body: form, signal: opts.signal });
  }

  getFileResults(sha256: string, opts?: CallOptions): Promise<FileResults> {
    return this.get(`/scan/file/results${query({ sha256 })}`, opts);
  }

  /** One tool's raw output (the summary omits it). */
  getFileToolOutput(sha256: string, tool: string, opts?: CallOptions): Promise<FileToolOutput> {
    return this.get(`/scan/file/output${query({ sha256, tool })}`, opts);
  }

  /**
   * Poll a file analysis until `completed` or `partial` and return the results.
   * Throws `ScanFailedError` on `failed`, `ScanTimeoutError` past `timeoutMs`.
   */
  async waitForFileScan(sha256: string, opts: FileWaitOptions = {}): Promise<FileResults> {
    let last = 'pending';
    let results: FileResults | undefined;
    await this.poll(opts, `file analysis of ${sha256}`, () => last, async () => {
      try {
        results = await this.getFileResults(sha256, opts);
      } catch (e) {
        // No record yet: the analysis has not started writing.
        if (e instanceof NotFoundError) return false;
        throw e;
      }
      last = results.status;
      opts.onProgress?.(results);
      if (results.status === 'failed') {
        throw new ScanFailedError(results.error?.message ?? `The analysis of ${sha256} failed.`, { body: results });
      }
      return results.status === 'completed' || results.status === 'partial';
    }, false);
    return results as FileResults;
  }

  /** Shared poll loop: growing interval, a deadline, and a budget of transient errors. */
  private async poll(opts: WaitOptions, what: string, lastStatus: () => string, check: () => Promise<boolean>, sleepFirst: boolean): Promise<void> {
    const timeout = opts.timeoutMs ?? 15 * 60_000;
    const maxInterval = opts.maxIntervalMs ?? 15_000;
    const deadline = Date.now() + timeout;
    let interval = opts.intervalMs ?? 2_000;
    let errors = 0;
    for (let first = true; ; first = false) {
      if (!first || sleepFirst) {
        const left = deadline - Date.now();
        if (left <= 0) {
          throw new ScanTimeoutError(`Gave up on the ${what} after ${Math.round(timeout / 1000)} s (last status: ${lastStatus()}). It keeps running server-side.`);
        }
        await sleep(Math.min(interval, left), opts.signal);
        interval = Math.min(interval * 1.5, maxInterval);
      }
      try {
        if (await check()) return;
        errors = 0;
      } catch (e) {
        if (!isTransient(e) || ++errors >= MAX_POLL_ERRORS) throw e;
      }
    }
  }

  // ---------------------------------------------------------------- routing

  /**
   * Detect what a value is and run the matching lookup, like `mlab search`.
   * A domain returns its last report: searching never launches a scan.
   */
  async search(value: string, opts?: CallOptions): Promise<SearchResult> {
    const v = value.trim();
    const target = detectTarget(v);
    const run: Record<Exclude<Target, 'unknown'>, () => Promise<unknown>> = {
      cve: (): Promise<CveDetail> => this.cve.get(v, opts),
      ip: () => this.lookupIp(v, opts),
      mac: () => this.lookupMac(v, opts),
      email: () => this.lookupEmail(v, opts),
      hash: () => this.lookupHash(v, opts),
      crypto: () => this.lookupCrypto(v, opts),
      url: () => this.lookupUrl(v, opts),
      phone: () => this.lookupPhone(v, opts),
      domain: () => this.getDomainReport(v, opts),
    };
    if (target === 'unknown') throw new InputError(`Could not tell what '${v}' is.`);
    return { target, result: await run[target]() };
  }

  /** The web page for a value on this instance (what `mlab open --print` prints). */
  reportUrl(value: string): string | undefined {
    return reportUrl(value, this.baseUrl, this.cveBaseUrl);
  }

  /** Keeps the key out of logs and `console.log(client)`. */
  toJSON(): Record<string, unknown> {
    return { baseUrl: this.baseUrl, cveBaseUrl: this.cveBaseUrl, hasApiKey: this.hasApiKey };
  }
}
