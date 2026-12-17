/**
 * The auxiliary hosts: vuln.mlab.sh (CVE, SBOM, package queries) and
 * actors.mlab.sh (threat actors). Most routes are public; vuln takes an optional
 * personal token (`Authorization: Bearer`) that raises the scan quota. Both
 * report some failures inside a 200 with an `error` key, which is turned into
 * an error here so a caller never mistakes it for data.
 */
import { InputError } from './errors.js';
import { send, type CallOptions, type RequestBody, type Transport } from './http.js';
import type {
  ActorList,
  ActorsByCve,
  CveDetail,
  CveSearchResult,
  ManifestScan,
  ModuleCatalog,
  VulnQueryResult,
} from './types.js';

type Params = Record<string, string | number | boolean | undefined | null>;

/** `?a=1&b=2`, skipping unset values and `false`. */
export function query(params: Params): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === false || v === '') continue;
    parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(v === true ? '1' : String(v))}`);
  }
  return parts.length ? `?${parts.join('&')}` : '';
}

export const enc = encodeURIComponent;

class HostClient {
  readonly #token?: string;
  constructor(
    protected readonly t: Transport,
    readonly baseUrl: string,
    token?: string,
  ) {
    this.#token = token?.trim() || undefined;
  }

  protected fetchJson<T>(path: string, opts?: CallOptions): Promise<T> {
    return send<T>(this.t, this.baseUrl + path, { ...opts, headers: this.auth(), errorIn200: true });
  }

  protected fetchText(path: string, opts?: CallOptions): Promise<string> {
    return send<string>(this.t, this.baseUrl + path, { ...opts, headers: this.auth(), raw: true });
  }

  protected postBody<T>(path: string, body: RequestBody, contentType: string, retry: 'none' | 'cooldown', opts?: CallOptions): Promise<T> {
    return send<T>(this.t, this.baseUrl + path, {
      ...opts,
      method: 'POST',
      body,
      retry,
      headers: { ...this.auth(), 'Content-Type': contentType },
      errorIn200: true,
    });
  }

  private auth(): Record<string, string> {
    return this.#token ? { Authorization: `Bearer ${this.#token}` } : {};
  }
}

export interface CveFilters {
  /** `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. */
  severity?: string;
  /** ISO date, e.g. `2025-01-01`. */
  dateStart?: string;
  dateEnd?: string;
  vendor?: string;
  /** e.g. `CWE-79`. */
  cwe?: string;
  minCvss?: number;
  /** Only CVEs in CISA's Known Exploited Vulnerabilities catalog. */
  kevOnly?: boolean;
  /** Exact match on the query instead of full-text. */
  exact?: boolean;
  /** `cpe:2.3:a:vendor:product:version`: the server applies the NVD version ranges. Prefer `forCpe`. */
  cpe?: string;
}

export interface CveSearchOptions extends CveFilters, CallOptions {
  /** 0-based page. */
  page?: number;
  limit?: number;
}

const filterParams = (q: string, f: CveFilters): Params => ({
  q,
  severity: f.severity,
  dateStart: f.dateStart,
  dateEnd: f.dateEnd,
  vendor: f.vendor,
  cwe: f.cwe,
  minCvss: f.minCvss,
  kevOnly: f.kevOnly,
  exact: f.exact,
  cpe: f.cpe,
});

/** vuln.mlab.sh, CVE side. No key needed. */
export class CveClient extends HostClient {
  search(q: string, opts: CveSearchOptions = {}): Promise<CveSearchResult> {
    return this.fetchJson(`/api/v1/cve${query({ ...filterParams(q, opts), page: opts.page || undefined, limit: opts.limit })}`, opts);
  }

  /**
   * CVEs affecting one product version: the version-checked path. `search('php')`
   * is full-text and knows nothing of versions, so it is not a product check.
   */
  forCpe(cpe: string, opts: CveSearchOptions = {}): Promise<CveSearchResult> {
    const version = cpe.split(':')[5];
    if (!cpe.startsWith('cpe:2.3:') || !version || version === '*' || version === '-') {
      throw new InputError(`'${cpe}' has no exact version: use cpe:2.3:a:vendor:product:version (e.g. cpe:2.3:a:php:php:8.4.28).`);
    }
    return this.search('', { ...opts, cpe });
  }

  /** CVEs published in the last 7 days. */
  latest(opts?: CallOptions): Promise<CveSearchResult> {
    return this.fetchJson('/api/v1/cve/latest', opts);
  }

  get(id: string, opts?: CallOptions): Promise<CveDetail> {
    return this.fetchJson(`/api/v1/cve/${enc(id)}`, opts);
  }

  /** Bulk dump, the heaviest anonymous route (per-IP budget, 429 + Retry-After). */
  dump(opts: { dateStart?: string; dateEnd?: string; minCvss?: number } & CallOptions = {}): Promise<unknown> {
    return this.fetchJson(`/api/v1/cve/dump${query({ dateStart: opts.dateStart, dateEnd: opts.dateEnd, minCvss: opts.minCvss })}`, opts);
  }

  stats(opts?: CallOptions): Promise<unknown> {
    return this.fetchJson('/api/v1/stats', opts);
  }

  sources(opts?: CallOptions): Promise<unknown> {
    return this.fetchJson('/api/v1/sources', opts);
  }

  /** National CERT advisories. With `cve` the answer is an object, otherwise a list. */
  advisories(opts: { cve?: string; country?: string; limit?: number } & CallOptions = {}): Promise<unknown> {
    return this.fetchJson(`/api/v1/advisories${query({ cve: opts.cve, country: opts.country, limit: opts.limit })}`, opts);
  }

  /** CVE count per month for one vendor and year: `{ months: number[12] }`. */
  vendorMonths(vendor: string, year: number, opts?: CallOptions): Promise<{ months: number[] } & Record<string, unknown>> {
    return this.fetchJson(`/api/v1/vendor/${enc(vendor)}/months${query({ year })}`, opts);
  }

  /** CSV or RSS of a search, as text. These live at the site root, not under /api/v1. */
  export(q: string, opts: CveFilters & CallOptions & { format?: 'csv' | 'rss' } = {}): Promise<string> {
    const path = opts.format === 'rss' ? '/rss' : '/export/csv';
    return this.fetchText(`${path}${query(filterParams(q, opts))}`, opts);
  }
}

export interface ManifestOptions extends CallOptions {
  /** Force the manifest format instead of letting the server detect it (`npm`, `cargo`, `pip`…). */
  format?: string;
}

/** vuln.mlab.sh, package side: lockfile/SBOM scans and OSV-style queries. */
export class VulnClient extends HostClient {
  /**
   * Scan a lockfile or SBOM sent as is; the server detects the format. A 429
   * here is the scan cooldown (nothing was spent), so it is waited out when short.
   */
  scanManifest(content: string | Uint8Array, opts: ManifestOptions & { filename?: string } = {}): Promise<ManifestScan> {
    const path = `/api/v2/scan${query({ filename: opts.filename ?? 'manifest', format: opts.format })}`;
    const body = typeof content === 'string' ? content : new Uint8Array(content);
    return this.postBody(path, body, 'application/octet-stream', 'cooldown', opts);
  }

  /** Scan a lockfile published at a URL; the server fetches it. */
  scanManifestUrl(url: string, opts: ManifestOptions = {}): Promise<ManifestScan> {
    return this.fetchJson(`/api/v2/scan${query({ url, format: opts.format })}`, opts);
  }

  /**
   * Vulnerabilities of one package version: a purl (`pkg:npm/lodash@4.17.20`) or
   * `ecosystem/name` with `version`. Without a version the server lists every
   * vulnerability of every version, so that takes `allVersions: true`.
   */
  query(coordinate: string, opts: { version?: string; allVersions?: boolean } & CallOptions = {}): Promise<VulnQueryResult> {
    const purlVersion = coordinate.startsWith('pkg:') && coordinate.split(/[?#]/)[0].split('/').pop()?.includes('@');
    if (!opts.version && !purlVersion && !opts.allVersions) {
      throw new InputError(`'${coordinate}' has no version: pass { version }, a purl with @version, or { allVersions: true } for every version's vulnerabilities.`);
    }
    let pkg: Record<string, string>;
    if (coordinate.startsWith('pkg:')) {
      pkg = { purl: coordinate };
    } else {
      const i = coordinate.indexOf('/');
      if (i <= 0 || i === coordinate.length - 1) {
        throw new InputError(`'${coordinate}' is not a package coordinate: use a purl (pkg:cargo/time) or ecosystem/name (crates.io/time).`);
      }
      pkg = { ecosystem: coordinate.slice(0, i), name: coordinate.slice(i + 1) };
    }
    const payload: Record<string, unknown> = { package: pkg };
    if (opts.version) payload.version = opts.version;
    return this.postBody('/api/v2/query', JSON.stringify(payload), 'application/json', 'none', opts);
  }
}

export interface ActorFilters extends CallOptions {
  /** Suspected country of origin (the API calls it `origin`; `country` would be ignored). */
  origin?: string;
  motivation?: string;
  sector?: string;
  /** Only actors changed since this ISO timestamp. */
  updatedSince?: string;
  /** Page size, 500 at most. */
  limit?: number;
  offset?: number;
}

/** actors.mlab.sh. Public and read-only. Data: ETDA Threat Group Cards + MITRE ATT&CK, CC BY-NC-SA 4.0. */
export class ActorsClient extends HostClient {
  list(f: ActorFilters = {}): Promise<ActorList> {
    return this.fetchJson(
      `/api/v1/actors${query({ origin: f.origin, motivation: f.motivation, sector: f.sector, updated_since: f.updatedSince, limit: f.limit, offset: f.offset || undefined })}`,
      f,
    );
  }

  /** One actor by slug, e.g. `apt28`. */
  get(slug: string, opts?: CallOptions): Promise<Record<string, unknown>> {
    return this.fetchJson(`/api/v1/actors/${enc(slug)}`, opts);
  }

  /** Actors documented exploiting a CVE. */
  byCve(cve: string, opts?: CallOptions): Promise<ActorsByCve> {
    return this.fetchJson(`/api/v1/cves/${enc(cve.trim().toUpperCase())}/actors`, opts);
  }

  /** STIX 2.1 bundle for one actor. */
  stix(slug: string, opts?: CallOptions): Promise<Record<string, unknown>> {
    return this.fetchJson(`/actors/${enc(slug)}.stix.json`, opts);
  }

  /** Every actor, as CSV or JSON Lines text. */
  export(opts: { format?: 'csv' | 'jsonl' } & CallOptions = {}): Promise<string> {
    return this.fetchText(opts.format === 'jsonl' ? '/export/actors.jsonl' : '/export/actors.csv', opts);
  }
}

export const MODULE_CATALOG_URL = 'https://raw.githubusercontent.com/mlab-sh/mlab-cli/main/modules.json';

/** The mlab-cli module catalog (UniFi, MikroTik, Proxmox, Cloudflare, Scaleway auditors). */
export class ModulesClient {
  constructor(
    private readonly t: Transport,
    readonly catalogUrl = MODULE_CATALOG_URL,
  ) {}

  available(opts?: CallOptions): Promise<ModuleCatalog> {
    return send<ModuleCatalog>(this.t, this.catalogUrl, opts);
  }
}
