/**
 * Response shapes. Only the fields the API documents are named; every payload
 * keeps an index signature because the contracts are additive (new fields
 * appear, none are renamed), and a client must not break on one it does not know.
 */

type Open = { [key: string]: unknown };

export interface Finding extends Open {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | string;
  title: string;
  detail?: string;
}

/** `GET /api/v1/` */
export interface Identity extends Open {
  auth?: 'api_key' | string;
  message?: string;
  organization?: string;
  plan?: string;
}

export type LimitType = 'domain' | 'ip' | 'file' | 'crypto';

/** `GET /api/v1/limit/{type}` */
export interface Limit {
  scan_type: LimitType;
  remaining: number;
  total: number;
}

export interface IpLookup extends Open {
  ip: string;
  reserved?: boolean;
  isp?: string;
  org?: string;
  as?: string;
  city?: string;
  region?: string;
  country?: string;
  country_code?: string;
}

export interface UrlLookup extends Open {
  url?: string;
  scheme?: string;
  host?: string;
  findings?: Finding[];
}

export interface HashLookup extends Open {
  hash: string;
  algorithm?: string;
  found?: boolean;
  verdict?: string;
  findings?: Finding[];
}

/** Bulk answers carry the results plus the rows the API could not use. */
export interface BulkLookup<T> extends Open {
  results: T[];
  not_queryable?: unknown[];
  invalid?: unknown[];
  deferred?: unknown[];
  errors?: unknown[];
}

export interface EmailLookup extends Open {
  email: string;
  domain?: string;
  is_disposable?: boolean;
  is_free_provider?: boolean;
  is_role?: boolean;
  findings?: Finding[];
}

export interface PhoneLookup extends Open {
  input: string;
  valid?: boolean;
  verdict?: string;
  country_code?: string;
  line_type?: string;
  findings?: Finding[];
}

export interface MacLookup extends Open {
  mac: string;
  vendor?: string;
  oui?: string;
  verdict?: string;
  randomized?: boolean;
  findings?: Finding[];
}

export interface CryptoLookup extends Open {
  address: string;
  chain?: string;
  /** `detected` from the address, `explicit` when a chain was passed, or `default`. */
  chain_source?: 'detected' | 'explicit' | 'default' | string;
}

export interface IocExtraction extends Open {
  status: string;
  /** Indicators grouped by kind (`ip`, `domain`, `url`, `hash`, `cve`…). */
  iocs: Record<string, { value: string; link?: string }[]>;
  ioc_total: number;
  truncated: boolean;
  /** Only with `risk`. */
  risk?: { score: number; band: 'clean' | 'suspect' | 'high' | 'critical'; action: 'allow' | 'quarantine' | 'drop'; reasons?: unknown[] } & Open;
}

export interface BashReport extends Open {
  file?: { sha256?: string; filename?: string } & Open;
  suspicious?: unknown[];
  iocs?: IocExtraction['iocs'];
  ioc_total?: number;
}

export interface NetworkCapture extends Open {
  requests?: ({ url: string; method?: string; status?: number; resourceType?: string; failed?: boolean; errorText?: string } & Open)[];
  totalBytes?: number;
}

/** `POST /api/v1/scan/domain` */
export interface DomainScanLaunch extends Open {
  domain?: string;
  status?: string;
}

/** `GET /api/v1/scan/domain/status` */
export interface DomainStatus extends Open {
  /** `pending`, `scanning`, then `success` once the scan stopped (failed scans included: read the report). */
  status: 'pending' | 'scanning' | 'success' | string;
  message?: string;
  done?: number;
  total?: number;
  parts?: { name: string; ended: boolean }[];
}

/** `GET /api/v1/scan/domain/report`, schema `domain-report/2`. */
export interface DomainReport extends Open {
  schema: 'domain-report/2' | string;
  domain: string;
  status: 'completed' | 'partial' | 'failed' | 'in_progress';
  scan_date: string;
  /** `null` while the scan is in progress. */
  score: { value: number; grade: string } | null;
  findings: (Finding & { section?: string })[];
  registration?: Open;
  dns?: Open;
  mail?: Open;
  web?: Open;
  certificates?: Open;
  surface?: Open;
}

export interface SslCertificate extends Open {
  common_name: string;
  issuer_name: string;
  not_before: string;
  not_after: string;
  name_value?: string;
  serial_number?: string;
}

/** `GET /api/v1/scan/domain/results`: the legacy v1 payload, frozen upstream. */
export interface DomainResultsV1 extends Open {
  domain: string;
  status: string;
  scan_date: string;
  results: {
    subdomains?: string[];
    subdomains_suspicious?: { keyword: string; subdomain: string }[];
    dns?: Open;
    ssl?: SslCertificate[];
    files?: { security_txt?: string; robots_txt?: string };
  } & Open;
}

/** `POST /upload/file` */
export interface FileUpload extends Open {
  success: boolean;
  filename?: string;
  sha256: string;
  job_launched?: boolean;
}

/** `GET /api/v1/scan/file/results` */
export interface FileResults extends Open {
  status: 'pending' | 'running' | 'completed' | 'partial' | 'failed' | string;
  file: { sha256: string; filename?: string; md5?: string; size?: number; mime_type?: string } & Open;
  tools_total?: number;
  tools_done?: number;
  tools?: ({ tool: string; status?: string } & Open)[];
  findings?: Finding[];
  verdict?: unknown;
  error?: { kind: string; message: string; reason?: string };
}

/** `GET /api/v1/scan/file/output` */
export interface FileToolOutput extends Open {
  tool?: string;
  is_json: boolean;
  /** Raw output; a JSON string when `is_json` is true. */
  output: string;
}

// ---- vuln.mlab.sh ----

export interface CveSummary extends Open {
  id: string;
  description?: string;
  published?: string;
  cvss_score?: number | null;
  cvss_severity?: string | null;
  in_kev?: boolean | null;
}

export interface CveSearchResult extends Open {
  total_results: number;
  results_per_page?: number;
  start_index?: number;
  cves: CveSummary[];
}

export interface CveDetail extends CveSummary {
  last_modified?: string;
  status?: string;
  cvss_vector?: string | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  kev_date_added?: string | null;
  kev_due_date?: string | null;
  weaknesses?: unknown[];
  references?: { url: string; source?: string; tags?: string[] }[];
}

export interface VulnQueryResult extends Open {
  vulns?: Open[];
}

export interface ManifestScan extends Open {
  /** One entry per package, each with its `vulns`. */
  results?: ({ vulns?: Open[] } & Open)[];
  count?: number;
  cached?: boolean;
  tier?: string;
  truncation?: Open;
  limits?: { max_packages?: number; cooldown_secs?: number } & Open;
}

// ---- actors.mlab.sh ----

export interface ActorSummary extends Open {
  slug: string;
  name?: string;
  origin?: string;
}

export interface ActorList extends Open {
  items: ActorSummary[];
  total: number;
  offset: number;
  limit: number;
}

export interface ActorsByCve extends Open {
  actors: ActorSummary[];
}

export interface ModuleCatalog {
  schema: number;
  modules: { name: string; binary: string; repo: string; description: string; targets: string[] }[];
}
