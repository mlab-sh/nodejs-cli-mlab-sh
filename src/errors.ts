/**
 * Typed errors. Every failure the SDK raises is an `MlabError`, so a caller can
 * catch one class and branch on `kind`, or catch the subclass it cares about.
 *
 * The status alone is not enough: the API answers 400 for quota, maintenance
 * and bad input alike, with the reason in `{"error": "..."}`. The message is
 * classified the same way mlab-cli does it (src/error.rs).
 */

/** Quota as reported by the `X-RateLimit-*` headers of a scan call made with an API key. */
export interface Quota {
  /** `X-RateLimit-Limit`: scans allowed in the window. */
  limit: number;
  /** `X-RateLimit-Remaining`: scans left in the window. */
  remaining: number;
  /** `X-RateLimit-Resource`: the counter this call spent (`domain`, `ip`, `file`, `crypto`…). */
  resource: string;
  /** `X-RateLimit-Window`: window length in seconds (a rolling 24 h). */
  windowSeconds: number;
}

export type ErrorKind =
  | 'auth'
  | 'forbidden'
  | 'quota'
  | 'input'
  | 'not_found'
  | 'maintenance'
  | 'network'
  | 'scan_failed'
  | 'scan_timeout'
  | 'other';

export interface MlabErrorOptions {
  status?: number;
  body?: unknown;
  quota?: Quota;
  url?: string;
  cause?: unknown;
}

export class MlabError extends Error {
  readonly kind: ErrorKind = 'other';
  /** HTTP status, when the server answered. */
  readonly status?: number;
  /** Parsed JSON body (or raw text) of the failed response. */
  readonly body?: unknown;
  /** Quota headers seen on the failed response, if any. */
  readonly quota?: Quota;
  /** URL of the request that failed. */
  readonly url?: string;

  constructor(message: string, options: MlabErrorOptions = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = new.target.name;
    this.status = options.status;
    this.body = options.body;
    this.quota = options.quota;
    this.url = options.url;
  }
}

/** 401: no key on a route that needs one, or a key the server does not know (unknown, expired or revoked). */
export class AuthenticationError extends MlabError {
  override readonly kind = 'auth';
}

/** 403: the key lacks the permission (scope) the route needs, or the route is closed to API keys. */
export class ForbiddenError extends MlabError {
  override readonly kind = 'forbidden';
  /** The missing scope id named by the server (`scan.domain`, `cases.write`…), when it names one. */
  readonly scope?: string;
  constructor(message: string, options: MlabErrorOptions = {}) {
    super(message, options);
    this.scope = /'([a-z]+(?:\.[a-z]+)?)' permission/.exec(message)?.[1];
  }
}

/** 429, or a 400 that says a limit was reached. */
export class QuotaError extends MlabError {
  override readonly kind = 'quota';
  /** Seconds to wait, from `Retry-After`, when the server sent one. */
  readonly retryAfter?: number;
  constructor(message: string, options: MlabErrorOptions & { retryAfter?: number } = {}) {
    super(message, options);
    this.retryAfter = options.retryAfter;
  }
}

/** The input was refused as malformed (bad domain, bad hash, empty text…). */
export class InputError extends MlabError {
  override readonly kind = 'input';
}

/** Nothing on record: no scan for this domain, no results for this hash yet, unknown CVE… */
export class NotFoundError extends MlabError {
  override readonly kind = 'not_found';
}

/** The platform is in maintenance; retry in a few minutes. */
export class MaintenanceError extends MlabError {
  override readonly kind = 'maintenance';
}

/** No HTTP answer: DNS, TLS, connection refused, or the request timed out. */
export class NetworkError extends MlabError {
  override readonly kind = 'network';
}

/** A domain or file scan ended in `failed`. */
export class ScanFailedError extends MlabError {
  override readonly kind = 'scan_failed';
}

/** A wait helper gave up before the scan finished. The scan keeps running server-side. */
export class ScanTimeoutError extends MlabError {
  override readonly kind = 'scan_timeout';
}

/**
 * Pull the human-readable reason out of a body. The main API puts the
 * sentence in `error`; vuln.mlab.sh puts a code in `error` and the sentence in
 * `message`; the upload route answers `{"error": {"code", "message"}}`.
 */
export function extractMessage(status: number, body: unknown): string {
  if (body && typeof body === 'object' && !Array.isArray(body)) {
    const o = body as Record<string, unknown>;
    const text = (v: unknown) => (typeof v === 'string' && v !== '' ? v : undefined);
    const nested = o.error && typeof o.error === 'object' ? (o.error as Record<string, unknown>) : undefined;
    const err = text(o.error) ?? text(nested?.message);
    const msg = text(o.message);
    const found = err && msg && !err.includes(' ') ? msg : (err ?? msg);
    if (found) {
      const upgrade = o.upgrade && typeof o.upgrade === 'object' ? text((o.upgrade as Record<string, unknown>).message) : undefined;
      return upgrade ? `${found} ${upgrade}` : found;
    }
  }
  if (typeof body === 'string') {
    const t = body.trim();
    if (t && t.length <= 200 && !t.startsWith('{') && !t.startsWith('<')) return t;
  }
  return `HTTP ${status}`;
}

type ErrorClass = new (message: string, options?: MlabErrorOptions) => MlabError;

/** Which class a message belongs to when the status does not settle it. */
export function classify(status: number | undefined, message: string): ErrorClass {
  if (status === 401) return AuthenticationError;
  if (status === 403) return ForbiddenError;
  if (status === 429) return QuotaError;
  const m = message.toLowerCase().replace(/[_-]/g, ' ');
  if (m.includes('limit reached') || m.includes('quota') || m.includes('too many') || m.includes('rate limited')) return QuotaError;
  if (m.includes('maintenance')) return MaintenanceError;
  if (
    m.includes('unauthorized') ||
    m.includes('api key') ||
    m.includes('auth required') ||
    m.includes('invalid token') ||
    m.includes('invalid api')
  ) {
    return AuthenticationError;
  }
  if (m.includes('no scan found') || m.includes('not found') || m.includes('no results')) return NotFoundError;
  if (m.includes('invalid') || m.includes('please provide') || m.includes('not a recognized') || m.includes('unsupported') || m.includes('provide ')) {
    return InputError;
  }
  if (status === 404) return NotFoundError;
  return MlabError;
}

export interface ResponseContext {
  status: number;
  body: unknown;
  url: string;
  quota?: Quota;
  retryAfter?: number;
  /** Whether an API key was sent: a 401 without one is a different mistake. */
  keySent: boolean;
}

/** Build the typed error for a non-success answer. */
export function errorFromResponse(ctx: ResponseContext): MlabError {
  const options = { status: ctx.status, body: ctx.body, quota: ctx.quota, url: ctx.url };
  if (ctx.status === 401) {
    const message = ctx.keySent
      ? 'API key rejected: unknown, expired or revoked. Keys expire after 90 days by default; create a new one in the organization settings on mlab.sh.'
      : 'This endpoint needs an API key: pass `apiKey` to MlabClient or set MLAB_API_KEY.';
    return new AuthenticationError(message, options);
  }
  const message = extractMessage(ctx.status, ctx.body);
  // Classify on the machine code too ("limit_reached" with a sentence in `message`).
  const code =
    ctx.body && typeof ctx.body === 'object' && typeof (ctx.body as Record<string, unknown>).error === 'string'
      ? ((ctx.body as Record<string, unknown>).error as string)
      : '';
  const Cls = classify(ctx.status, `${code} ${message}`);
  if (Cls === QuotaError) return new QuotaError(message, { ...options, retryAfter: ctx.retryAfter });
  return new Cls(message, options);
}
