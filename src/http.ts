/**
 * The one place requests are sent. Retry policy is mlab-cli's (src/client.rs):
 * GETs are safe to replay, so network blips and 5xx are retried with a short
 * backoff, and a 429 is waited out when `Retry-After` is 30 s or less. A POST
 * launches a metered scan and is never replayed, except where the caller says
 * the refusal spent nothing (`retry: 'cooldown'`, the vuln host's 429).
 */
import { errorFromResponse, NetworkError, type Quota } from './errors.js';

export type RequestBody = string | Uint8Array | Blob | FormData;

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface Transport {
  fetch: FetchLike;
  timeoutMs: number;
  maxRetries: number;
  userAgent: string;
  /** Called with the quota headers of every answer that carries them. */
  onQuota?: (quota: Quota) => void;
}

export interface CallOptions {
  /** Cancels the request (and any retry wait). */
  signal?: AbortSignal;
}

export interface SendOptions extends CallOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: RequestBody;
  /** `safe`: GET policy. `cooldown`: replay a 429 only. `none`: one attempt. */
  retry?: 'safe' | 'cooldown' | 'none';
  /** Whether an API key was attached, for the 401 message. */
  keySent?: boolean;
  /** vuln/actors hosts report some failures inside a 200 with an `error` key. */
  errorIn200?: boolean;
  /** Return the body as text (CSV, RSS, JSON Lines) instead of parsing it. */
  raw?: boolean;
}

const MAX_RETRY_AFTER_S = 30;

export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export function parseQuota(headers: Headers): Quota | undefined {
  const limit = headers.get('x-ratelimit-limit');
  const remaining = headers.get('x-ratelimit-remaining');
  if (limit === null || remaining === null) return undefined;
  return {
    limit: Number(limit),
    remaining: Number(remaining),
    resource: headers.get('x-ratelimit-resource') ?? '',
    windowSeconds: Number(headers.get('x-ratelimit-window') ?? 0),
  };
}

function retryAfter(headers: Headers): number | undefined {
  const raw = headers.get('retry-after')?.trim();
  return raw && /^\d+$/.test(raw) ? Number(raw) : undefined;
}

const backoff = (attempt: number) => 300 * 2 ** (attempt - 1);

/** Node 18 has no AbortSignal.any: link the caller's signal and the timeout by hand. */
function withTimeout(timeoutMs: number, outer?: AbortSignal): { signal: AbortSignal; done: () => void } {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const onAbort = () => ctrl.abort(outer?.reason);
  if (outer?.aborted) ctrl.abort(outer.reason);
  else outer?.addEventListener('abort', onAbort, { once: true });
  return {
    signal: ctrl.signal,
    done: () => {
      clearTimeout(timer);
      outer?.removeEventListener('abort', onAbort);
    },
  };
}

async function readBody(res: Response, raw?: boolean): Promise<unknown> {
  const text = await res.text();
  if (raw && res.ok) return text;
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/** Send a request and return the parsed body (JSON, else text), or throw a typed error. */
export async function send<T = unknown>(t: Transport, url: string, opts: SendOptions = {}): Promise<T> {
  const method = opts.method ?? 'GET';
  const retry = opts.retry ?? (method === 'GET' ? 'safe' : 'none');
  const attempts = retry === 'none' ? 1 : t.maxRetries + 1;

  for (let attempt = 1; ; attempt++) {
    const last = attempt >= attempts;
    const { signal, done } = withTimeout(t.timeoutMs, opts.signal);
    let res: Response;
    let body: unknown;
    try {
      res = await t.fetch(url, {
        method,
        headers: { 'User-Agent': t.userAgent, Accept: 'application/json', ...opts.headers },
        body: opts.body,
        signal,
        redirect: 'follow',
      });
      body = await readBody(res, opts.raw);
    } catch (e) {
      done();
      // The caller cancelled: hand back their reason untouched.
      if (opts.signal?.aborted) throw opts.signal.reason;
      const reason = signal.aborted ? `timed out after ${t.timeoutMs} ms` : `failed: ${e instanceof Error ? e.message : String(e)}`;
      if (retry === 'safe' && !last) {
        await sleep(backoff(attempt), opts.signal);
        continue;
      }
      throw new NetworkError(`${method} ${url} ${reason}`, { url, cause: e });
    }
    done();

    const quota = parseQuota(res.headers);
    if (quota) t.onQuota?.(quota);

    if (res.status === 429 && retry !== 'none' && !last) {
      const wait = retryAfter(res.headers);
      if (wait !== undefined && wait <= MAX_RETRY_AFTER_S) {
        await sleep(wait * 1000, opts.signal);
        continue;
      }
    }
    if (res.status >= 500 && retry === 'safe' && !last) {
      await sleep(backoff(attempt), opts.signal);
      continue;
    }

    if (!res.ok) {
      throw errorFromResponse({ status: res.status, body, url, quota, retryAfter: retryAfter(res.headers), keySent: !!opts.keySent });
    }
    if (opts.errorIn200 && body && typeof body === 'object' && !Array.isArray(body) && typeof (body as Record<string, unknown>).error === 'string') {
      throw errorFromResponse({ status: res.status, body, url, quota, keySent: !!opts.keySent });
    }
    return body as T;
  }
}
