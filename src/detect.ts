/**
 * Work out what a pasted value is, locally. Same rules and order as
 * `mlab search` (mlab-cli src/commands/search.rs): most specific first, so an
 * IPv4 literal is not read as a domain and 32 hex chars are a digest.
 */
import { isIP } from 'node:net';

export type Target = 'cve' | 'ip' | 'mac' | 'email' | 'hash' | 'crypto' | 'url' | 'phone' | 'domain' | 'unknown';

export function detectTarget(raw: string): Target {
  const s = raw.trim();
  if (!s) return 'unknown';
  if (isCve(s)) return 'cve';
  if (isIP(s) !== 0) return 'ip';
  if (isMac(s)) return 'mac';
  if (isEmail(s)) return 'email';
  if (isHash(s)) return 'hash';
  if (isCrypto(s)) return 'crypto';
  // A scheme or a path means the whole string is a URL, not a bare host.
  if (s.includes('://') || s.includes('/')) return 'url';
  if (isPhone(s)) return 'phone';
  if (isDomain(s)) return 'domain';
  return 'unknown';
}

const isCve = (s: string) => /^CVE-\d{4}-\d{4,7}$/i.test(s);
const isMac = (s: string) => /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i.test(s);
/** MD5, SHA-1, SHA-256, and SHA-512 (the API describes it but cannot query it). */
const isHash = (s: string) => [32, 40, 64, 128].includes(s.length) && /^[0-9a-f]+$/i.test(s);

function isEmail(s: string): boolean {
  const parts = s.split('@');
  return parts.length === 2 && parts[0] !== '' && isDomain(parts[1]);
}

function isCrypto(s: string): boolean {
  if (/^0x/i.test(s)) return /^0x[0-9a-f]{40}$/i.test(s);
  if ((s.startsWith('bc1') || s.startsWith('tb1')) && s.length >= 14 && s.length <= 74) return /^[a-z0-9]+$/i.test(s);
  if ((s[0] === '1' || s[0] === '3') && s.length >= 26 && s.length <= 35) return /^[1-9A-HJ-NP-Za-km-z]+$/.test(s);
  return false;
}

function isPhone(s: string): boolean {
  if (!s.startsWith('+')) return false;
  const digits = s.slice(1).replace(/[\s.-]/g, '');
  return digits.length >= 6 && digits.length <= 15 && /^\d+$/.test(digits);
}

function isDomain(s: string): boolean {
  if (!s || s.length > 253 || !s.includes('.') || s.startsWith('.') || s.endsWith('.')) return false;
  const labels = s.split('.');
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || !/^[a-z]+$/i.test(tld)) return false;
  return labels.every((l) => l.length > 0 && l.length <= 63 && !l.startsWith('-') && !l.endsWith('-') && /^[a-z0-9_-]+$/i.test(l));
}

/**
 * The web report for a value, on the host that owns it — what `mlab open --print`
 * prints. Built from a fixed template and the value only.
 */
export function reportUrl(value: string, mainHost = 'https://mlab.sh', cveHost = 'https://vuln.mlab.sh'): string | undefined {
  const v = value.trim();
  const main = mainHost.replace(/\/+$/, '');
  const e = encodeURIComponent(v);
  switch (detectTarget(v)) {
    case 'domain':
      return `${main}/domain/${e}`;
    case 'ip':
      return `${main}/ip/${e}`;
    case 'hash':
      return `${main}/hash/${e}`;
    case 'mac':
      return `${main}/mac/${e}`;
    case 'email':
      return `${main}/email/${e}`;
    case 'phone':
      return `${main}/phone/${e}`;
    case 'crypto':
      return `${main}/crypto/${e}`;
    case 'url':
      return `${main}/url?q=${e}`;
    case 'cve':
      return `${cveHost.replace(/\/+$/, '')}/cve/${v.toUpperCase()}`;
    default:
      return undefined;
  }
}
