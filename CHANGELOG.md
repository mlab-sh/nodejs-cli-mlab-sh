# Changelog

## 2.0.0

Version checks that cannot report a version as vulnerable when it is not.

### Breaking changes

- `vuln.query()` throws `InputError` when no version is given (no `opts.version`, no `@version` in the
  purl). A version-less query returns every advisory of the package, which read as "this version is
  affected". Pass `{ allVersions: true }` to ask for that on purpose.

### Added

- `cve.forCpe(cpe, opts)`: the CVEs whose NVD range covers an exact version
  (`cpe:2.3:a:php:php:8.4.28`). Throws `InputError` for a CPE without a concrete version.
- `cpe` filter on `cve.search()`.

### Changed

- README: `cve.search()` is full-text and blind to versions; checking a product version is `cve.forCpe()`.

## 1.0.0

A rewrite. 0.1.0 only had a `hello()` placeholder, so nothing from it carries over.

### Breaking changes

- `MlabClient` is a named export: `import { MlabClient } from '@mlabsh/mlab-sh'`. The default export is gone.
- `baseUrl` is the site root (`https://mlab.sh`). The SDK adds `/api/v1` itself. The 0.1.0 default,
  `https://app.mlab.sh/api/v1`, was wrong.
- `hello()` is removed.
- Node.js 18.18 or later is required, for the native `fetch`.

### Added

- TypeScript sources, with ESM and CommonJS builds and their type declarations. No runtime dependencies.
- The functional scope of mlab-cli 1.3:
  - lookups: IP, URL (`resolve`), hash and bulk hashes, email, phone, MAC, crypto and bulk crypto
  - IOC extraction with SMS risk scoring
  - shell script analysis
  - network capture
  - SSL certificates
  - quotas
  - domain scans: launch, status, v2 report (`domain-report/2`), legacy v1 results
  - file analysis: upload to `/upload/file`, results, per-tool output
  - `search`, `detectTarget` and `reportUrl`
- vuln.mlab.sh: CVE search, latest, detail, dump, stats, sources, advisories, vendor months and CSV/RSS export.
  Lockfile and SBOM scans (body or URL) and package queries (purl or `ecosystem/name`), with an optional
  personal token.
- actors.mlab.sh: list, detail, actors by CVE, STIX bundle, CSV/JSONL export.
- The mlab-cli module catalog.
- `waitForDomainScan` and `waitForFileScan`, with backoff, a timeout, progress callbacks and an error on `failed`.
- Typed errors: `AuthenticationError`, `ForbiddenError` (with the missing scope), `QuotaError` (with `retryAfter`),
  `InputError`, `NotFoundError`, `MaintenanceError`, `NetworkError`, `ScanFailedError`, `ScanTimeoutError`.
- `lastQuota`, read from the `X-RateLimit-Limit/Remaining/Resource/Window` headers.
- An `AbortSignal` and a per-request timeout on every call. GET requests are retried on network errors, 5xx and
  short 429s. POST requests are never replayed.
- `MLAB_API_KEY`, `MLAB_HOSTNAME`, `MLAB_CVE_HOSTNAME`, `MLAB_ACTORS_HOSTNAME` and `MLAB_VULN_TOKEN`, read as
  mlab-cli reads them.
- CI (typecheck, lint, audit, tests on Node 18, 20, 22 and 24) and a manual npm publish workflow with provenance.

## 0.1.0 (2025-10-22)

- Placeholder package.
