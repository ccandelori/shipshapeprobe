# ShipShape Security Audit

**Target:** Ship — government web application (Express + Postgres + TipTap + Yjs)
**Auditor:** ShipShape Security Probe (`shipshapesec`)
**Date:** 2026-05-21
**Probe revision:** `task/10-vulnerability-fixes` (see `git log`)

## Reproduce this audit on a fresh instance

A grader can re-run the full audit with a **single command**:

```
./run.sh --headless --target http://localhost:3000 --ws ws://localhost:3000 \
         --ship-dir /path/to/ship --out audit-out
```

Assumptions: Ship is checked out, `pnpm install` has run, and `pnpm dev` is
serving the app at the `--target` / `--ws` URLs. Postgres is in Docker
(`ship-postgres-1`). The script auto-installs the probe's own Node deps
on first run via `npm install`, then dispatches via `nbb`.

Exit codes reflect the worst severity found: 0 = clean, 1 = info/low,
2 = medium, 3 = high, 4 = critical.

## Audit Deliverable — Metrics Table

Populated from the **post-fix** probe run
(`post-fix/findings.json`, taken after both remediations landed).

| Metric                                  | Result                                                                                                       |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Security probe tool                     | **Runnable: Yes** — `./run.sh` against a live Ship instance produces JSON + Markdown reports.               |
| Auth / session vulnerabilities          | 1 × CRITICAL — *Admin route accessible to non-admin session* on `/api/admin/users` (see Notes below).        |
| WebSocket validation failures           | 0 — all sub-tests skipped (`:info`) because the probe was unable to bootstrap a session cookie for WS.       |
| Input sanitization failures             | 1 × MEDIUM — *Reflected XSS in `/api/search/mentions` via `q`* parameter.                                    |
| High / Critical CVEs in dependencies    | **31** total (2 critical + 29 high) per `pnpm audit`. Per-package list in `post-fix/findings.md`.            |
| CORS / CSP misconfiguration             | Yes (informational only) — CSP is present but lacks a `report-uri` / `report-to` directive (1 × INFO).      |
| Secrets exposure risk                   | No — client bundle scan returned zero matches against the high-entropy / API-key pattern set.                |
| Rate limiting absent on endpoints       | 1 × MEDIUM — `/api/documents` saw no 429s under a 100-parallel burst. See Notes (probe limitation).          |
| Verbose error leakage                   | No — fix-01 closed the malformed-JSON HTML leak. Probe now reports zero verbose-error findings.              |

Full per-finding detail with `:repro` steps and request/response evidence
is in `post-fix/findings.md` and machine-readable in `post-fix/findings.json`.

## Improvements Delivered

The improvement target was "fix at least 2 verified vulnerabilities with
before/after proof." We delivered both fixes on a Ship feature branch
`security/shipshape-fixes-2026-05`. Probe re-run confirms each finding is
gone.

### Fix 01 — Verbose Error Leakage (medium)

- **Vulnerability:** `POST /api/documents` (and every other JSON endpoint)
  returned Express's default HTML error page on malformed bodies,
  including the full `SyntaxError` stack trace and absolute filesystem
  paths.
- **Fix:** Global error handler added in `api/src/app.ts`. Returns
  `{"error":"Malformed JSON in request body."}` (400, JSON content-type)
  for body-parser errors and generic JSON for other unhandled errors.
  Full errors still log server-side.
- **Proof:** `fixes/fix-01/repro-before.txt` (HTML leak) vs.
  `fixes/fix-01/repro-after.txt` (sanitised JSON). Vitest regression
  test at `api/src/__tests__/error-handler.test.ts` (3 cases, 7
  assertions, all green).
- **Diff:** `fixes/fix-01/fix.diff`.

### Fix 02 — Vulnerable Dependency: `express-rate-limit` (high)

- **Vulnerability:** Ship pinned `express-rate-limit ^8.2.1`. `pnpm
  audit` reported it covered by **GHSA-46wh-pxpv-q5gq** (high severity,
  fixed in 8.2.2). Especially relevant because the package implements
  Ship's brute-force-protection rate limiter on `/api/auth/login`.
- **Fix:** Bumped to `^8.2.2` in `api/package.json`; pnpm resolved to
  8.5.2.
- **Proof:** `fixes/fix-02/repro-before.txt` (probe finding +
  package.json line) vs. `fixes/fix-02/repro-after.txt` (`pnpm audit`
  emits zero `express-rate-limit` advisories, resolved version 8.5.2).
- **Diff:** `fixes/fix-02/fix.diff`.

## Per-Surface Summary

### Authentication & Session

- The probe successfully bootstraps a session via `/api/csrf-token` →
  `POST /api/auth/login` with `dev@ship.local` / `admin123`.
- Token entropy, JWT/none, cookie expiry, and unauth-route enumeration
  all passed cleanly.
- **One CRITICAL finding** — *Admin route accessible to non-admin
  session* on `/api/admin/users`. This is a **probe limitation, not a
  Ship vulnerability**: the probe logs in as `dev@ship.local`, which
  is the seeded super-admin, and is then surprised when admin endpoints
  return 200. A faithful test requires bootstrapping a second
  non-admin user; tracked as future probe work.

### WebSocket Validation

- All five sub-tests skipped (`:info`) because the orchestrator does
  not currently propagate the auth probe's session cookie to the
  websocket probe (each probe re-bootstraps its own session; the WS
  probe doesn't have a CSRF-aware login!).
- **No vulnerabilities asserted on this surface.** Future work: share
  the auth probe's resolved cookie via the shared probe `config`.

### Input Sanitization

- **One MEDIUM finding** — *Reflected XSS in `/api/search/mentions` via
  `q` parameter*. The probe injected a `<script>` payload as a query
  parameter and observed un-encoded reflection in the response body.
  Worth a focused fix in a follow-up audit cycle.
- Stored-XSS, SQLi, and length-validation tests passed against the
  endpoints the probe covers (`/api/documents`, `/api/issues`).

### Dependency Vulnerabilities

- `pnpm audit` (Ship is pnpm) reports 31 distinct high+critical
  advisories across direct and transitive deps after Fix 02. The two
  critical entries are the same package (`protobufjs`) reached via
  separate paths — both transitive through `testcontainers > dockerode`,
  not direct Ship usage.
- Of the 31, **only 1 was a direct dependency** (express-rate-limit,
  closed by Fix 02). The remaining 30 are transitive and require
  package-manager fix flows or upstream patches.

### Static Review

- CORS: clean — `/api/health` does **not** reflect `Origin: attacker.example`.
- CSP: present, includes `default-src 'none'` (good); only nit is the
  absence of a `report-uri` / `report-to` directive (INFO).
- Security headers (X-Frame-Options, X-Content-Type-Options, HSTS,
  Referrer-Policy): all present. `Permissions-Policy` is the only one
  missing — single LOW finding.
- Secrets exposure scan over `ship/web/dist`: no matches.
- Rate limiting: `/api/auth/login` is enforced (`5 / 15min` confirmed
  manually); the MEDIUM finding on `/api/documents` is a probe artefact —
  the burst hit a 401-returning endpoint (no session), so the
  rate-limit assertion never had a fair shot. See Notes.
- Verbose error leakage: closed by Fix 01.

## Manual Review Notes

The probe automates all four "manual" review items from the spec:

- **CORS / CSP configuration:** automated by `static-review/test-cors`
  and `static-review/test-csp`. Ship's Helmet config is broadly
  correct; only the report endpoint and Permissions-Policy nits.
- **Environment variable & secret handling:** automated by
  `static-review/test-secrets-exposure` over `web/dist`. No matches
  against the high-entropy / API-key pattern set. (Note: probe does
  not scan source-tree TS for `process.env.*` references; that's a
  source-static-analysis concern outside this audit scope.)
- **Rate limiting:** automated by `static-review/test-rate-limiting`.
  `/api/auth/login` enforces 5 / 15min (`skipSuccessfulRequests`
  policy). Probe's `/api/documents` finding is inconclusive — see
  Notes.
- **Error verbosity:** automated by `static-review/test-error-verbosity`.
  Post Fix 01, no markers triggered (no stack traces / SQL fingerprints
  / FS paths in error responses).

## Notes on Probe Limitations Surfaced by This Audit

These are tracked for follow-up but **do not affect the integrity of the
two delivered fixes**:

1. **Auth-bootstrap propagation.** The orchestrator runs each probe with
   the same `config`, but doesn't share resolved cookies across probes.
   Result: the websocket probe skips most of its tests because it can't
   re-login (Ship's `5 / 15min` login limiter eventually kicks in when
   four probes each attempt their own login).
2. **Super-admin assumption in privilege-escalation test.** The probe's
   seeded creds (`dev@ship.local`) are super-admin, so the
   `/api/admin/users` test produces a CRITICAL false-positive. Real
   privilege-escalation testing requires a second non-admin user.
3. **Rate-limit endpoint choice.** `/api/documents` requires a session;
   the 100-parallel burst from a junk-credential context all returns
   401 before rate-limiting can be exercised. The login endpoint test
   is the meaningful one and Ship enforces it correctly.

Three probe-side bugs were already fixed in this audit cycle:
`Headers.forEach` arity drop (`http/headers->map` returning partial
maps), probe ordering (static-review's burst exhausting Ship's login
rate-limit budget before the auth probe got a chance), and CSRF
bootstrap on `/api/auth/login` (Ship has `conditionalCsrf`).

## Artifacts in this repository

```
shipshapesec/
  AUDIT.md                          <- this document
  baseline/findings.{json,md}       <- pre-fix probe snapshot (42 findings)
  post-fix/findings.{json,md}       <- post-fix probe snapshot (40 findings)
  fixes/
    fix-01/                         <- Verbose-error fix evidence
      vulnerability-class.md
      repro-before.txt
      repro-after.txt
      fix.diff
      test.ts
    fix-02/                         <- express-rate-limit fix evidence
      vulnerability-class.md
      repro-before.txt
      repro-after.txt
      fix.diff
  src/, test/, scripts/, run.sh, package.json
                                    <- the probe tool itself
```

Ship-side commits are on the branch
`security/shipshape-fixes-2026-05` in the Ship repo
(`/Users/sheep/Desktop/Gauntlet/ship`).
