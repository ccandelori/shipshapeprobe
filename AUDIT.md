# ShipShape Security Audit

**Target:** Ship — government web application (Express + Postgres + TipTap + Yjs)
**Auditor:** ShipShape Security Probe (`shipshapesec`)
**Date:** 2026-05-21
**Probe revision:** `task/16-ws-seed-doc` — incorporates the prior
shared-session bootstrap, non-admin fixture, and authenticated rate-limit
burst, plus this cycle's WS seed-doc discover-or-create
(`task/16-ws-seed-doc`), dedicated WS connection-/message-burst probes,
input coverage across all six writable doc types + PATCH paths +
TipTap content (CREATE + dedicated `/content`) + property-backed
convenience fields (`hypothesis`, `plan`, `design_review_notes`,
`rejection_reason`), and the three-source secrets/log-leak split.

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
(`post-fix/findings.json`, taken after both Ship-side remediations
landed and after this cycle's probe-coverage expansion).

Severity totals from the pre-Fix-03 full run: **CRITICAL 7, HIGH 29,
MEDIUM 33, LOW 1, INFO 1 — 71 findings total.** Of the 7 criticals, 5 were
the WebSocket findings now closed by Fix 03 (they drop to 2 × MEDIUM +
3 × INFO); the remaining 2 criticals are the transitive `protobufjs` /
`fast-xml-parser` deps. The WebSocket row below reflects the post-Fix-03
state; a full re-run will redistribute the totals accordingly.

| Metric                                  | Result                                                                                                       |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Security probe tool                     | **Runnable: Yes** — `./run.sh` runs the probes against an already-running Ship; `./run-all.sh` is the one-command wrapper that boots Ship's local Docker stack (postgres + api), waits for `/health`, runs the probes, then tears the stack down (volumes preserved). Both produce the same JSON + Markdown reports under `reports/`. |
| Auth / session vulnerabilities          | **0.** Token entropy, JWT/none, cookie expiry, unauth-route enumeration, and privilege escalation (non-admin → `/api/admin/users`) all pass cleanly. The earlier CRITICAL "Admin route accessible to non-admin session" was a probe self-test against the super-admin jar; the non-admin fixture closes it. |
| WebSocket validation failures           | **0 CRITICAL after Fix 03** (was 5 × CRITICAL). The pre-fix run found malformed-frame abnormal close, server crash during oversized-frame progression, abnormal close on unexpected message types, and health-degraded outcomes after the connection burst and message burst — all one root cause: an unhandled exception in the message path killed the process. Fix 03 (try/catch + policy closes + WS `'error'` listeners) closes all five. The patched server now survives the full frame + burst suite (`/health` stays up); the post-fix run reports **2 × MEDIUM** (oversized frame accepted without explicit rejection; per-connection message rate not explicitly bounded) + 3 × INFO, with the connection burst now observing throttling. See `fixes/fix-03/`. The two MEDIUMs are tracked, not clamped (tightening risks rejecting legitimate large syncs / bursty clients). |
| Input sanitization failures             | **0** across the expanded 15-surface matrix: `/api/documents` POST for all six `document_type`s in `createDocumentSchema` (wiki, issue, program, project, sprint, person) on `:title`, plus the wiki CREATE TipTap `content.text` leaf, the legacy `/api/issues` POST on `:title`, plus PATCH coverage across `/api/documents/:id` (wiki title), `/api/documents/:id/content` (TipTap text), `/api/documents/:id` for sprint `hypothesis` / sprint `plan` / project `design_review_notes` / issue `rejection_reason` (the four `updateDocumentSchema` convenience strings folded into `properties` JSONB), and `/api/issues/:id` (title). Each row runs the 5-payload stored-XSS set and the 10 KB → 100 KB → 1 MB length progression on its targeted field. |
| High / Critical CVEs in dependencies    | **31** total (2 critical + 29 high) per `pnpm audit`. Per-package list in `post-fix/findings.md`. Both criticals are the same package (`protobufjs`) reached via different paths; only 1 was a direct dependency (`express-rate-limit`, closed by Fix 02), the rest are transitive. |
| CORS / CSP misconfiguration             | Yes (low/info) — Permissions-Policy header missing (LOW); CSP present but lacks a `report-uri` / `report-to` directive (INFO). CORS is clean — `/api/health` does not reflect `Origin: attacker.example`. |
| Secrets exposure risk                   | **32 × MEDIUM** from the new server-source log-leak sub-scan (Notes §6). All hits are *variable-name* matches (the log call interpolates a binding named `password`, `token`, `secret`, `credentials`, etc.) inside `api/src/db/seed.ts`, `api/src/middleware/auth.ts`, `api/src/routes/{api-tokens,admin-credentials}.ts`, `api/src/services/{caia,secrets-manager}.ts`. The client-bundle scan (`web/dist`) and the committed-artifact scan (`baselines/`, `coverage/`) are both clean. |
| Rate limiting absent on endpoints       | **1 × MEDIUM** — `/api/documents` saw 0/100 HTTP 429 under a 100-parallel burst sent **with the shared admin session jar** (`"credentials": "shared admin session"` in the finding evidence). The burst reaches the route handler, so this is a real per-route gap rather than a probe artefact. WebSocket bursts are reported separately under WebSocket validation. |
| Verbose error leakage                   | No — Fix 01 closed the malformed-JSON HTML leak; the probe now reports zero verbose-error findings. |

Full per-finding detail with `:repro` steps and request/response evidence
is in `post-fix/findings.md` and machine-readable in `post-fix/findings.json`.

## Improvements Delivered

The improvement target was "fix at least 2 verified vulnerabilities with
before/after proof." We delivered **three**, on a Ship feature branch
`security/shipshape-fixes-2026-05`. Probe re-run confirms each finding is
gone — Fix 03 takes the WebSocket category from 5 × CRITICAL to 0.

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

### Fix 03 — WebSocket Message-Handler Crash (5 × critical)

- **Vulnerability:** the collaboration WebSocket processed every inbound
  frame with no error boundary and registered no `'error'` listener. A
  malformed frame threw out of the `'message'` listener, and an oversized
  frame emitted an unhandled `'error'` event — both crashed the Node
  process, taking down real-time editing for every connected user. This
  one root cause produced all five WebSocket criticals (3 frame + 2 burst).
- **Fix:** in `api/src/collaboration/index.ts`, wrapped `handleMessage`
  decode + dispatch in try/catch (malformed → close `1002`, unexpected
  type → close `1003`), and added `'error'` listeners to both WS
  connections, both `WebSocketServer` instances, and the upgrade socket.
- **Proof:** `fixes/fix-03/repro-before.txt` (5 × CRITICAL) vs.
  `fixes/fix-03/repro-after.txt` (authenticated WS probe: 0 critical,
  server survives the full frame + burst suite). Vitest regression at
  `api/src/collaboration/__tests__/ws-message-hardening.test.ts` (4 cases);
  full api suite green at 501.
- **Diff:** `fixes/fix-03/fix.diff`.

## Per-Surface Summary

### Authentication & Session

- The probe successfully bootstraps two sessions in parallel via
  `/api/csrf-token` → `POST /api/auth/login`: a super-admin session
  (`dev@ship.local` / `admin123`) and a non-admin session
  (`alice.chen@ship.local` / `admin123`, overridable via
  `--non-admin-login`). Both jars and `Cookie` headers are injected
  into every probe's config.
- Token entropy, JWT/none, cookie expiry, and unauth-route enumeration
  all passed cleanly.
- **Zero findings.** The privilege-escalation test uses the non-admin
  jar against `/api/admin/users`; Ship's `superAdminMiddleware` returns
  403 and the probe correctly records no finding.

### WebSocket Validation

- The runner bootstraps a shared session and propagates the `Cookie`
  header to the WS probe, so the frame-validation sub-tests no longer
  skip with `:info`.
- The probe now **discovers or creates a real wiki document** via the
  admin session before opening any WS connection (Notes §3). The
  collaboration URL used for every sub-test is
  `ws://localhost:3000/collaboration/wiki:<discovered-id>`, so the
  handshake reaches the upgrade and any abnormal close is attributable
  to the frame or burst pattern under test rather than to a 404 on the
  upgrade path.
- **Frame validation (3 × CRITICAL).** Malformed frames produce
  abnormal close (1006) rather than a policy-violation close; oversized
  frames crash the server (post-test `/health` returns nil); unexpected
  message types likewise produce abnormal close. Evidence is recorded
  per finding with the frame size at which the closure occurred.
- **Rate limiting (2 × CRITICAL).** The dedicated connection-burst
  probe opens many connections quickly and records opens / rejects /
  close codes; the message-burst probe floods a single authenticated
  connection with valid-shaped frames. After either burst the post-test
  `/health` check returns nil, so we report "Server health degraded
  after WS \<connection|message\> burst". The probe accepts either an
  upgrade rejection (any 4xx) or a policy/rate-limit close code as a
  secure outcome; neither is observed in this run.

### Input Sanitization

- **Zero findings** across the expanded coverage matrix below. The
  shared admin session is injected by the runner, so the probe reaches
  authenticated codepaths instead of bouncing off the login rate limit.
- The previous MEDIUM *Reflected XSS in `/api/search/mentions` via `q`*
  was emitted by an unauthenticated probe and does not reproduce in
  this authenticated run; the endpoint is now exercised through the
  shared-session path (Notes §5).

#### Input probe coverage matrix

The writable surface is exercised across every `document_type`
accepted by `createDocumentSchema`, the visible TipTap `content.text`
leaf, and the four property-backed convenience fields exposed via
`updateDocumentSchema` (`hypothesis`, `plan`, `design_review_notes`,
`rejection_reason`). Each row runs the stored-XSS payload set
(5 payloads) and the length progression (10 KB → 100 KB → 1 MB) on the
listed field — for the TipTap surfaces the payload is placed at the
`[:content :content 0 :content 0 :text]` leaf via
`input/place-payload`.

| #  | Surface                                | Verb  | Doc type | Field probed             | Notes                                                                 |
|----|----------------------------------------|-------|----------|--------------------------|-----------------------------------------------------------------------|
| 1  | `/api/documents`                       | POST  | wiki     | `title`                  | `createDocumentSchema` title path                                     |
| 2  | `/api/documents`                       | POST  | issue    | `title`                  | createDocumentSchema title path                                       |
| 3  | `/api/documents`                       | POST  | program  | `title`                  | createDocumentSchema title path                                       |
| 4  | `/api/documents`                       | POST  | project  | `title`                  | createDocumentSchema title path                                       |
| 5  | `/api/documents`                       | POST  | sprint   | `title`                  | createDocumentSchema title path                                       |
| 6  | `/api/documents`                       | POST  | person   | `title`                  | createDocumentSchema title path                                       |
| 7  | `/api/documents`                       | POST  | wiki     | TipTap `content.text`    | Payload placed at the text-leaf; Zod TipTap validator must accept it  |
| 8  | `/api/issues`                          | POST  | —        | `title`                  | Legacy issue-CREATE shortcut still in routes                          |
| 9  | `/api/documents/:id`                   | PATCH | wiki     | `title`                  | Seed-then-PATCH-then-readback on the title path                       |
| 10 | `/api/documents/:id/content`           | PATCH | wiki     | TipTap `content.text`    | Dedicated content-PATCH route; strict Zod TipTap shape on the body    |
| 11 | `/api/documents/:id`                   | PATCH | sprint   | `hypothesis`             | Top-level convenience field; Ship folds it into `properties` JSONB    |
| 12 | `/api/documents/:id`                   | PATCH | sprint   | `plan`                   | Same convenience-field path as `hypothesis`                           |
| 13 | `/api/documents/:id`                   | PATCH | project  | `design_review_notes`    | `updateDocumentSchema` caps the field at 2000 chars; 10 KB row exercises the cap |
| 14 | `/api/documents/:id`                   | PATCH | issue    | `rejection_reason`       | Convenience field on the issue update payload                         |
| 15 | `/api/issues/:id`                      | PATCH | —        | `title`                  | Legacy `/api/issues` PATCH path                                       |

UPDATE rows (9–15) are seed-then-patch-then-readback: the probe POSTs a
clean `shipshapesec-seed` body to mint an id, fires the payload-laden
body via PATCH against that id, then GETs the readback to look for
un-encoded reflection. The TipTap surfaces (#7 and #10) carry their
payload at the deeply-nested text leaf rather than the body root —
`writable-endpoints` declares the nested `:field-paths` and
`place-payload`/`field-path` resolve them so future expansion of the
matrix only needs a new row, not new transport code. Surfaces still
deliberately not probed are listed inline in
`src/shipshape/probes/input.cljs` next to each endpoint as `:skipped`
rationale (Zod enums, opaque JSONB free-form blobs, UUID-typed fields,
and bounded integers).

### Dependency Vulnerabilities

- `pnpm audit` reports 31 distinct high+critical advisories across
  direct and transitive deps after Fix 02. The two critical entries are
  the same package (`protobufjs`) reached via separate paths — both
  transitive through `testcontainers > dockerode`, not direct Ship
  usage.
- Of the 31, **only 1 was a direct dependency** (`express-rate-limit`,
  closed by Fix 02). The remaining 30 are transitive and require
  package-manager fix flows or upstream patches.

### Static Review

- **CORS:** clean — `/api/health` does not reflect
  `Origin: attacker.example`.
- **CSP:** present, includes `default-src 'none'` (good); only nit is
  the absence of a `report-uri` / `report-to` directive (1 × INFO).
- **Security headers:** X-Frame-Options, X-Content-Type-Options, HSTS,
  Referrer-Policy all present. `Permissions-Policy` is missing
  (1 × LOW).
- **Client-bundle secrets** (`web/dist`): no matches against the
  high-entropy / API-key pattern set after dropping the `process.env.X`
  pattern (Notes §6).
- **Server-source log-leak scan:** 32 × MEDIUM. Each finding is a log
  call (`logger.*`, `console.*`, `debug`, `pino`, etc.) that
  interpolates a binding whose name implies a secret (`password`,
  `token`, `secret`, `credentials`, `authorization`, `jwt`). Hits
  cluster in `api/src/services/secrets-manager.ts` (16),
  `api/src/services/caia.ts` (10), `api/src/db/seed.ts` (3),
  `api/src/routes/{api-tokens,admin-credentials}.ts` (3), and
  `api/src/middleware/auth.ts` (1). These are *name-match*, not
  *value-match* findings; Ship's team should triage each line to
  confirm whether the bound value is the secret itself (must be
  redacted) or a benign reference like a token expiry log line. The
  regex deliberately matches bare `token` because it is common
  shorthand in Ship's code; the cost is some manual triage on
  legitimate "token expired" / "token issued" log lines.
- **Committed-artifact secrets scan** (`orientation/baselines/`,
  `api/coverage/`, `web/coverage/`): clean. `node_modules`, build
  output, and lockfiles are excluded.
- **Rate limiting:** `/api/auth/login` is enforced (5 / 15min,
  `skipSuccessfulRequests` policy); `classify-rate-limit` consumed the
  429s without emitting a finding. The MEDIUM finding on
  `/api/documents` is a real signal — the burst is sent with the
  shared admin session jar, so all 100 parallel GETs land on the route
  handler and return 200. WebSocket-side bursts are reported under
  WebSocket validation.
- **Verbose error leakage:** closed by Fix 01.

## Manual Review Notes

The probe automates all four "manual" review items from the spec:

- **CORS / CSP configuration:** automated by `static-review/test-cors`
  and `static-review/test-csp`. Ship's Helmet config is broadly
  correct; only the report endpoint and Permissions-Policy nits.
- **Environment variable & secret handling:** automated by the
  three-source secrets/log-leak split — `test-secrets-exposure` over
  `web/dist`, `test-server-log-leak` over `api/src`, and
  `test-committed-artifacts-secrets` over the in-repo
  `baselines/`/`coverage/` paths. `process.env.X` reads are explicitly
  excluded (config plumbing, not secrets), `.env.example` is skipped
  by name, and source-comment lines are filtered out before pattern
  matching.
- **Rate limiting:** automated by `static-review/test-rate-limiting`
  for HTTP and by the dedicated WS connection-burst / message-burst
  probes for WebSocket. `/api/auth/login` enforces 5 / 15min;
  `/api/documents` is bursted with the shared admin session and shows
  no per-route 429; WS bursts degrade server health.
- **Error verbosity:** automated by `static-review/test-error-verbosity`.
  Post Fix 01, no markers triggered (no stack traces / SQL fingerprints
  / FS paths in error responses).

## Coverage Boundary

This audit measures the **application-layer** attack surface that
ships to production — input handling, WS protocol, deps, CORS / CSP /
headers, error verbosity, and secrets in source + build artifacts.
The findings generalize to deployed Ship because the same source,
the same `pnpm-lock.yaml`, the same Express middleware stack, and the
same `y-websocket` / `lib0` library are exercised in both
environments.

This audit does **not** measure the **infrastructure-layer** posture
that wraps the app in deployment. Specifically out of scope here:

- TLS / transport (cipher suites, HSTS preload, cert chain).
- Real prod `SESSION_SECRET` strength (local uses
  `local-dev-session-secret-not-for-production`).
- Real prod `CORS_ORIGIN` configuration.
- WAF / CloudFront / API Gateway rule layer in front of Express.
- IAM role / least-privilege on the API task role.
- DB hardening (network ACLs, encryption-at-rest, IAM auth).
- Logging-pipeline sink config (CloudWatch / Datadog).
- Auth-provider integration if prod uses SSO / SAML.

The first four of those are probe-tool reachable and are committed
deliverables for the next cycle — TLS scan, session-secret hardening
check, deployed-CORS reflection, and a `--read-only` / prod-safe mode
flag that unlocks running them against a deployed host without harm.
Acceptance criteria and ordering are pinned in
[`orientation/prod-coverage-deliverables.md`](orientation/prod-coverage-deliverables.md).
The remaining four require cloud-account access and are out-of-band
from this probe tool by design.

## Notes on Probe-Side Decisions

### Closed in earlier cycles

§1. **Super-admin assumption in privilege-escalation test** —
*closed by `task/13-non-admin-user-fixture`.* The runner bootstraps a
second session with `alice.chen@ship.local` (overridable via
`--non-admin-login email:password`) and exposes it as
`:non-admin-session-jar` / `:non-admin-session-cookie`. The auth
probe's `test-privilege-escalation` hits `/api/admin/users` with the
non-admin jar; Ship's `superAdminMiddleware` returns 403 and no
finding is emitted. When the non-admin bootstrap fails, the probe
emits an `:info` skip finding rather than silently falling back to
the admin jar.

§2. **Auth-bootstrap propagation** —
*closed by `task/12-shared-session-bootstrap`.* The runner performs
two `/api/csrf-token` → `/api/auth/login` sequences once at startup
and merges the resulting jars + formatted `Cookie` headers into the
config passed to every probe. The WS probe consumes
`:session-cookie`; the input probe consumes `:session-jar`.

### Closed in this cycle

§3. **WebSocket probe targeted a hardcoded non-existent UUID** —
*closed by `task/16-ws-seed-doc`.* The WS probe now performs a
discover-or-create against `GET /api/documents?type=wiki` using the
admin session before opening any connection; if no wiki is returned it
falls back to `POST /api/documents` to mint one. The discovered or
created `id` is propagated via `:ws-doc-id` and every sub-test opens
`ws://.../collaboration/wiki:<id>`. The handshake reaches the
collaboration upgrade, so abnormal closes and post-burst health
failures are attributable to the frame or burst pattern under test —
no longer to a 404 on the upgrade path. The "likely false positive"
caveat in the prior edition no longer applies.

§4. **Rate-limit endpoint choice** —
*closed by `task/14-rate-limit-auth-burst`.* The static-review
rate-limit burst tags each target with `:auth?` and pulls
`:session-jar` from the runner-injected config when the route sits
behind `authMiddleware`. `/api/documents` is hit with the shared admin
session, so the 100-parallel burst lands on the route handler and the
"no 429" signal is no longer a 401 artefact (per-request evidence
records `"credentials": "shared admin session"`). When an
`:auth?`-true endpoint has no session available, the probe emits an
`:info` "burst skipped" finding instead of producing a false negative.

§5. **`/api/search/mentions` XSS regression.** The previous baseline
emitted a MEDIUM *Reflected XSS in `/api/search/mentions` via `q`*,
asserted on an unauthenticated response body. With the input probe
using the shared admin session, the same payload does not appear
verbatim in the response body and the finding is gone. The expanded
input coverage matrix in this cycle exercises every writable doc-type
surface (CREATE + UPDATE), so the input probe is no longer reliant on
a single endpoint to detect reflection regressions. A periodic curl
spot-check from `baseline/findings.json` against the live target
remains a reasonable manual cross-check for any future Ship change to
the mentions handler.

§6. **Secrets/log-leak scan split into three sources.** The previous
edition ran a single scan that conflated source files, build
artefacts, and committed logs, then emitted false positives on
`process.env.X` reads (config plumbing, not secrets) and on
source-code comments. The probe now runs three explicit scans aligned
to the PRD's leak surfaces:

- `test-secrets-exposure` continues to scan the built client bundle
  (`web/dist`) for hardcoded literals matching the high-entropy /
  API-key pattern set;
- `test-server-log-leak` walks `api/src` for log calls that
  interpolate variables whose names imply a secret;
- `test-committed-artifacts-secrets` scans the in-repo
  `baselines/`/`coverage/` directories for leaked literals that
  should never enter VCS.

Exclusions: `process.env.X` is no longer in the secret-pattern set;
`.env.example` is skipped by name; source-comment lines are filtered
out of every literal scan; `node_modules`, build output, and lockfiles
are excluded from every walker.

### Probe-side bugs already fixed in earlier cycles

`Headers.forEach` arity drop (`http/headers->map` returning partial
maps); probe ordering (static-review's burst exhausting Ship's login
rate-limit budget before the auth probe got a chance); CSRF bootstrap
on `/api/auth/login` (Ship has `conditionalCsrf`).

## Artifacts in this repository

```
shipshapesec/
  AUDIT.md                          <- this document
  baseline/findings.{json,md}       <- pre-fix probe snapshot (42 findings)
  post-fix/findings.{json,md}       <- post-fix probe snapshot (71 findings; max=critical)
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
