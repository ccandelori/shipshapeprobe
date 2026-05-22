# ShipShape Security Probe — User's Guide

`shipshapesec` is an active security probe TUI for the Ship application
(and other Express-based web apps with minor adjustments). It exercises
five attack surfaces against a running target, classifies what it sees
into severity-rated findings, and writes a structured JSON + Markdown
report to disk. The same engine drives both a live dashboard and a
headless mode suitable for CI.

This guide covers everything an operator or grader needs to run the
probe, read its output, understand what it does to a target, and extend
it.

---

## 1. Prerequisites

| Requirement                        | Why                                                          |
| ---------------------------------- | ------------------------------------------------------------ |
| Node.js ≥ 18                       | Runs on `nbb` (Clojure on Node). 18+ ships built-in `fetch`. |
| The Ship app running and reachable | Live HTTP + WebSocket probing needs a target.                |
| The Ship repo checked out on disk  | The deps probe shells out to `pnpm audit` inside Ship.       |
| `pnpm install` run in Ship         | `pnpm audit` needs a populated lockfile state.               |
| Postgres reachable by Ship         | Ship needs its DB up to respond to auth-bootstrap requests.  |

The probe itself has no globally installed dependencies. First run
auto-installs `nbb`, `ws`, and `neo-blessed` into `node_modules/` via
the bundled `run.sh` wrapper.

---

## 2. Quick start

```bash
cd /path/to/shipshapesec
./run.sh --target http://localhost:3000 \
         --ws ws://localhost:3000 \
         --ship-dir /path/to/ship
```

On first run this installs the probe's npm dependencies, then launches
the TUI dashboard. Probes run in parallel; when they all complete the
dashboard transitions into a findings browser you can navigate with
arrow keys. Quit with `q`. JSON and Markdown reports land in
`./reports/` (or wherever `--out` points).

For non-interactive use (CI, scripted runs, piped output) add
`--headless`:

```bash
./run.sh --headless --target http://localhost:3000 \
         --ws ws://localhost:3000 \
         --ship-dir /path/to/ship --out audit-out
```

`--headless` streams one finding per line to stdout as probes resolve,
writes the same two report files, and exits with a code matching the
worst severity seen.

---

## 3. CLI reference

```
./run.sh [options]

  --target URL       HTTP base URL of the target.            default: http://localhost:3000
  --ws URL           WebSocket base URL of the target.       default: ws://localhost:3000
  --headless         Skip the TUI; stream findings to stdout. Auto-enabled
                     when stdout is not a TTY.
  --only LIST        Comma-separated probe categories to run.
                     Valid: auth, websocket, input, deps, static-review
  --out DIR          Report output directory.                default: ./reports
  --ship-dir PATH    Path to Ship repo for the deps probe.   default: ../ship
  --login CREDS      Bootstrap login as "email:password".    default: dev@ship.local:admin123
  --help, -h         Show inline help and exit.
```

Examples:

```bash
# Run only the static-review and deps probes
./run.sh --headless --only static-review,deps

# Use a non-default admin account for the auth bootstrap
./run.sh --login 'alice@ship.local:my-test-password'

# Send reports to a per-run directory
./run.sh --headless --out audit-runs/$(date +%Y%m%d-%H%M%S)
```

---

## 4. Modes

### TUI mode (default when stdout is a TTY)

Two phases:

1. **Live dashboard** while probes run — a header line with target,
   elapsed time, a per-category status table (pending / running /
   done), and the latest-finding feed.
2. **Findings browser** post-run — a split pane. Left: scrollable
   findings list, severity color-coded. Right: full detail of the
   selected finding (title, severity, category, endpoint, repro, evidence,
   recommendation). Filter by severity (`s`), category (`c`), or
   substring (`/`). Quit with `q`.

The TUI is built with neo-blessed. If terminal initialization fails for
any reason, the runner falls back to headless mode rather than crashing.

### Headless mode

Triggered by `--headless` or auto-detected when stdout is not a TTY (CI
runs, piped output). Streams findings to stdout as they arrive:

```
[CRITICAL] [auth] Admin route accessible to non-admin session
[HIGH]     [deps] Vulnerable dependency: vite
...
40 findings written to:
  /path/to/out/findings.json
  /path/to/out/findings.md
exit-code=4 max-severity=critical
```

Exit codes:

| Code | Meaning                  |
| ---- | ------------------------ |
| 0    | No findings              |
| 1    | Info or Low only         |
| 2    | At most Medium           |
| 3    | At most High             |
| 4    | Critical present         |
| 2    | CLI arg parse error      |
| 1    | Runtime failure          |

CI guard pattern: `./run.sh --headless ... && echo clean || echo dirty`.

---

## 5. Output

Each run writes both files atomically (failures in one probe never
prevent the report; the runner aggregates whatever findings did emit).

### `findings.json`

Top-level shape:

```json
{
  "generated-at": "2026-05-21T21:31:00.123Z",
  "findings-count": 40,
  "severity-summary": {
    "critical": 3, "high": 29, "medium": 2, "low": 1, "info": 5
  },
  "max-severity": "critical",
  "exit-code": 4,
  "findings": [ /* ... finding maps ... */ ]
}
```

Each finding:

```json
{
  "id": "F-mfb2k1-3",
  "category": "static-review",
  "title": "Verbose-error: filesystem stack-trace path leaked by /api/documents",
  "severity": "medium",
  "description": "POST /api/documents responded with body content matching ...",
  "endpoint": "/api/documents",
  "repro": [
    "curl -X POST <target>/api/documents -H 'Content-Type: application/json' -d '{not json'",
    "Inspect the response body"
  ],
  "evidence": { "method": "POST", "marker": "filesystem stack-trace path", "body-preview": "..." },
  "recommendation": "Replace Express's default error handler with a JSON-only middleware...",
  "timestamp": "2026-05-21T21:31:00.456Z"
}
```

Optional keys (`:endpoint`, `:repro`, `:evidence`, `:recommendation`) are
omitted when empty rather than null. The JSON is pretty-printed (2-space
indent) for human inspection.

### `findings.md`

Mirrors the JSON for human readers. Sections in order:

1. Generated timestamp + total finding count
2. **Severity Summary** — counts per severity, critical → info
3. **Audit Deliverable Metrics** — the 9-row table mandated by the
   ShipShape Security Audit spec, populated from the findings
4. **Findings** — grouped by category (Auth, WebSocket, Input,
   Dependencies, Static Review), sorted by severity desc inside each
   group, with full per-finding sections

### Severity rubric

| Severity   | Examples                                                                                   |
| ---------- | ------------------------------------------------------------------------------------------ |
| `critical` | Remote code execution; auth bypass; cross-tenant data exfiltration.                        |
| `high`     | Privilege escalation; stored XSS; SQL injection; secrets in client bundle.                 |
| `medium`   | Reflected XSS; missing rate limit on sensitive endpoint; verbose-error stack-trace leakage. |
| `low`      | Missing security header; weak CORS; HSTS too short.                                        |
| `info`     | Probe could not run a sub-test (e.g. no session cookie); informational baseline.           |

Exit-code mapping mirrors this list (`info` and `low` both map to 1).

---

## 6. What each probe does

### Auth (`shipshape.probes.auth`)

1. Bootstraps a CSRF token via `GET /api/csrf-token`, then `POST
   /api/auth/login` with that token and the resolved credentials
   (`--login` flag if given; otherwise `dev@ship.local:admin123` which
   is Ship's seeded super-admin).
2. Inspects the returned session token: Shannon entropy, character
   classes, sequential-digit predictability, JWT `alg:none` if it
   parses as a JWT.
3. Parses cookie `Max-Age` / `Expires` and (if JWT) `exp` claim;
   flags lifetimes > 24h or absent.
4. Iterates a curated list of protected endpoints (`/api/auth/me`,
   `/api/documents`, `/api/issues`, ...) without a session cookie. Any
   2xx is a high-severity finding.
5. With the bootstrapped session, hits `/api/documents/<random-uuid>`
   (IDOR probe) and `/api/admin/users` (admin gate probe). 2xx on
   either flags potential privilege escalation.

### WebSocket (`shipshape.probes.websocket`)

Opens a connection to `<ws>/collaboration/wiki:<uuid>` and exercises:

1. Unauth connection (no cookie). 2xx upgrade is `:high`.
2. Malformed binary frames + JSON-text frames + empty frames. Server
   close codes outside `{1000, 1001, 1005}` are `:medium`; if the
   target's `/health` endpoint stops responding after the burst, that's
   `:critical`.
3. Oversized frames (1KB → 10MB progression). Frames ≥1MB accepted
   without rejection are `:medium`; server crash mid-test is
   `:critical`.
4. Unexpected message types (text where binary expected, oversized
   pings).
5. Connection to a non-existent document UUID.

### Input (`shipshape.probes.input`)

Login bootstrap first, then four families against a hard-coded
endpoint catalogue (read from `api/src/routes/`):

1. **Stored XSS** — POST documents/issues with `<script>`, `<img
   onerror>`, `<svg/onload>` etc. in title; GET them back; unencoded
   reflection is `:high`.
2. **Reflected XSS** — inject the same payloads via query parameters
   and path segments; unencoded reflection in the response body is
   `:medium`.
3. **SQL injection** — error-based (Postgres fingerprints), timing
   (`pg_sleep` payloads with a 1.8s threshold), boolean (`1=1` vs
   `1=2` divergence).
4. **Length** — 10KB, 100KB, 1MB strings. 5xx + stack trace is
   `:medium`; accepting 1MB+ in a title field is `:low`.

### Dependencies (`shipshape.probes.deps`)

1. Detects the package manager by lockfile (`package-lock.json` /
   `pnpm-lock.yaml` / `yarn.lock`).
2. Shells out to `<pm> audit --json` in `--ship-dir` and parses the
   advisories shape (supports both npm v7 `:vulnerabilities` and the
   npm v6 / pnpm `:advisories` schemas).
3. Filters to `#{:high :critical}`.
4. For each surviving vuln, greps Ship's source tree (`api/`, `web/`,
   `shared/`) for `require(pkg)` / `from "pkg"` patterns to label the
   affected features.
5. Emits one finding per (package × advisory) with severity, advisory
   ID, version range, and the repro command.

### Static Review (`shipshape.probes.static-review`)

Six sub-tests, mostly anonymous (no session needed):

1. **CORS** — sends `Origin: https://attacker.example` and inspects
   `Access-Control-Allow-Origin` + `Access-Control-Allow-Credentials`.
2. **CSP** — `GET /` and parses the `Content-Security-Policy` header
   for missing directives, `'unsafe-inline'`, `'unsafe-eval'`, missing
   `default-src`, missing report endpoint.
3. **Security headers** — X-Frame-Options, X-Content-Type-Options,
   Strict-Transport-Security (≥ 6mo, includeSubDomains preferred),
   Referrer-Policy, Permissions-Policy.
4. **Secrets exposure** — walks `<ship-dir>/web/dist` (`.js`,
   `.html`, `.css`; skips source maps + `node_modules`) for high-
   entropy / API-key patterns. Matches are redacted in evidence.
5. **Rate limiting** — 100 parallel requests against `/api/auth/login`
   (with junk creds — credentials are asserted by a dedicated unit
   test) and `/api/documents`. Zero or <10% × 429 is a finding.
6. **Error verbosity** — POSTs malformed JSON, GETs non-UUID IDs;
   scans response bodies for stack traces, Postgres errors, FS paths.

---

## 7. Interpreting findings

A finding is **not** automatically a verified vulnerability. Treat
findings as evidence-backed alerts that need triage. Common false-
positive sources, in decreasing order:

- **Authentication assumptions.** The auth probe currently logs in
  as the super-admin (`dev@ship.local`). Its privilege-escalation
  test will produce a CRITICAL on Ship because the admin route works
  as designed. Either pass `--login user:pass` for a non-admin
  account, or ignore the finding if you only seeded a single user.
- **Probe ordering.** `static-review`'s rate-limit burst against
  `/api/auth/login` burns Ship's `5 / 15min` budget. The probe
  registry runs static-review last to mitigate, but re-runs within
  the same window may still see the auth probe failing to bootstrap.
- **Mock vs. real CSP.** If Ship is behind a reverse proxy that
  rewrites headers, the probe sees Ship's response, not the proxy's.
  Adjust accordingly when interpreting CSP / HSTS / CORS findings.
- **Verbose-error markers.** A `medium` from `test-error-verbosity`
  matches strings like `at /Users/` or `at JSON.parse`. Bodies that
  legitimately include those strings (e.g. an API that returns
  stack-trace excerpts on purpose) will produce false positives.

When in doubt: pull up the finding's `repro` and re-run the command by
hand. The probe's output is the start of the conversation, not the
end.

---

## 8. Safety: what the probe does to the target

`shipshapesec` is **active**, not passive. Concretely, against a
default-configured Ship target it will:

- POST documents and issues with XSS-bearing titles. These persist in
  Ship's database until manually removed. Run against a disposable
  target if persistence matters.
- Issue 100 parallel `POST /api/auth/login` attempts with junk
  credentials. These consume Ship's `5 / 15min` login-rate-limit
  budget; subsequent legitimate logins from any client will see 429s
  for the rest of the window.
- Issue 100 parallel `GET /api/documents` attempts.
- Open multiple WebSocket connections and send up to 10MB binary
  frames each.
- Trigger 4xx and 5xx on multiple routes by sending malformed JSON
  and non-UUID path segments.
- Shell out to `pnpm audit` (read-only).
- Walk `<ship-dir>/web/dist` for secrets (read-only).

**Do not run against production.** Use a disposable dev environment or
a dedicated staging instance. The probe assumes the operator owns the
target.

---

## 9. Targeting non-Ship apps

The probe is mostly Ship-agnostic. Ship-specific assumptions live in:

| File                                   | Ship-specific assumption                                            |
| -------------------------------------- | ------------------------------------------------------------------- |
| `probes/auth.cljs` `default-creds`     | `dev@ship.local:admin123` — overridable via `--login`.              |
| `probes/auth.cljs` `protected-routes`  | Hard-coded list pulled from `ship/api/src/app.ts`.                  |
| `probes/auth.cljs` login URL           | `/api/auth/login`, CSRF bootstrap via `/api/csrf-token`.            |
| `probes/input.cljs` endpoint catalogue | `writable-endpoints` and `reflected-endpoints` defs near the top.   |
| `probes/websocket.cljs` `collab-url`   | `<ws>/collaboration/{docType}:{docId}` shape and seeded doc UUID.   |
| `probes/static-review.cljs`            | `default-dist-dir` = `web/dist`; rate-limit endpoints list.         |

For a different target, edit those defs (or pass overrides via a
config-extension mechanism — currently a TODO). The engine (severity,
finding, http, config, report, tui) is fully generic.

---

## 10. Troubleshooting

**`./run.sh --help` prints nothing.** `node_modules/` is missing or
broken. Delete it and re-run `./run.sh` to trigger a fresh install.

**`pnpm: command not found` inside the deps probe.** The deps probe
shells out to whatever package manager the Ship repo uses. If `pnpm`
isn't on `PATH`, install it or pass a Ship checkout that uses npm
(`package-lock.json` will be auto-detected).

**Auth probe always emits `:info "could not bootstrap a session"`.**
Most likely: (a) the seeded creds aren't `dev@ship.local:admin123` —
pass `--login`. (b) Ship's `/api/csrf-token` is unreachable — verify
the target URL. (c) Ship's login rate-limit window is exhausted from a
prior run — wait 15 minutes, or restart Ship to clear the in-memory
state.

**`Headers.forEach` arity errors in stack traces.** This was a
historical bug, fixed. If you see it, the probe is running an old
version; pull and re-run `npm install`.

**Tests pass locally but fail in CI.** The `pnpm audit` network call
needs internet access. CI runners with restricted egress will report
the deps probe as `:medium "deps probe could not run pnpm audit"`,
which is the probe's graceful-failure path, not a crash.

**TUI renders blank or scrolls weirdly.** `neo-blessed` requires a
real terminal. Use `--headless` in any environment without a TTY
(IDEs that capture stdout, CI, screen-recorders).

---

## 11. Extending the probe

### Add a new probe

1. Create `src/shipshape/probes/<name>.cljs` exposing a `run-probe`
   function with signature `(run-probe config) -> Promise<seq of
   findings>`. Use `shipshape.finding/make-finding` for every emission;
   the validator will reject malformed entries.
2. Add an entry to the `registry` map in `src/shipshape/probes.cljs`:
   ```clojure
   :my-probe (with-meta my-probe/run-probe {:probe-name :my-probe})
   ```
   `with-meta` on the function value is **required** — the TUI runner
   reads metadata from the value, not the symbol's var.
3. Add `:my-probe` to the `display-order` vector. Position matters: the
   TUI dashboard renders rows in this order, and the runner invokes
   probes in this order.
4. Add `:my-probe` to `shipshape.finding/categories`.
5. Update `shipshape.report.markdown`'s `category-labels` and any
   metrics-table routing if your probe's findings should land in a
   specific deliverable row.
6. Write tests at `test/shipshape/probes/<name>_test.cljs`. Run the full
   suite via `npm test`.

### Run the test suite

```bash
npm test
```

Wraps `scripts/test-all.sh`, which walks `test/shipshape/**/*_test.cljs`
and invokes each in its own `nbb` process (every test file calls
`(js/process.exit ...)` to surface its own status). All suites run to
completion; the script exits non-zero if any suite failed.

Individual suite:

```bash
npx nbb test/shipshape/probes/auth_test.cljs
```

### Style

The project follows [`/clojure-style`](https://guide.clojure.style/):
`lisp-case`, `?` for predicates, `!` for side-effecting / mutating
fns, `->` for conversions, alphabetised `:require` lists, `when`
over `(if x (do ...))`, threading macros for chains, `:else` (not
`true`) as the default `cond` branch, backticked arg names in
docstrings. Run `clj-kondo` to catch deviations.

---

## 12. Glossary

- **Probe** — a module under `src/shipshape/probes/` that runs one
  family of tests and emits findings.
- **Finding** — a map carrying severity, category, title, description,
  optional endpoint / repro / evidence / recommendation, plus an
  auto-assigned id and timestamp. See `shipshape.finding`.
- **Category** — one of `#{:auth :websocket :input :deps :static-review}`.
- **Engine** — the non-probe core (`severity`, `finding`, `config`,
  `http`, `report.*`, `tui.*`). Generic across targets.
- **Runner** — `shipshape.tui.runner`. Orchestrates probes, writes
  reports, and resolves to `{:findings :max-severity :exit-code}`.
- **Bootstrap** — the auth probe's CSRF + login dance that produces a
  session cookie for itself (and, eventually, other probes — see the
  audit-time limitation note in `AUDIT.md`).
