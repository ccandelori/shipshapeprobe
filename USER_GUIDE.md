# ShipShape Security Probe — User's Guide

`shipshapesec` is an active security probe for the Ship application
(and other Express-style web apps with minor adjustments). It
exercises five attack surfaces against a running target, classifies
what it sees into severity-rated findings, and writes structured JSON
+ Markdown reports to disk.

The binary launches a Bubble Tea TUI when stdout is a terminal, or
runs in `--headless` mode for CI / scripts. Same engine, two surfaces.

This guide covers everything an operator or grader needs to run the
probe, read its output, understand what it does to a target, and
extend it.

---

## 1. Prerequisites

| Requirement                       | Why                                                                  |
| --------------------------------- | -------------------------------------------------------------------- |
| Go 1.25+ (for build only)         | One `make build` per machine. The resulting binary is dep-free.      |
| The Ship app running              | Live HTTP + WebSocket probing needs a target.                        |
| The Ship repo checked out         | The `deps` probe shells out to `pnpm audit` inside the ship checkout. |
| `pnpm install` run in Ship        | `pnpm audit` needs a populated lockfile state.                       |
| Postgres reachable by Ship        | Ship needs its DB up to respond to auth-bootstrap requests.          |

For pre-built archives the Go toolchain is not required — see
[Cross-platform builds](#cross-platform-builds) below.

---

## 2. Quick start

```bash
cd /path/to/shipshapesec
make build
./shipshapesec --target http://localhost:3000 \
               --ws ws://localhost:3000 \
               --ship-dir /path/to/ship
```

That launches the TUI:

- **Picker** form: edit target/ws/ship-dir/out/login + check probe
  checkboxes. Tab/Shift-Tab moves focus, Space toggles checkboxes,
  Enter on **Start** launches.
- **Dashboard**: live probe progress. Per-probe state glyphs:
  `[ ]` pending, `[*]` running, `[v]` done, `[x]` error.
- **Browser**: filterable findings list + detail pane. `j`/`k` to
  navigate, `s` cycles severity filter, `c` cycles category filter,
  `/` runs a text search.

CLI flags + the dotfile at `~/.shipshapesec.json` pre-populate the
picker. Submitting the picker rewrites the dotfile so the next run
starts where you left off. Credentials are deliberately excluded from
the persisted set.

For non-interactive use add `--headless`:

```bash
./shipshapesec --headless \
               --target http://localhost:3000 \
               --ws ws://localhost:3000 \
               --ship-dir /path/to/ship \
               --out audit-out
```

`--headless` streams one finding per line to stdout as probes resolve,
writes the same two report files, and exits with a code matching the
worst severity seen (0 = clean → 4 = critical present).

---

## 3. CLI reference

```
shipshapesec [options]

  --target URL             HTTP base URL of the target.           default: http://localhost:3000
  --ws URL                 WebSocket base URL of the target.      default: ws://localhost:3000
  --headless               Skip the TUI; stream findings to stdout. Auto-enabled
                           when stdout is not a TTY.
  --only LIST              Comma-separated probe categories to run.
                           Valid: auth, websocket, input, deps, static-review
  --out DIR                Report output directory.               default: ./reports
  --ship-dir PATH          Path to Ship repo for the deps probe.  default: ../ship
  --login CREDS            Bootstrap admin login as "email:password".
                           default: dev@ship.local:admin123
  --non-admin-login CREDS  Bootstrap non-admin login as "email:password".
                           default: alice.chen@ship.local:admin123
  --help, -h               Show this help.
```

Precedence (lowest to highest): built-in defaults → `~/.shipshapesec.json`
(or `$SHIPSHAPESEC_CONFIG`) → command-line flags.

Examples:

```bash
# TUI with explicit creds
./shipshapesec --login dev@ship.local:admin123

# headless, only deps + static-review
./shipshapesec --headless --only deps,static-review

# alternate ship checkout
./shipshapesec --ship-dir /tmp/ship-2 --out /tmp/audit
```

---

## 4. TUI key map

```
PICKER      tab / shift-tab        move focus
            space                  toggle a probe checkbox
            enter                  activate Start (or Quit) button
            esc / ctrl-c           quit

DASHBOARD   q / ctrl-c             quit (reports for completed probes still written)

BROWSER     j / k                  navigate findings
            s                      cycle severity filter (all → CRITICAL → HIGH → ...)
            c                      cycle category filter
            /                      open text-search prompt (Enter to apply, Esc to cancel)
            y                      copy the first curl line from this finding's :repro
            o                      open this finding's source file in $EDITOR (or `code -g`)
            r                      re-run the probe that produced this finding
            R                      re-run every probe with the same config
            b                      back to picker
            q / ctrl-c             quit
```

---

## 5. Output schema

Reports land at `<out>/findings.json` and `<out>/findings.md`. The JSON
envelope:

```json
{
  "generated-at": "ISO-8601 UTC string",
  "findings-count": 0,
  "severity-summary": {
    "info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0
  },
  "max-severity": "critical",
  "exit-code": 4,
  "findings": [ /* see Finding below */ ]
}
```

Each Finding:

```json
{
  "id":             "F-mpikwgla-1",
  "category":       "auth",                  // one of: auth, websocket, input, deps, static-review
  "title":          "Admin route accessible to non-admin session",
  "severity":       "critical",              // info, low, medium, high, critical
  "description":    "Free-form prose.",
  "timestamp":      "ISO-8601 UTC string",
  "endpoint":       "/api/admin/users",      // optional
  "repro":          ["step 1", "step 2"],    // optional
  "evidence":       { /* probe-specific */ }, // optional
  "recommendation": "What to do about it"    // optional
}
```

The Markdown report renders:

1. A title + generation timestamp.
2. A **Severity Summary** table (counts per level).
3. The **Audit Deliverable Metrics** table — exactly the rows the
   shipshapesec spec asks for.
4. Per-category sections with one block per finding (severity desc).

Title prefixes are load-bearing for the static-review row routing:
`CORS:`, `CSP:`, `Header:`, `Secret:`, `Rate-limit:`, `Verbose-error:`.

---

## 6. Per-probe behaviour

| Probe           | What it does                                                                                                                                                                                                                                  |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `auth`          | Bootstraps via CSRF + login, then checks: token entropy (< 128 bits → :medium/:high), JWT `alg:none` (:critical), sequential-digit token (:high), missing/oversized cookie + JWT expiry, 11 protected routes for unauthenticated 2xx (:high), IDOR + admin-route privilege escalation under the non-admin session. |
| `websocket`     | Discovers-or-creates a wiki doc, then exercises: unauthenticated upgrade (:high), malformed/oversized/unexpected frames (post-test healthcheck escalates to :critical on crash), non-existent doc, connection burst (35 concurrent), per-conn message burst (75 frames). |
| `input`         | Stored-XSS (POST + readback), reflected-XSS (query + path), SQLi (error / timing / boolean), length validation (10KB → 100KB → 1MB) across the writable + reflected endpoint catalogue. Stored-XSS + length need a session; reflected-XSS + SQLi run against the unauth surfaces.                                |
| `deps`          | Shells out to `pnpm`/`npm`/`yarn audit --json` based on the lockfile in `--ship-dir`. Parses npm v7+ and npm v6 / pnpm shapes. Reports only :high + :critical. Greps the api/, web/, shared/ workspaces to identify affected features.                                                                            |
| `static-review` | CORS reflection on `/api/health`, CSP + adjacent headers (XFO/XCTO/HSTS/Referrer/Permissions) on `/`, secret-pattern scan across `web/dist/` (client bundle) + `api/src/` (log-leak interpolation) + committed log/report artifacts, rate-limit burst (100 reqs) on `/api/auth/login` + `/api/documents`, and error-verbosity sniff on three error-triggering endpoints. |

Each probe degrades gracefully — a missing target / ship-dir / session
emits an `:info` skip finding so the report is never silently empty.

---

## 7. Safety

The probe is **active** — it sends real network traffic and writes
real data into the target's DB:

- The auth probe attempts logins as `dev@ship.local` (or the
  `--login` override). It does not iterate credentials.
- The input probe creates documents and PATCHes them. Each created
  document is named `shipshapesec-*` for easy cleanup.
- The websocket probe creates one wiki doc (`shipshapesec-ws-probe-*`)
  and opens up to 35 concurrent collaboration upgrades.
- The static-review probe issues a 100-request burst against
  `/api/auth/login` (with obviously-junk credentials) and
  `/api/documents` (with the shared session). On Ship's default
  rate-limit (5 / 15min), this trips the limiter immediately and
  consumes the per-IP budget.

Run against a non-production target, or co-ordinate timing with
operations if you must run it elsewhere. The probe does no destructive
operations: no DELETE, no admin user creation, no payment / external-
service calls.

---

## 8. Troubleshooting

| Symptom                                                                                | Likely cause / fix                                                                                                                  |
| -------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `auth probe could not bootstrap a session` :info finding                               | Target not running, wrong port, or login creds invalid. Verify `curl --target/api/health` returns 200; pass `--login email:password`. |
| `deps probe: Ship workspace not found`                                                  | `--ship-dir` doesn't exist. Point at a real checkout.                                                                               |
| `Dependency audit could not run`                                                        | `pnpm` / `npm` / `yarn` not installed where shipshapesec runs. Install whichever package manager owns the lockfile in `--ship-dir`. |
| Stored-XSS + length probes show `bootstrap-skip` :info                                  | No admin session was minted (see auth troubleshooting). Reflected-XSS + SQLi still ran.                                              |
| WebSocket sub-tests show `Skipped ... (no seeded wiki doc)`                            | Bootstrap couldn't `POST /api/documents`. Check that the admin session has wiki-creation rights and CSRF middleware isn't blocking. |
| Privilege-escalation skipped                                                            | Non-admin session didn't mint. Pass `--non-admin-login` or seed `alice.chen@ship.local`.                                            |
| `~/.shipshapesec.json` keeps coming back wrong                                          | Edit it directly or delete it; the picker overwrites it on each Start. Set `SHIPSHAPESEC_CONFIG=/dev/null` to disable persistence.   |

---

## 9. Extending

Probes live under `internal/probes/<name>/`. Each subpackage:

1. Defines a `Probe` struct that satisfies `probes.Probe`
   (`Category() finding.Category` + `Run(ctx, rc) ([]*Finding, error)`).
2. Registers itself in `init()` via `probes.Register(Probe{})`.
3. Gets blank-imported from `cmd/shipshapesec/main.go` so its `init()`
   runs at program start.

A new probe should:

- Emit at least one `:info` skip finding when its inputs are absent
  (so the deliverable rows are populated even on a partial run).
- Avoid panicking on input — the runner's `safelyRun` wrapper catches
  panics, but the report reads cleaner when the probe degrades on its
  own.
- Put title prefixes that the markdown writer cares about (see static-
  review section above) verbatim if it routes to those rows.

Pure helpers (analysers, parsers) are typically exported so tests can
exercise them without standing up an HTTP server.

---

## 10. Cross-platform builds

`make release-snapshot` (which calls `goreleaser release --snapshot
--clean`) emits `dist/` archives for darwin / linux / windows ×
amd64 / arm64. The output is tar.gz on *nix and zip on windows; both
contain a single static `shipshapesec` binary.

Installing goreleaser:

```bash
go install github.com/goreleaser/goreleaser/v2@latest
```

Configuration lives in `.goreleaser.yaml`. Releases are disabled until
the project has a GitHub remote; flip `release.disable` to `false`
when that lands.
