# ShipShape Security Probe — User's Guide

`shipshapesec` is an active security probe + audit CLI for the Ship
application (and other Express-style web apps with minor adjustments).
It exercises five attack surfaces against a running target, persists
every run to a local history store, supports a suppression baseline,
and emits findings in multiple machine-readable formats for downstream
consumers.

The binary launches a Bubble Tea TUI when stdout is a terminal, or
runs headless for CI / scripts. Same engine, two surfaces.

---

## 1. Prerequisites

| Requirement | Why |
|---|---|
| Go 1.25+ (build only) | One `make build` per machine. The resulting binary is dep-free. |
| The Ship app running | Live HTTP + WebSocket probing needs a target. |
| The Ship repo checked out | `deps` probe shells out to `pnpm audit` inside Ship; `static-review` greps source. |
| `pnpm install` run in Ship | `pnpm audit` needs a populated lockfile state. |
| Postgres reachable by Ship | Ship needs its DB up to respond to auth-bootstrap requests. |

For pre-built archives the Go toolchain is not required — see
[Cross-platform builds](#cross-platform-builds).

---

## 2. Quick start

```bash
cd /path/to/shipshapesec
make build

./shipshapesec scan --target http://localhost:3000 \
                    --ws ws://localhost:3000 \
                    --ship-dir /path/to/ship
```

With stdout on a TTY, the TUI launches: picker → live dashboard →
findings browser. CLI flags + `~/.shipshapesec.json` pre-populate the
picker; submitting rewrites the dotfile so the next run starts pre-
filled. Credentials are not persisted.

For CI / scripted use add `--headless`:

```bash
./shipshapesec scan --headless \
                    --target http://localhost:3000 \
                    --ws ws://localhost:3000 \
                    --ship-dir /path/to/ship \
                    --out audit-out
```

Findings stream to stdout as `[SEV] [category] title`; full reports
land in `<out>/findings.{json,md}`. Exit code reflects the worst
unsuppressed severity (0 = clean → 4 = critical present). Every run
is also persisted under `--history-dir` (default
`.shipshapesec/history/`).

---

## 3. CLI reference

```
shipshapesec [global flags] <subcommand> [args]

Subcommands:
  scan                        run probes; persist to history; print summary
  tui                         same as scan but force the TUI
  status [ref]                summary of the latest run (or any ref)
  history list                newest-first table of past runs
  history show <ref>          findings for one past run
  history prune --before D    remove old runs (--dry-run available)
  diff [<from>] [<to>]        new / fixed / persistent across two runs
  suppress list               show baseline entries
  suppress add <fp>           accept a finding (--reason "...")
  suppress remove <fp>        unaccept
  config show / get / set / path
                              inspect & edit ~/.shipshapesec.json
  version                     print version + commit + build date
  completion <shell>          cobra-provided shell completions
```

### Global flags

| Flag | Default | What it does |
|---|---|---|
| `--format` | per-subcommand | Output format: `json` `jsonl` `sarif` `text` `markdown` |
| `--quiet` | off | Suppress progress chatter on stderr |
| `--no-color` | off | Disable ANSI styling (also honours `NO_COLOR` env) |
| `--history-dir` | `.shipshapesec/history` | Where past runs are stored |
| `--baseline` | `.shipshapesec/baseline.json` | Suppression baseline path |
| `--verbose` | off | Verbose diagnostic logging |

### `scan` flags (also accepted by `tui`)

| Flag | Default | What it does |
|---|---|---|
| `--target URL` | `http://localhost:3000` | HTTP base URL of the target |
| `--ws URL` | `ws://localhost:3000` | WebSocket base URL |
| `--ship-dir PATH` | `../ship` | Path to the Ship checkout (deps + static-review probes) |
| `--out DIR` | `./reports` | Where findings.{json,md} land |
| `--only LIST` | (all) | Comma-separated probe categories |
| `--login CREDS` | `dev@ship.local:admin123` | Admin login as `email:password` |
| `--non-admin-login CREDS` | `alice.chen@ship.local:admin123` | Non-admin login (drives privesc probe) |
| `--headless` | off | Skip the TUI; stream findings to stdout |
| `--no-suppress` | off | Ignore the suppression baseline for this run |

**Credentials.** Always pass `--login` (and `--non-admin-login` for the
privilege-escalation probe). When omitted, the scan falls back to the
built-in seed creds (`dev@ship.local:admin123`) — convenient against a
fresh dev seed, but it logs a `bootstrap.using_default_creds` warning
and emits a `:high` *"Scan authenticated with built-in seed
credentials"* finding so you can't mistake a seed-account scan for one
against the principal you meant to test. If login fails entirely
(wrong creds, seed user absent), the whole authenticated surface goes
untested and you get a `:high` *"Authenticated coverage lost"* finding
(exit ≥ 3) rather than a silent pass.

Precedence (lowest to highest): built-in defaults → `~/.shipshapesec.json`
(or `$SHIPSHAPESEC_CONFIG`) → command-line flags.

### `refs` for history / diff / status

A ref identifies a past run. Three forms:

- `latest` — the most-recent run
- `latest~N` — N runs back (`latest~1` = previous, etc.)
- short-ID prefix — `fc6a` matches `20260523T211529Z_fc6a`

Diff defaults: `diff` without args means `latest~1 latest`. With one
arg, that ref vs latest.

---

## 4. TUI key map

```
PICKER      tab / shift-tab        move focus
            space                  toggle a probe checkbox
            enter                  activate Start / Quit button
            esc / ctrl-c           quit

DASHBOARD   q / ctrl-c             quit (reports for completed probes still written)

BROWSER     j / k                  navigate findings (resets detail scroll)
            pgdn / space           page-scroll the detail pane
            pgup                   page-scroll detail up
            ctrl+d / ctrl+u        half-page scroll detail
            g / G                  jump to top / bottom of detail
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

## 5. History + diff workflow

```bash
./shipshapesec scan ...           # records run #1
./shipshapesec scan ...           # records run #2
./shipshapesec status             # quick summary
./shipshapesec history list       # full table
./shipshapesec diff               # latest~1 vs latest
./shipshapesec diff fc6a 47c5     # explicit refs
./shipshapesec diff latest --format sarif | curl ... # upload to CI
```

`diff` exits non-zero when there are NEW non-suppressed findings, with
the exit code matching the worst new severity (1 = info/low, …, 4 =
critical). That makes it a natural CI gate: a regression breaks the
build, a persistent finding doesn't.

Storage layout under `--history-dir`:

```
.shipshapesec/
  history/
    20260523T211529Z_fc6a/
      meta.json       — run metadata (config, summary, duration, version)
      findings.json   — full findings envelope
    20260523T211549Z_47c5/
      ...
  baseline.json       — suppression list
```

Each run directory's name is its full ID; the 4-char suffix is its
"short ID" (the `fc6a` in `20260523T211529Z_fc6a`). Refs match the
short ID by prefix.

Pruning:

```bash
./shipshapesec history prune --before 30d           # last 30 days
./shipshapesec history prune --before 2026-01-01    # absolute date
./shipshapesec history prune --before 30d --dry-run # what would go
```

---

## 6. Suppression workflow

`shipshapesec suppress` manages `.shipshapesec/baseline.json`. Add a
finding's fingerprint and it's flagged `suppressed: true` in future
output and excluded from exit-code math:

```bash
# Add (looks up the title from history for the list view):
./shipshapesec suppress add 4b09be754484 --reason "false positive — see #1234"

# List:
./shipshapesec suppress list
FINGERPRINT   ADDED             BY      REASON                 TITLE
4b09be754484  2026-05-23 16:15  sheep   false positive — ...   Vulnerable dependency: svgo

# Remove:
./shipshapesec suppress remove 4b09be754484
```

Find fingerprints in the JSON output:

```bash
./shipshapesec history show latest --format jsonl \
  | jq -r 'select(.title | contains("lodash")) | .fingerprint'
```

Per-run override: `shipshapesec scan --no-suppress` ignores the
baseline for one run (useful for verifying that an accepted finding
is still real).

---

## 7. Output schema

`findings.json` envelope (and the `--format json` output of `scan` /
`history show`):

```json
{
  "generated-at": "ISO-8601 UTC string",
  "findings-count": 0,
  "severity-summary": {
    "info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0
  },
  "max-severity": "critical",
  "exit-code": 4,
  "findings": [ /* Finding objects */ ]
}
```

Each Finding:

```json
{
  "id":            "F-mpikwgla-1",
  "fingerprint":   "4b09be754484",
  "category":      "auth",
  "title":         "Admin route accessible to non-admin session",
  "severity":      "critical",
  "description":   "...",
  "timestamp":     "ISO-8601 UTC",
  "endpoint":      "/api/admin/users",
  "repro":         ["step 1", "step 2"],
  "evidence":      { /* probe-specific */ },
  "recommendation":"...",
  "suppressed":    false
}
```

- `id` is unique per run (time-based).
- `fingerprint` is stable across runs — same vulnerability always
  gets the same fingerprint. Drives diff matching + suppression.
- `suppressed` is true iff the fingerprint is in the baseline.

### SARIF 2.1.0

`--format sarif` emits a SARIF 2.1.0 envelope. Severity maps to the
SARIF level enum:

| Severity | SARIF level |
|---|---|
| critical, high | `error` |
| medium | `warning` |
| low, info | `note` |

Each result carries:
- `ruleId`: `<category>.<slug-of-title>` — stable across runs
- `level`: as above
- `message.text`: title
- `locations[].physicalLocation.artifactLocation.uri`: endpoint
- `fingerprints["stable/v1"]`: our Fingerprint
- `properties`: severity, category, description, suppressed, recommendation

---

## 8. Per-probe behaviour

| Probe | What it does |
|---|---|
| `auth` | Bootstraps via CSRF + login, then checks: token entropy, JWT `alg:none`, sequential digits, cookie + JWT expiry, 11 protected routes for unauthenticated 2xx, IDOR + admin-route privilege escalation under the non-admin session. |
| `websocket` | Discovers-or-creates a wiki doc, then exercises: unauthenticated upgrade, malformed / oversized / unexpected frames (post-test healthcheck catches server crashes → :critical), non-existent doc, 35-conn connection burst, 75-frame per-conn message burst. |
| `input` | Stored-XSS (POST + readback), reflected-XSS (query + path), SQLi (error / timing / boolean), length validation (10KB → 100KB → 1MB) across the writable + reflected endpoint catalogue. |
| `deps` | Shells out to `pnpm`/`npm`/`yarn audit --json` based on lockfile. Parses npm v7+ and pnpm/npm v6 shapes. Only :high + :critical surface. Greps api/web/shared for affected features. |
| `static-review` | CORS on /api/health, CSP + adjacent headers on /, secret-pattern scan across `web/dist/` (client bundle) + `api/src/` (log-leak interpolation) + committed log/report artifacts, rate-limit burst on `/api/auth/login` + `/api/documents`, error-verbosity sniff. |

Each probe degrades gracefully — missing target / ship-dir / session
emits an `:info` skip finding so the report is never silently empty.

---

## 9. Safety

The probe is **active** — it sends real network traffic and writes
real data into the target's DB:

- `auth` attempts logins as the configured user. It does not iterate
  credentials.
- `input` creates documents and PATCHes them. Each created doc is
  named `shipshapesec-*` for easy cleanup.
- `websocket` creates one wiki doc and opens up to 35 concurrent
  collaboration upgrades.
- `static-review` issues a 100-request burst against `/api/auth/login`
  (with obviously-junk credentials) and `/api/documents` (with the
  shared session). On Ship's default rate-limit (5 / 15min), this
  trips the limiter immediately and consumes the per-IP budget.

Run against a non-production target, or coordinate timing with
operations. The probe does no destructive operations: no DELETE, no
admin user creation, no payment / external-service calls.

---

## 10. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `Authenticated coverage lost: auth probe could not bootstrap a session` :high finding (exit ≥ 3) | Target not running, wrong port, or login creds invalid. Verify `curl <target>/api/health` and that the login creds work. |
| `deps probe: Ship workspace not found` | `--ship-dir` doesn't exist. Point at a real checkout. |
| `Dependency audit could not run` | `pnpm` / `npm` / `yarn` not installed where shipshapesec runs. |
| WebSocket sub-tests show `Skipped … (no seeded wiki doc)` | Bootstrap couldn't `POST /api/documents`. Check admin permissions and CSRF middleware. |
| Privilege-escalation skipped | Non-admin session didn't mint. Pass `--non-admin-login` or seed `alice.chen@ship.local`. |
| `~/.shipshapesec.json` keeps coming back wrong | Edit it directly, delete it, or `shipshapesec config set <key> <value>`. `SHIPSHAPESEC_CONFIG=/dev/null` disables persistence. |
| Exit code 0 despite findings | Findings are suppressed. `shipshapesec scan --no-suppress` to verify. |
| `diff` exit 4 in CI but baseline is clean | One or more NEW critical findings since the comparison ref. Inspect via `shipshapesec diff <ref> latest --format text`. |

---

## 11. Cross-platform builds

`make release-snapshot` (calls `goreleaser release --snapshot --clean`)
emits `dist/` archives for darwin / linux / windows × amd64 / arm64.
Output is tar.gz on \*nix and zip on Windows; both contain a single
static `shipshapesec` binary.

Installing goreleaser:

```bash
go install github.com/goreleaser/goreleaser/v2@latest
```

Config lives in `.goreleaser.yaml`. Releases are disabled until the
project has a GitHub remote; flip `release.disable` to `false` when
that lands.

---

## 12. Extending

Probes live under `internal/probes/<name>/`. Each subpackage:

1. Defines a `Probe` struct that satisfies `probes.Probe`
   (`Category()` + `Run(ctx, rc) ([]*Finding, error)`).
2. Registers itself in `init()` via `probes.Register(Probe{})`.
3. Gets blank-imported from `cmd/shipshapesec/main.go`.

A new probe should:

- Emit at least one `:info` skip finding when its inputs are absent
  (so the deliverable rows are populated even on a partial run).
- Avoid panicking on input — the runner's recover handles panics but
  the report reads cleaner when the probe degrades on its own.
- Use title prefixes the markdown writer cares about (`CORS:`,
  `CSP:`, `Header:`, `Secret:`, `Rate-limit:`, `Verbose-error:`)
  when routing to those rows.

Pure helpers (analysers, parsers) should be exported so tests can
exercise them without an HTTP server.
