# shipshapesec

Active security probe for the Ship application. Probes five attack
surfaces — authentication & session, WebSocket, input sanitization,
dependency vulnerabilities, and static review (CORS / CSP / secrets /
rate limiting / error verbosity) — against a running target and emits
a structured JSON + Markdown findings report.

Single static Go binary, no runtime dependencies.

## TL;DR

```bash
make build
./shipshapesec --target http://localhost:3000 \
               --ws ws://localhost:3000 \
               --ship-dir /path/to/ship
```

When stdout is a terminal the binary launches a Bubble Tea TUI:
picker → live dashboard → findings browser, with rerun loop. CLI
flags pre-populate the picker; submitting writes `~/.shipshapesec.json`
so subsequent runs pre-populate from your last working setup.

For CI / scripted use, add `--headless`:

```bash
./shipshapesec --headless --target http://localhost:3000 \
               --ws ws://localhost:3000 \
               --ship-dir /path/to/ship
```

Findings stream to stdout as `[SEV] [category] title`; full reports
land in `./reports/findings.{json,md}`. Exit code reflects the worst
severity (0 = clean → 4 = critical present).

## Build

```bash
make build              # ./shipshapesec
make test               # go test ./...
make vet                # go vet ./...
make lint               # golangci-lint run (must be installed)
make release-snapshot   # cross-platform archives in ./dist/ (needs goreleaser)
```

Cross-platform binaries (darwin / linux / windows × amd64 / arm64) are
configured in `.goreleaser.yaml`. Snapshot builds work locally with
`goreleaser release --snapshot --clean`.

## Documentation

| File                           | What it covers                                                                                                                                          |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [USER_GUIDE.md](USER_GUIDE.md) | Full operator's guide: CLI reference, TUI key map, output schema, per-probe behaviour, safety considerations, troubleshooting, extension.               |
| [AUDIT.md](AUDIT.md)           | The current audit deliverable against Ship — metrics table, fixes, evidence. Output schema in `baseline/findings.json` is what shipshapesec emits today. |

## Repo layout

```
cmd/shipshapesec/        CLI entry point
internal/config/         CLI flags + dotfile persistence
internal/finding/        Finding type + validation
internal/severity/       Severity levels + max + exit-code mapping
internal/httpclient/     HTTP client with cookie jar, timeouts, Doer test seam
internal/probes/         Probe interface + 5 probe subpackages
  auth/                  login + token entropy + JWT + unauth routes + privesc
  deps/                  npm/pnpm/yarn audit + feature grep
  input/                 stored/reflected XSS + SQLi + length validation
  static/                CORS/CSP/headers/secrets/rate-limit/error verbosity
  ws/                    upgrade + frame fuzzing + bursts
internal/report/         JSON + Markdown writers (schema parity with baseline/)
internal/runner/         Headless orchestrator + bootstrap + parallel fan-out
internal/tui/            Bubble Tea picker → dashboard → browser
.goreleaser.yaml         cross-platform release matrix
Makefile                 build / test / vet / lint / release-snapshot
baseline/                snapshot of the probe run before the audit fixes
post-fix/                snapshot of the probe run after the audit fixes
fixes/fix-01/            Verbose-error vuln: before/after, diff, regression test
fixes/fix-02/            express-rate-limit CVE: before/after, diff
```

See [USER_GUIDE.md](USER_GUIDE.md) for everything else.

## Stack

Go 1.25+ ·
[bubbletea](https://github.com/charmbracelet/bubbletea) +
[bubbles](https://github.com/charmbracelet/bubbles) +
[lipgloss](https://github.com/charmbracelet/lipgloss) for the TUI ·
[coder/websocket](https://github.com/coder/websocket) for the WS probe ·
[atotto/clipboard](https://github.com/atotto/clipboard) for the
copy-curl shortcut.
