# shipshapesec

Active security probe + audit CLI for the Ship application. Probes
five attack surfaces — authentication & session, WebSocket, input
sanitization, dependency vulnerabilities, and static review (CORS /
CSP / secrets / rate limiting / error verbosity) — against a running
target, persists every run to a local history store, supports a
suppression baseline, and emits findings in JSON / JSONL / SARIF /
text / Markdown.

Single static Go binary, no runtime dependencies.

## TL;DR

```bash
make build

# Launches the TUI (picker → live dashboard → findings browser).
./shipshapesec scan --target http://localhost:3000 \
                    --ws ws://localhost:3000 \
                    --ship-dir /path/to/ship

# CI-friendly:
./shipshapesec scan --headless \
                    --target http://localhost:3000 \
                    --ws ws://localhost:3000 \
                    --ship-dir /path/to/ship
```

Every scan is persisted under `.shipshapesec/history/` so you can
compare runs over time:

```bash
./shipshapesec status                  # latest run summary
./shipshapesec history list            # newest-first table
./shipshapesec diff latest~1 latest    # new / fixed / persistent
```

Accept findings you don't intend to fix by their stable fingerprint:

```bash
./shipshapesec suppress add 4b09be754484 --reason "tracked in #1234"
```

## Subcommands

| Command | What it does |
|---|---|
| `scan` | Run probes; persist to history; apply suppression baseline; exit with severity code |
| `tui` | Same as `scan` but forces the Bubble Tea TUI even when stdout isn't a TTY |
| `status [ref]` | One-line summary + severity breakdown for the latest run (or any ref) |
| `history list` | Newest-first table of past runs |
| `history show <ref>` | Findings for one past run |
| `history prune --before <duration\|date>` | Remove old runs (`--dry-run` available) |
| `diff [<from>] [<to>]` | new / fixed / persistent across two runs (defaults to `latest~1..latest`) |
| `suppress list / add <fp> / remove <fp>` | Manage `.shipshapesec/baseline.json` |
| `config show / get / set / path` | Inspect & edit `~/.shipshapesec.json` |
| `version` | Print version + commit + build date |
| `completion <shell>` | Generate bash/zsh/fish/PowerShell completions |

Refs accept `latest`, `latest~N` (Nth-most-recent), or a short-ID
prefix (`fc6a`).

## Output formats

Every output-producing subcommand accepts `--format`:

| Format | Use case |
|---|---|
| `json` (alias `markdown` → `md`) | The canonical envelope; matches the audit-deliverable schema |
| `jsonl` (alias `ndjson`) | One finding per line; pipe into `jq`, log shippers, etc. |
| `sarif` | SARIF 2.1.0; uploads to GitHub Code Scanning, GitLab, SonarQube, etc. |
| `text` (alias `table`) | Coloured terminal table with severity tints |
| `markdown` | The audit-deliverable Markdown report |

Example one-liners:

```bash
# Stable fingerprints as a flat list for grep / awk:
./shipshapesec history show latest --format jsonl | jq -r '.fingerprint'

# Upload SARIF to GitHub Code Scanning:
./shipshapesec history show latest --format sarif > shipshapesec.sarif
gh api -X POST repos/$OWNER/$REPO/code-scanning/sarifs \
       --field "sarif=@<(gzip < shipshapesec.sarif | base64)" ...

# Fail CI on any new high+ finding vs main:
./shipshapesec diff main-baseline latest --quiet
```

## Build

```bash
make build              # ./shipshapesec
make test               # go test ./...
make vet                # go vet ./...
make lint               # golangci-lint run
make release-snapshot   # cross-platform archives in ./dist/ (needs goreleaser)
```

Cross-platform binaries (darwin / linux / windows × amd64 / arm64)
configured in `.goreleaser.yaml`. Snapshot builds work locally with
`goreleaser release --snapshot --clean`.

## Documentation

| File | What it covers |
|---|---|
| [USER_GUIDE.md](USER_GUIDE.md) | Full operator's guide: subcommands, TUI key map, output schemas, per-probe behaviour, history workflow, suppression workflow, troubleshooting, extension. |
| [AUDIT.md](AUDIT.md) | The audit deliverable against Ship — metrics table, fixes, evidence. |

## Repo layout

```
cmd/shipshapesec/                 cobra entry points (one file per subcommand)
internal/config/                  CLI flag parsing + dotfile persistence
internal/finding/                 Finding type, validation, stable Fingerprint
internal/severity/                Levels, max, exit-code mapping
internal/httpclient/              HTTP client w/ cookie jar + Doer test seam
internal/probes/                  Probe interface + 5 probe subpackages
  auth/  deps/  input/  static/  ws/
internal/report/                  Disk writers for findings.{json,md}
internal/format/                  Multi-format output (json/jsonl/sarif/text/markdown)
internal/historystore/            Per-run record persistence (.shipshapesec/history/)
internal/diff/                    Pure new/fixed/persistent diff engine
internal/suppress/                Baseline (.shipshapesec/baseline.json)
internal/runner/                  Headless orchestration: bootstrap + parallel fan-out
internal/tui/                     Bubble Tea picker → dashboard → browser
.goreleaser.yaml                  Cross-platform release matrix
Makefile                          build / test / vet / lint / release-snapshot
baseline/  post-fix/  fixes/      historical audit artifacts (frozen)
```

## Stack

Go 1.25+ ·
[cobra](https://github.com/spf13/cobra) for the CLI ·
[bubbletea](https://github.com/charmbracelet/bubbletea) +
[bubbles](https://github.com/charmbracelet/bubbles) +
[lipgloss](https://github.com/charmbracelet/lipgloss) for the TUI ·
[coder/websocket](https://github.com/coder/websocket) for the WS probe ·
[atotto/clipboard](https://github.com/atotto/clipboard) for copy-curl.
