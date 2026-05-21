# shipshapesec

Security probe TUI for the Ship application. Actively tests a running Ship instance across four attack surfaces — authentication/session handling, WebSocket validation, input sanitization, and dependency vulnerabilities — and produces a structured findings report (JSON + Markdown).

## Requirements

- Node.js >= 18
- A running Ship instance (HTTP + WebSocket)
- The Ship repository checked out locally with `node_modules` installed (for the `npm audit` probe)

## Quick start

```sh
./run.sh --target http://localhost:3000 --ws ws://localhost:3000
```

On first run this installs npm dependencies, then launches the TUI. Pass `--headless` to skip the TUI and stream findings to stdout (also auto-detected when stdout is not a TTY).

Reports are written to `./reports/findings.json` and `./reports/findings.md`.

## Options

```
--target URL     HTTP base URL of the target (default: http://localhost:3000)
--ws URL         WebSocket base URL of the target (default: ws://localhost:3000)
--headless       Skip the TUI; stream findings to stdout
--only LIST      Comma-separated probe categories to run
                 (static-review, auth, websocket, input, deps, rate-limit)
--out DIR        Report output directory (default: ./reports)
--ship-dir PATH  Path to Ship repo for npm audit (default: ../ship)
--login CREDS    Bootstrap login as email:password (overrides seeded creds)
--help, -h       Show this help
```

## Exit codes (headless mode)

| Code | Meaning              |
| ---- | -------------------- |
| 0    | No findings          |
| 1    | Info / Low only      |
| 2    | At most Medium       |
| 3    | At most High         |
| 4    | Critical present     |

## Layout

```
src/shipshape/
├── main.cljs           entry, arg parsing, dispatch
├── config.cljs         CLI parsing, defaults
├── severity.cljs       severity rubric + exit-code mapping
├── finding.cljs        finding shape + validators
├── probes/             one file per attack surface
├── report/             JSON + Markdown renderers
└── tui/                neo-blessed dashboard + browser
```
