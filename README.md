# shipshapesec

Active security probe TUI for the Ship application. Probes five attack
surfaces — authentication & session, WebSocket, input sanitization,
dependency vulnerabilities, and static review (CORS / CSP / secrets /
rate limiting / error verbosity) — against a running target and emits
a structured JSON + Markdown findings report.

## TL;DR

```bash
./run.sh --target http://localhost:3000 \
         --ws ws://localhost:3000 \
         --ship-dir /path/to/ship
```

First run installs `nbb`, `ws`, and `neo-blessed` into `node_modules/`,
then launches the TUI dashboard. Quit with `q`. Reports land in
`./reports/findings.{json,md}`.

For CI / scripted use, add `--headless`. Exit code reflects the worst
severity found (0 = clean → 4 = critical present).

## Documentation

| File                 | What it covers                                                                  |
| -------------------- | ------------------------------------------------------------------------------- |
| [USER_GUIDE.md](USER_GUIDE.md)   | Full operator's guide: CLI reference, output schema, per-probe behaviour, safety considerations, troubleshooting, extension. |
| [AUDIT.md](AUDIT.md) | The current audit deliverable against Ship — metrics table, fixes, evidence.   |

## Repo layout

```
src/shipshape/         engine + probes + tui + report
test/shipshape/        vitest-style cljs.test suites; npm test runs all
scripts/test-all.sh    test runner used by npm test
run.sh                 single-command wrapper (npm install + nbb dispatch)
baseline/              snapshot of the probe run before the audit fixes
post-fix/              snapshot of the probe run after the audit fixes
fixes/fix-01/          Verbose-error vuln: before/after, diff, regression test
fixes/fix-02/          express-rate-limit CVE: before/after, diff
```

See [USER_GUIDE.md](USER_GUIDE.md) for everything else.
