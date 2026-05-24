# Contributing to shipshapesec

Thanks for the interest. shipshapesec is a small, focused security probe
for the Ship app — keeping it small is the point, so the bar for new
probes / output formats is "does this catch a real class of bug the
existing surface misses."

## Development environment

- Go 1.25 (see [`go.mod`](go.mod))
- Optional: [`golangci-lint`](https://golangci-lint.run) for the lint
  job that CI runs
- Optional: [`goreleaser`](https://goreleaser.com) for cross-builds
  (see [`.goreleaser.yaml`](.goreleaser.yaml))

```bash
make build            # builds ./shipshapesec
make test             # go test ./...   (unit + integration)
make vet              # go vet ./...
make lint             # golangci-lint run
```

The integration tests at [`test/integration/`](test/integration/) spin
up a mock Ship-like HTTP server and exec the compiled binary as a
subprocess — they're the closest thing to a smoke test we have, so run
them before opening a PR.

## Layout

```
cmd/shipshapesec/     cobra entry points (scan / tui / history / diff / ...)
internal/
  config/             default + dotfile + CLI flag merging
  finding/            Finding struct + fingerprint
  format/             json / jsonl / sarif / text / markdown writers
  historystore/       .shipshapesec/history/ persistence
  httpclient/         shared Doer, jar helpers, concurrency cap
  logging/            slog wrapper
  probes/             auth / deps / input / static / ws probe families
  report/             findings.{json,md} writers
  runner/             headless probe orchestration
  severity/           ordering + exit code mapping
  suppress/           baseline load + apply
  tui/                bubbletea explorer
test/integration/     end-to-end tests against the compiled binary
```

## Adding a probe

1. Pick the right family under `internal/probes/<family>/`.
2. Implement the `probes.Probe` interface — keep the unit of work to
   "one logical attack surface."
3. Emit findings via the helpers in `internal/finding/` so the
   fingerprint stays stable across runs.
4. Add a unit test alongside the probe and an integration assertion
   under `test/integration/` if the probe needs end-to-end coverage.
5. Register the probe in `internal/probes/probes.go`.

## Style

- Match existing files. No new abstractions for hypothetical reuse.
- Errors carry context (`fmt.Errorf("...: %w", err)`); no silent
  swallowing.
- Comments answer *why*, not *what*. The existing code is the model.
- Structured logging via `internal/logging` (not `fmt.Fprintln` to
  stderr).

## Pull requests

- Open against `main`.
- One logical change per PR. Commit messages follow the existing
  short-prefix style (`feat(scan): …`, `fix(auth): …`).
- CI must be green (build, vet, tests, lint).
- If you touch a probe, include a sample finding in the PR description
  (paste the relevant slice of `findings.json`).

## Security reports

Don't open public issues for vulnerabilities in shipshapesec itself.
See [`SECURITY.md`](SECURITY.md) for the disclosure process.
