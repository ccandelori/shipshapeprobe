# Security Policy

## Scope

shipshapesec is an offensive security probe — it intentionally sends
malformed input, scrapes responses, and reports issues in the **target**
(the Ship app). This policy covers vulnerabilities in **shipshapesec
itself**, not findings it produces against your environment.

If you've found a real vulnerability in your Ship deployment that
shipshapesec surfaced, that's a finding for your team — not a report
for us.

## What counts

In-scope for this policy:

- A probe that can be tricked into corrupting state on the *target*
  beyond what's documented (probes are read-mostly; any write side
  effect that isn't documented in the probe's own comments is a bug).
- A way for a malicious target to compromise the host running
  shipshapesec (RCE via response parsing, file write outside `--out`,
  credential exfiltration, etc.).
- Anything that causes shipshapesec to silently drop findings.
- Secrets / credentials being persisted to `.shipshapesec/history/` or
  emitted to logs / stdout / SARIF.

Out of scope:

- Findings the tool reports against your Ship deployment — those are
  for your team to triage.
- Probes that are slow or noisy against tiny targets (use
  `--max-concurrent`).
- Issues in dependencies (file those upstream; we'll bump when patched).

## Reporting

Email the maintainer privately rather than opening a public issue:

- **Cameron Candelori** — cameron.candelori@challenger.gauntletai.com

Include:

- A short description of the issue and its impact
- A minimal reproduction (the smallest invocation that triggers it)
- The shipshapesec version (`shipshapesec version`) and Go version
- Whether you'd like credit in the changelog

We'll acknowledge within a week, agree on a disclosure timeline, and
ship a fix. Coordinated disclosure is preferred; aggressive timelines
are fine when the bug is actively exploitable.

## Supported versions

Pre-1.0 — only the latest release is supported. After 1.0, the latest
minor version receives security fixes.
