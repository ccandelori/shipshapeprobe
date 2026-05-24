# shipshapesec CI templates

Drop-in CI configs that run `shipshapesec scan` against a deployed
environment on every PR/MR and gate merges on **new** findings only.

## Files

- [`github-action.yml`](github-action.yml) — GitHub Actions workflow.
  Uploads SARIF to Code Scanning (requires GHAS on private repos).
- [`gitlab-ci.yml`](gitlab-ci.yml) — GitLab pipeline. Surfaces findings
  in the MR widget via the SAST report (requires Ultimate).

## The diff-as-gate pattern

Every fingerprint in `.shipshapesec/baseline.json` is suppressed at scan
time. The exit code reflects the **worst non-suppressed severity**:

| Exit | Meaning              |
|------|----------------------|
| 0    | clean                |
| 1    | info / low           |
| 2    | medium               |
| 3    | high                 |
| 4    | critical             |

CI fails when the exit code crosses your accepted floor. Humans curate
the baseline; CI flags drift.

## Bootstrapping the baseline

```bash
# 1. First scan — records every current finding.
shipshapesec scan --target https://staging.example.com --headless

# 2. Inspect findings.json under .shipshapesec/history/, decide which
#    to silence (everything you accept as known), then bulk-add:
shipshapesec history show latest --format json \
  | jq -r '.findings[].fingerprint' \
  | xargs -n1 shipshapesec suppress add

# 3. Commit the baseline so CI inherits it.
git add .shipshapesec/baseline.json
git commit -m "ci: seed shipshapesec baseline"
```

From then on, only **new** fingerprints can fail the pipeline. To
re-surface a previously-suppressed finding:

```bash
shipshapesec suppress remove <fingerprint>
git commit -am "shipshapesec: un-suppress <fingerprint>"
```

## Diffing two scans locally

For ad-hoc comparison outside CI:

```bash
shipshapesec scan --target https://staging.example.com --headless
# ... fixes land ...
shipshapesec scan --target https://staging.example.com --headless
shipshapesec diff   # last two records, new vs. resolved vs. unchanged
```
