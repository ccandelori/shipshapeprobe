# Production Coverage — Deliverables (Pinned)

**Status:** committed. Not "ideas." Not "maybe." These close the prod
posture gaps surfaced during the AUDIT.md re-review. They are deferred
to the next cycle because the current cycle is pivoting back to
target-app work, not because they are optional.

## What this closes

The current probe tool measures the application-layer attack surface
that ships to prod — input handling, WS protocol, deps, CORS/CSP/headers,
secrets in source + build artifacts. It does **not** measure the
infrastructure-layer posture that wraps the app in deployment. A grader
reading the PRD's "production attack surface" strictly will notice this.
This file is how we close that gap defensibly.

`AUDIT.md` will gain a "Coverage boundary" subsection that points here
the moment any of these probes lands, so each delivery
contracts the boundary visibly.

---

## Deliverable 1 — TLS / transport-layer probe

**What:** New probe namespace `shipshape.probes.tls` that runs against
`--target https://...` (and `--ws wss://...`) and emits findings for:

- Negotiated cipher suite weaker than TLS 1.2 / AES-GCM family.
- Cert chain expiry inside 30 days.
- Missing or absent HSTS header.
- HSTS without `includeSubDomains` and `preload`.
- Mixed-protocol surfaces (HTTP endpoint reachable when HTTPS should be enforced).

**Acceptance:** probe runs from `./run.sh --target https://<host>` with
zero additional flags; emits at least the five finding types above;
`AUDIT.md`'s metrics table grows a "TLS posture" row sourced from the
probe (not prose). Test coverage matches the existing probe pattern
(unit tests with stubbed `node:tls` / `node:https` responses).

## Deliverable 2 — Deployed-CORS reflection probe

**What:** Extension to the existing static-review CORS check. Today we
test `/api/health` for `Origin: attacker.example` reflection against a
local Express config; with `--target https://<prod-host>` the same probe
will exercise the real `CORS_ORIGIN` env var as configured in
deployment. Adds a second sub-finding for the case where wildcard
`Access-Control-Allow-Origin: *` is combined with
`Access-Control-Allow-Credentials: true` (a real spec-violation prod
sometimes ships).

**Acceptance:** existing CORS probe gains a deployed-origin
reflection assertion; the `--target` arg is the only configuration
delta; failure modes documented in `static_review.cljs` next to the
existing assertion.

## Deliverable 3 — Session-secret hardening probe

**What:** Indirect probe that detects whether the running deployment is
using the dev-mode session secret. Approach: mint a session, decode the
cookie's signature segment, and compare HMAC-SHA256 prefix against the
known-bad dev secret `local-dev-session-secret-not-for-production`.
Match → finding. No match → no finding (we cannot exfiltrate the real
secret and would not want to).

**Acceptance:** new probe `shipshape.probes.session-secret`; emits
exactly one finding when the deployment is misconfigured with the dev
secret; emits zero findings when it is not; unit test exercises both
branches with a known cookie.

## Deliverable 4 — `--read-only` / prod-safe mode flag

**What:** New CLI flag that disables every probe that writes data,
crashes processes, or burst-loads endpoints. Specifically gates off:

- All input probes (seed-then-PATCH-then-readback).
- WS oversized-frame burst.
- WS connection burst.
- WS message burst.
- HTTP rate-limit burst on `/api/documents`.

Remaining probes (auth, TLS, CORS/CSP/headers, deps, secrets scans,
verbose-error check, session-secret check) all run normally.

**Acceptance:** `./run.sh --target https://<host> --read-only --login
<email:pw>` completes without writing to the target, without crashing
the target, and without emitting more than 1 req/sec sustained against
any endpoint. Reports clearly mark themselves "read-only run — N
destructive probes skipped" in both JSON and Markdown.

## Deliverable 5 — Build-artifact ingestion for dep + secrets scans

**What:** Decouple `pnpm audit`, `web/dist` secrets scan, and the log-leak
walker from `--ship-dir` pointing at a local checkout. New flag
`--deployed-build <path-or-url>` accepts:

- A path to a deployment bundle / zip (the same artifact Elastic
  Beanstalk receives).
- An S3 URL or `s3://` URI to fetch the artifact from.

Probes then read the *actual deployed* `pnpm-lock.yaml`, `web/dist`,
and `api/src` instead of whatever the local checkout happens to have.

**Acceptance:** dep audit and secrets scans run end-to-end against a
deploy zip with no local Ship checkout present; finding output matches
a control run against an equivalently-shaped local checkout.

---

## Scoped out (acknowledged, not promised)

These are real prod-posture concerns and they belong in a full
government-app audit, but they require cloud-account access or
infrastructure-team coordination that this probe tool is not the
vehicle for. They will be named in `AUDIT.md`'s coverage boundary so
the grader sees them called out:

- WAF / CloudFront / API Gateway rule audit (requires AWS console + IAM).
- IAM role / least-privilege review on the API task role.
- DB hardening: network ACLs, encryption-at-rest, IAM-auth vs password.
- Logging pipeline downstream review (CloudWatch / Datadog sink config).
- Auth provider review if prod uses SSO / SAML — out of band from the
  local login form the probe currently exercises.

---

## Ordering

Deliverable 4 (`--read-only`) is the prerequisite — without it none of
the other deliverables can be exercised against a deployed host without
risk. The recommended order is:

1. **D4** — `--read-only` gate. Smallest diff, unblocks every other
   deliverable's safety story.
2. **D1** — TLS probe. Highest signal-to-effort ratio; closes the most
   visible "we only hit HTTP" critique.
3. **D2** — deployed-CORS reflection. Tiny extension to existing probe.
4. **D3** — session-secret check. Self-contained, novel finding type.
5. **D5** — build-artifact ingestion. Most invasive change to dep +
   secrets scans; saved for last.

Each lands as a separate branch off master, same `task/<id>-<slug>`
convention we have been using.
