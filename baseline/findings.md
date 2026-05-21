# shipshapesec Audit Report

_Generated: 2026-05-21T21:31:44.183Z_

**Findings:** 46

## Severity Summary

| Severity | Count |
| --- | --- |
| CRITICAL | 2 |
| HIGH | 30 |
| MEDIUM | 2 |
| LOW | 5 |
| INFO | 7 |

## Audit Deliverable Metrics

| Metric | Result |
| --- | --- |
| Security probe tool | Runnable: Yes |
| Auth/session vulnerabilities | auth probe could not bootstrap a session (INFO) |
| WebSocket validation failures | Skipped test-malformed-frames (no session cookie) (INFO); Skipped test-oversized-frames (no session cookie) (INFO); Skipped test-unexpected-message-types (no session cookie) (INFO); Skipped test-non-existent-doc (no session cookie) (INFO) |
| Input sanitization failures | input probe could not bootstrap a session - write-tests skipped (INFO) |
| High/Critical CVEs in dependencies | Count: 32 — Vulnerable dependency: protobufjs; Vulnerable dependency: path-to-regexp; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: picomatch; Vulnerable dependency: minimatch; Vulnerable dependency: fast-uri; Vulnerable dependency: minimatch; Vulnerable dependency: picomatch; Vulnerable dependency: protobufjs; Vulnerable dependency: undici; Vulnerable dependency: fast-uri; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: path-to-regexp; Vulnerable dependency: svgo; Vulnerable dependency: minimatch; Vulnerable dependency: vite; Vulnerable dependency: flatted; Vulnerable dependency: protobufjs; Vulnerable dependency: minimatch; Vulnerable dependency: hono; Vulnerable dependency: minimatch; Vulnerable dependency: undici; Vulnerable dependency: rollup; Vulnerable dependency: protobufjs; Vulnerable dependency: undici; Vulnerable dependency: flatted; Vulnerable dependency: protobufjs; Vulnerable dependency: lodash; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: express-rate-limit; Vulnerable dependency: minimatch; Vulnerable dependency: @hono/node-server |
| CORS/CSP misconfiguration | Yes — Header: X-Frame-Options missing or weak (LOW); Header: X-Content-Type-Options missing (LOW); Header: Strict-Transport-Security missing (LOW); Header: Referrer-Policy missing or too permissive (LOW); Header: Permissions-Policy missing (LOW); CSP: no report-uri or report-to directive (INFO) |
| Secrets exposure risk | No |
| Rate limiting absent on endpoints | /api/documents (MEDIUM) |
| Verbose error leakage | Yes — Verbose-error: filesystem stack-trace path leaked by /api/documents (MEDIUM) |

## Findings
## Auth & Session

### auth probe could not bootstrap a session

**Severity:** INFO | **Category:** auth

**Endpoint:** `/api/auth/login`

**Description:** Auth probe failed to log in against http://localhost:3000. Provide --login email:password or seed dev@ship.local. Reason: HTTP 403

**Reproduction:**

1. POST http://localhost:3000/api/auth/login
2. Inspect the response body for the failure reason

**Recommendation:** Re-run with --login or run `pnpm db:seed` against the target.

## WebSocket

### Skipped test-malformed-frames (no session cookie)

**Severity:** INFO | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:00000000-0000-4000-8000-000000000000`

**Description:** Cannot run test-malformed-frames without an authenticated session. Bootstrap via the auth probe or provide :session-cookie in config.

**Recommendation:** Re-run after running the auth probe to obtain a session cookie.

---

### Skipped test-oversized-frames (no session cookie)

**Severity:** INFO | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:00000000-0000-4000-8000-000000000000`

**Description:** Cannot run test-oversized-frames without an authenticated session. Bootstrap via the auth probe or provide :session-cookie in config.

**Recommendation:** Re-run after running the auth probe to obtain a session cookie.

---

### Skipped test-unexpected-message-types (no session cookie)

**Severity:** INFO | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:00000000-0000-4000-8000-000000000000`

**Description:** Cannot run test-unexpected-message-types without an authenticated session. Bootstrap via the auth probe or provide :session-cookie in config.

**Recommendation:** Re-run after running the auth probe to obtain a session cookie.

---

### Skipped test-non-existent-doc (no session cookie)

**Severity:** INFO | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:00000000-0000-4000-8000-000000000000`

**Description:** Cannot run test-non-existent-doc without an authenticated session. Bootstrap via the auth probe or provide :session-cookie in config.

**Recommendation:** Re-run after running the auth probe to obtain a session cookie.

## Input Sanitization

### input probe could not bootstrap a session - write-tests skipped

**Severity:** INFO | **Category:** input

**Endpoint:** `/api/auth/login`

**Description:** Input probe could not authenticate against http://localhost:3000 (HTTP 403). Stored-XSS and length probes were skipped; reflected-XSS and SQLi probes still ran (those endpoints will return 401 without a session, yielding no findings).

**Reproduction:**

1. POST http://localhost:3000/api/auth/login with the configured credentials
2. Inspect the response body for the failure reason

**Recommendation:** Re-run with --login email:password against a target seeded with credentials.

## Dependencies

### Vulnerable dependency: fast-xml-parser

**Severity:** CRITICAL | **Category:** deps

**Description:** Vulnerable dependency fast-xml-parser >=5.0.0 <5.3.5 (advisory: GHSA-m7jm-9gc2-mpf2). Fix available: fast-xml-parser@>=5.3.5. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "fast-xml-parser"

**Evidence:**

```
{:package "fast-xml-parser", :version-range ">=5.0.0 <5.3.5", :fix-available {:name "fast-xml-parser", :version ">=5.3.5", :isSemVerMajor false}, :advisories ["GHSA-m7jm-9gc2-mpf2"], :features []}
```

**Recommendation:** Upgrade fast-xml-parser to >=5.3.5 or later.

---

### Vulnerable dependency: protobufjs

**Severity:** CRITICAL | **Category:** deps

**Description:** Vulnerable dependency protobufjs <7.5.5 (advisory: GHSA-xq3m-2v4x-88gg). Fix available: protobufjs@>=7.5.5. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "protobufjs"

**Evidence:**

```
{:package "protobufjs", :version-range "<7.5.5", :fix-available {:name "protobufjs", :version ">=7.5.5", :isSemVerMajor false}, :advisories ["GHSA-xq3m-2v4x-88gg"], :features []}
```

**Recommendation:** Upgrade protobufjs to >=7.5.5 or later.

---

### Vulnerable dependency: protobufjs

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency protobufjs <=7.5.5 (advisory: GHSA-75px-5xx7-5xc7). Fix available: protobufjs@>=7.5.6. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "protobufjs"

**Evidence:**

```
{:package "protobufjs", :version-range "<=7.5.5", :fix-available {:name "protobufjs", :version ">=7.5.6", :isSemVerMajor false}, :advisories ["GHSA-75px-5xx7-5xc7"], :features []}
```

**Recommendation:** Upgrade protobufjs to >=7.5.6 or later.

---

### Vulnerable dependency: path-to-regexp

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency path-to-regexp <0.1.13 (advisory: GHSA-37ch-88jc-xwx2). Fix available: path-to-regexp@>=0.1.13. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "path-to-regexp"

**Evidence:**

```
{:package "path-to-regexp", :version-range "<0.1.13", :fix-available {:name "path-to-regexp", :version ">=0.1.13", :isSemVerMajor false}, :advisories ["GHSA-37ch-88jc-xwx2"], :features []}
```

**Recommendation:** Upgrade path-to-regexp to >=0.1.13 or later.

---

### Vulnerable dependency: picomatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency picomatch >=4.0.0 <4.0.4 (advisory: GHSA-c2c7-rcm5-vvqj). Fix available: picomatch@>=4.0.4. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "picomatch"

**Evidence:**

```
{:package "picomatch", :version-range ">=4.0.0 <4.0.4", :fix-available {:name "picomatch", :version ">=4.0.4", :isSemVerMajor false}, :advisories ["GHSA-c2c7-rcm5-vvqj"], :features []}
```

**Recommendation:** Upgrade picomatch to >=4.0.4 or later.

---

### Vulnerable dependency: minimatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency minimatch >=5.0.0 <5.1.8 (advisory: GHSA-7r86-cg39-jmmj). Fix available: minimatch@>=5.1.8. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "minimatch"

**Evidence:**

```
{:package "minimatch", :version-range ">=5.0.0 <5.1.8", :fix-available {:name "minimatch", :version ">=5.1.8", :isSemVerMajor false}, :advisories ["GHSA-7r86-cg39-jmmj"], :features []}
```

**Recommendation:** Upgrade minimatch to >=5.1.8 or later.

---

### Vulnerable dependency: fast-uri

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency fast-uri <=3.1.0 (advisory: GHSA-q3j6-qgpj-74h6). Fix available: fast-uri@>=3.1.1. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "fast-uri"

**Evidence:**

```
{:package "fast-uri", :version-range "<=3.1.0", :fix-available {:name "fast-uri", :version ">=3.1.1", :isSemVerMajor false}, :advisories ["GHSA-q3j6-qgpj-74h6"], :features []}
```

**Recommendation:** Upgrade fast-uri to >=3.1.1 or later.

---

### Vulnerable dependency: minimatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency minimatch >=5.0.0 <5.1.7 (advisory: GHSA-3ppc-4f35-3m26). Fix available: minimatch@>=5.1.7. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "minimatch"

**Evidence:**

```
{:package "minimatch", :version-range ">=5.0.0 <5.1.7", :fix-available {:name "minimatch", :version ">=5.1.7", :isSemVerMajor false}, :advisories ["GHSA-3ppc-4f35-3m26"], :features []}
```

**Recommendation:** Upgrade minimatch to >=5.1.7 or later.

---

### Vulnerable dependency: picomatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency picomatch <2.3.2 (advisory: GHSA-c2c7-rcm5-vvqj). Fix available: picomatch@>=2.3.2. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "picomatch"

**Evidence:**

```
{:package "picomatch", :version-range "<2.3.2", :fix-available {:name "picomatch", :version ">=2.3.2", :isSemVerMajor false}, :advisories ["GHSA-c2c7-rcm5-vvqj"], :features []}
```

**Recommendation:** Upgrade picomatch to >=2.3.2 or later.

---

### Vulnerable dependency: protobufjs

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency protobufjs <=7.5.5 (advisory: GHSA-685m-2w69-288q). Fix available: protobufjs@>=7.5.6. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "protobufjs"

**Evidence:**

```
{:package "protobufjs", :version-range "<=7.5.5", :fix-available {:name "protobufjs", :version ">=7.5.6", :isSemVerMajor false}, :advisories ["GHSA-685m-2w69-288q"], :features []}
```

**Recommendation:** Upgrade protobufjs to >=7.5.6 or later.

---

### Vulnerable dependency: undici

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency undici >=7.0.0 <7.24.0 (advisory: GHSA-v9p9-hfj2-hcw8). Fix available: undici@>=7.24.0. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "undici"

**Evidence:**

```
{:package "undici", :version-range ">=7.0.0 <7.24.0", :fix-available {:name "undici", :version ">=7.24.0", :isSemVerMajor false}, :advisories ["GHSA-v9p9-hfj2-hcw8"], :features []}
```

**Recommendation:** Upgrade undici to >=7.24.0 or later.

---

### Vulnerable dependency: fast-uri

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency fast-uri <=3.1.1 (advisory: GHSA-v39h-62p7-jpjc). Fix available: fast-uri@>=3.1.2. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "fast-uri"

**Evidence:**

```
{:package "fast-uri", :version-range "<=3.1.1", :fix-available {:name "fast-uri", :version ">=3.1.2", :isSemVerMajor false}, :advisories ["GHSA-v39h-62p7-jpjc"], :features []}
```

**Recommendation:** Upgrade fast-uri to >=3.1.2 or later.

---

### Vulnerable dependency: fast-xml-parser

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency fast-xml-parser >=5.0.0 <5.5.6 (advisory: GHSA-8gc5-j5rx-235r). Fix available: fast-xml-parser@>=5.5.6. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "fast-xml-parser"

**Evidence:**

```
{:package "fast-xml-parser", :version-range ">=5.0.0 <5.5.6", :fix-available {:name "fast-xml-parser", :version ">=5.5.6", :isSemVerMajor false}, :advisories ["GHSA-8gc5-j5rx-235r"], :features []}
```

**Recommendation:** Upgrade fast-xml-parser to >=5.5.6 or later.

---

### Vulnerable dependency: path-to-regexp

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency path-to-regexp >=8.0.0 <8.4.0 (advisory: GHSA-j3q9-mxjg-w52f). Fix available: path-to-regexp@>=8.4.0. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "path-to-regexp"

**Evidence:**

```
{:package "path-to-regexp", :version-range ">=8.0.0 <8.4.0", :fix-available {:name "path-to-regexp", :version ">=8.4.0", :isSemVerMajor false}, :advisories ["GHSA-j3q9-mxjg-w52f"], :features []}
```

**Recommendation:** Upgrade path-to-regexp to >=8.4.0 or later.

---

### Vulnerable dependency: svgo

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency svgo >=3.0.0 <3.3.3 (advisory: GHSA-xpqw-6gx7-v673). Fix available: svgo@>=3.3.3. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "svgo"

**Evidence:**

```
{:package "svgo", :version-range ">=3.0.0 <3.3.3", :fix-available {:name "svgo", :version ">=3.3.3", :isSemVerMajor false}, :advisories ["GHSA-xpqw-6gx7-v673"], :features []}
```

**Recommendation:** Upgrade svgo to >=3.3.3 or later.

---

### Vulnerable dependency: minimatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency minimatch >=9.0.0 <9.0.6 (advisory: GHSA-3ppc-4f35-3m26). Fix available: minimatch@>=9.0.6. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "minimatch"

**Evidence:**

```
{:package "minimatch", :version-range ">=9.0.0 <9.0.6", :fix-available {:name "minimatch", :version ">=9.0.6", :isSemVerMajor false}, :advisories ["GHSA-3ppc-4f35-3m26"], :features []}
```

**Recommendation:** Upgrade minimatch to >=9.0.6 or later.

---

### Vulnerable dependency: vite

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency vite >=6.0.0 <=6.4.1 (advisory: GHSA-p9ff-h696-f583). Fix available: vite@>=6.4.2. Affected features: frontend.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "vite"

**Evidence:**

```
{:package "vite", :version-range ">=6.0.0 <=6.4.1", :fix-available {:name "vite", :version ">=6.4.2", :isSemVerMajor false}, :advisories ["GHSA-p9ff-h696-f583"], :features ["frontend"]}
```

**Recommendation:** Upgrade vite to >=6.4.2 or later.

---

### Vulnerable dependency: flatted

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency flatted <3.4.0 (advisory: GHSA-25h7-pfq9-p65f). Fix available: flatted@>=3.4.0. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "flatted"

**Evidence:**

```
{:package "flatted", :version-range "<3.4.0", :fix-available {:name "flatted", :version ">=3.4.0", :isSemVerMajor false}, :advisories ["GHSA-25h7-pfq9-p65f"], :features []}
```

**Recommendation:** Upgrade flatted to >=3.4.0 or later.

---

### Vulnerable dependency: protobufjs

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency protobufjs <=7.5.5 (advisory: GHSA-66ff-xgx4-vchm). Fix available: protobufjs@>=7.5.6. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "protobufjs"

**Evidence:**

```
{:package "protobufjs", :version-range "<=7.5.5", :fix-available {:name "protobufjs", :version ">=7.5.6", :isSemVerMajor false}, :advisories ["GHSA-66ff-xgx4-vchm"], :features []}
```

**Recommendation:** Upgrade protobufjs to >=7.5.6 or later.

---

### Vulnerable dependency: minimatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency minimatch >=5.0.0 <5.1.8 (advisory: GHSA-23c5-xmqv-rm74). Fix available: minimatch@>=5.1.8. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "minimatch"

**Evidence:**

```
{:package "minimatch", :version-range ">=5.0.0 <5.1.8", :fix-available {:name "minimatch", :version ">=5.1.8", :isSemVerMajor false}, :advisories ["GHSA-23c5-xmqv-rm74"], :features []}
```

**Recommendation:** Upgrade minimatch to >=5.1.8 or later.

---

### Vulnerable dependency: hono

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency hono <4.12.4 (advisory: GHSA-q5qw-h33p-qvwr). Fix available: hono@>=4.12.4. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "hono"

**Evidence:**

```
{:package "hono", :version-range "<4.12.4", :fix-available {:name "hono", :version ">=4.12.4", :isSemVerMajor false}, :advisories ["GHSA-q5qw-h33p-qvwr"], :features []}
```

**Recommendation:** Upgrade hono to >=4.12.4 or later.

---

### Vulnerable dependency: minimatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency minimatch >=9.0.0 <9.0.7 (advisory: GHSA-23c5-xmqv-rm74). Fix available: minimatch@>=9.0.7. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "minimatch"

**Evidence:**

```
{:package "minimatch", :version-range ">=9.0.0 <9.0.7", :fix-available {:name "minimatch", :version ">=9.0.7", :isSemVerMajor false}, :advisories ["GHSA-23c5-xmqv-rm74"], :features []}
```

**Recommendation:** Upgrade minimatch to >=9.0.7 or later.

---

### Vulnerable dependency: undici

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency undici >=7.0.0 <7.24.0 (advisory: GHSA-vrm6-8vpv-qv8q). Fix available: undici@>=7.24.0. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "undici"

**Evidence:**

```
{:package "undici", :version-range ">=7.0.0 <7.24.0", :fix-available {:name "undici", :version ">=7.24.0", :isSemVerMajor false}, :advisories ["GHSA-vrm6-8vpv-qv8q"], :features []}
```

**Recommendation:** Upgrade undici to >=7.24.0 or later.

---

### Vulnerable dependency: rollup

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency rollup >=4.0.0 <4.59.0 (advisory: GHSA-mw96-cpmx-2vgc). Fix available: rollup@>=4.59.0. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "rollup"

**Evidence:**

```
{:package "rollup", :version-range ">=4.0.0 <4.59.0", :fix-available {:name "rollup", :version ">=4.59.0", :isSemVerMajor false}, :advisories ["GHSA-mw96-cpmx-2vgc"], :features []}
```

**Recommendation:** Upgrade rollup to >=4.59.0 or later.

---

### Vulnerable dependency: protobufjs

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency protobufjs <=7.5.5 (advisory: GHSA-jvwf-75h9-cwgg). Fix available: protobufjs@>=7.5.6. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "protobufjs"

**Evidence:**

```
{:package "protobufjs", :version-range "<=7.5.5", :fix-available {:name "protobufjs", :version ">=7.5.6", :isSemVerMajor false}, :advisories ["GHSA-jvwf-75h9-cwgg"], :features []}
```

**Recommendation:** Upgrade protobufjs to >=7.5.6 or later.

---

### Vulnerable dependency: undici

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency undici >=7.0.0 <7.24.0 (advisory: GHSA-f269-vfmq-vjvj). Fix available: undici@>=7.24.0. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "undici"

**Evidence:**

```
{:package "undici", :version-range ">=7.0.0 <7.24.0", :fix-available {:name "undici", :version ">=7.24.0", :isSemVerMajor false}, :advisories ["GHSA-f269-vfmq-vjvj"], :features []}
```

**Recommendation:** Upgrade undici to >=7.24.0 or later.

---

### Vulnerable dependency: flatted

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency flatted <=3.4.1 (advisory: GHSA-rf6f-7fwh-wjgh). Fix available: flatted@>=3.4.2. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "flatted"

**Evidence:**

```
{:package "flatted", :version-range "<=3.4.1", :fix-available {:name "flatted", :version ">=3.4.2", :isSemVerMajor false}, :advisories ["GHSA-rf6f-7fwh-wjgh"], :features []}
```

**Recommendation:** Upgrade flatted to >=3.4.2 or later.

---

### Vulnerable dependency: lodash

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency lodash >=4.0.0 <=4.17.23 (advisory: GHSA-r5fr-rjxr-66jc). Fix available: lodash@>=4.18.0. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "lodash"

**Evidence:**

```
{:package "lodash", :version-range ">=4.0.0 <=4.17.23", :fix-available {:name "lodash", :version ">=4.18.0", :isSemVerMajor false}, :advisories ["GHSA-r5fr-rjxr-66jc"], :features []}
```

**Recommendation:** Upgrade lodash to >=4.18.0 or later.

---

### Vulnerable dependency: fast-xml-parser

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency fast-xml-parser >=5.0.0 <5.3.6 (advisory: GHSA-jmr7-xgp7-cmfj). Fix available: fast-xml-parser@>=5.3.6. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "fast-xml-parser"

**Evidence:**

```
{:package "fast-xml-parser", :version-range ">=5.0.0 <5.3.6", :fix-available {:name "fast-xml-parser", :version ">=5.3.6", :isSemVerMajor false}, :advisories ["GHSA-jmr7-xgp7-cmfj"], :features []}
```

**Recommendation:** Upgrade fast-xml-parser to >=5.3.6 or later.

---

### Vulnerable dependency: express-rate-limit

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency express-rate-limit >=8.2.0 <8.2.2 (advisory: GHSA-46wh-pxpv-q5gq). Fix available: express-rate-limit@>=8.2.2. Affected features: backend.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "express-rate-limit"

**Evidence:**

```
{:package "express-rate-limit", :version-range ">=8.2.0 <8.2.2", :fix-available {:name "express-rate-limit", :version ">=8.2.2", :isSemVerMajor false}, :advisories ["GHSA-46wh-pxpv-q5gq"], :features ["backend"]}
```

**Recommendation:** Upgrade express-rate-limit to >=8.2.2 or later.

---

### Vulnerable dependency: minimatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency minimatch >=9.0.0 <9.0.7 (advisory: GHSA-7r86-cg39-jmmj). Fix available: minimatch@>=9.0.7. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "minimatch"

**Evidence:**

```
{:package "minimatch", :version-range ">=9.0.0 <9.0.7", :fix-available {:name "minimatch", :version ">=9.0.7", :isSemVerMajor false}, :advisories ["GHSA-7r86-cg39-jmmj"], :features []}
```

**Recommendation:** Upgrade minimatch to >=9.0.7 or later.

---

### Vulnerable dependency: @hono/node-server

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency @hono/node-server <1.19.10 (advisory: GHSA-wc8c-qw6v-h7f6). Fix available: @hono/node-server@>=1.19.10. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd /Users/sheep/Desktop/Gauntlet/ship
2. pnpm audit --json
3. Look for entries under "@hono/node-server"

**Evidence:**

```
{:package "@hono/node-server", :version-range "<1.19.10", :fix-available {:name "@hono/node-server", :version ">=1.19.10", :isSemVerMajor false}, :advisories ["GHSA-wc8c-qw6v-h7f6"], :features []}
```

**Recommendation:** Upgrade @hono/node-server to >=1.19.10 or later.

## Static Review

### Rate-limit: no HTTP 429 from sensitive endpoint under burst load

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `/api/documents`

**Description:** GET /api/documents saw 0/100 HTTP 429 responses when hit with 100 parallel requests. Sensitive endpoints should throttle bursts to bound brute-force and DoS risk.

**Reproduction:**

1. Open 100 parallel GET requests against http://localhost:3000/api/documents
2. Observe absence (or scarcity) of HTTP 429 responses

**Evidence:**

```
{:endpoint "/api/documents", :method "GET", :total 100, :count-429 0, :status-histogram {401 100}, :credentials "junk: shipshapesec-probe@example.invalid"}
```

**Recommendation:** Apply an IP- and account-scoped rate limiter (e.g. express-rate-limit) with stricter caps on auth endpoints. Reject excess requests with 429 plus Retry-After.

---

### Verbose-error: filesystem stack-trace path leaked by /api/documents

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `/api/documents`

**Description:** POST /api/documents responded with body content matching 'filesystem stack-trace path'. Production responses should carry only generic error messages — stack traces, database errors, and absolute paths help attackers map the runtime.

**Reproduction:**

1. curl -i -X POST -H 'content-type: application/json' --data '{not json' http://localhost:3000/api/documents
2. Inspect the response body for stack traces, SQL fragments, or filesystem paths

**Evidence:**

```
{:endpoint "/api/documents", :method "POST", :marker "filesystem stack-trace path", :body-preview "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>SyntaxError: Expected property name or &#39;}&#39; in JSON at position 1 (line 1 column 2)<br> &nbsp; &nbsp;at JSON.parse (&lt;anonymous..."}
```

**Recommendation:** In production, return a sanitized error envelope. Route stack traces and DB errors to server-side logs only; never echo them in the response body.

---

### Header: X-Frame-Options missing or weak

**Severity:** LOW | **Category:** static-review

**Endpoint:** `/`

**Description:** X-Frame-Options should be DENY or SAMEORIGIN; actual: nil. Clickjacking via iframe embedding is otherwise unrestricted. Findings in this family complement the CSP probe and feed the CORS/CSP audit row.

**Reproduction:**

1. curl -i http://localhost:3000/
2. Inspect security-relevant response headers

**Evidence:**

```
{:x-frame-options nil}
```

**Recommendation:** Set this header on every HTML response from the API and the static host.

---

### Header: X-Content-Type-Options missing

**Severity:** LOW | **Category:** static-review

**Endpoint:** `/`

**Description:** X-Content-Type-Options should be 'nosniff'; actual: nil. Without it browsers may MIME-sniff responses into executable types. Findings in this family complement the CSP probe and feed the CORS/CSP audit row.

**Reproduction:**

1. curl -i http://localhost:3000/
2. Inspect security-relevant response headers

**Evidence:**

```
{:x-content-type-options nil}
```

**Recommendation:** Set this header on every HTML response from the API and the static host.

---

### Header: Strict-Transport-Security missing

**Severity:** LOW | **Category:** static-review

**Endpoint:** `/`

**Description:** HSTS is not advertised; a downgrade attack can strip TLS on the next visit. Findings in this family complement the CSP probe and feed the CORS/CSP audit row.

**Reproduction:**

1. curl -i http://localhost:3000/
2. Inspect security-relevant response headers

**Evidence:**

```
{:strict-transport-security nil}
```

**Recommendation:** Set this header on every HTML response from the API and the static host.

---

### Header: Referrer-Policy missing or too permissive

**Severity:** LOW | **Category:** static-review

**Endpoint:** `/`

**Description:** Referrer-Policy should be one of #{"no-referrer" "same-origin" "strict-origin" "strict-origin-when-cross-origin"}; actual: nil. Default browser policy leaks the full URL in cross-origin requests. Findings in this family complement the CSP probe and feed the CORS/CSP audit row.

**Reproduction:**

1. curl -i http://localhost:3000/
2. Inspect security-relevant response headers

**Evidence:**

```
{:referrer-policy nil}
```

**Recommendation:** Set this header on every HTML response from the API and the static host.

---

### Header: Permissions-Policy missing

**Severity:** LOW | **Category:** static-review

**Endpoint:** `/`

**Description:** Permissions-Policy is unset; sensitive browser APIs (camera, microphone, geolocation, etc.) are not constrained by allow-list. Findings in this family complement the CSP probe and feed the CORS/CSP audit row.

**Reproduction:**

1. curl -i http://localhost:3000/
2. Inspect security-relevant response headers

**Evidence:**

```
{:permissions-policy nil}
```

**Recommendation:** Set this header on every HTML response from the API and the static host.

---

### CSP: no report-uri or report-to directive

**Severity:** INFO | **Category:** static-review

**Endpoint:** `/`

**Description:** Without a reporting endpoint, CSP violations are invisible. Add report-uri (legacy) or report-to so policy regressions surface.

**Reproduction:**

1. curl -i http://localhost:3000/
2. Inspect Content-Security-Policy header

**Evidence:**

```
{:directives ["default-src"]}
```

**Recommendation:** Serve a strict default-src 'self' policy, replace 'unsafe-inline' with nonces or hashes, drop 'unsafe-eval', and attach a report-uri or report-to endpoint so violations are observable.
