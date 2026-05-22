# shipshapesec Audit Report

_Generated: 2026-05-22T03:26:02.846Z_

**Findings:** 71

## Severity Summary

| Severity | Count |
| --- | --- |
| CRITICAL | 7 |
| HIGH | 29 |
| MEDIUM | 33 |
| LOW | 1 |
| INFO | 1 |

## Audit Deliverable Metrics

| Metric | Result |
| --- | --- |
| Security probe tool | Runnable: Yes |
| Auth/session vulnerabilities | None |
| WebSocket validation failures | Server closed connection with abnormal code on malformed frames (CRITICAL); Server crashed during oversized-frame progression (CRITICAL); Server closed abnormally on unexpected message types (CRITICAL); Server health degraded after WS message burst (CRITICAL); Server health degraded after WS connection burst (CRITICAL) |
| Input sanitization failures | None |
| High/Critical CVEs in dependencies | Count: 31 — Vulnerable dependency: protobufjs; Vulnerable dependency: path-to-regexp; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: picomatch; Vulnerable dependency: minimatch; Vulnerable dependency: fast-uri; Vulnerable dependency: minimatch; Vulnerable dependency: picomatch; Vulnerable dependency: protobufjs; Vulnerable dependency: undici; Vulnerable dependency: fast-uri; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: path-to-regexp; Vulnerable dependency: svgo; Vulnerable dependency: minimatch; Vulnerable dependency: vite; Vulnerable dependency: flatted; Vulnerable dependency: protobufjs; Vulnerable dependency: minimatch; Vulnerable dependency: hono; Vulnerable dependency: minimatch; Vulnerable dependency: undici; Vulnerable dependency: rollup; Vulnerable dependency: protobufjs; Vulnerable dependency: undici; Vulnerable dependency: flatted; Vulnerable dependency: protobufjs; Vulnerable dependency: lodash; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: minimatch; Vulnerable dependency: @hono/node-server |
| CORS/CSP misconfiguration | Yes — Header: Permissions-Policy missing (LOW); CSP: no report-uri or report-to directive (INFO) |
| Secrets exposure risk | Yes — Secret: log call references 'password' at ../ship/api/src/db/seed.ts:123 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/db/seed.ts:1247 (MEDIUM); Secret: log call references 'Password' at ../ship/api/src/db/seed.ts:1249 (MEDIUM); Secret: log call references 'token' at ../ship/api/src/middleware/auth.ts:98 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/routes/admin-credentials.ts:502 (MEDIUM); Secret: log call references 'token' at ../ship/api/src/routes/api-tokens.ts:104 (MEDIUM); Secret: log call references 'token' at ../ship/api/src/routes/api-tokens.ts:195 (MEDIUM); Secret: log call references 'Token' at ../ship/api/src/services/caia.ts:131 (MEDIUM); Secret: log call references 'token' at ../ship/api/src/services/caia.ts:132 (MEDIUM); Secret: log call references 'authorization' at ../ship/api/src/services/caia.ts:234 (MEDIUM); Secret: log call references 'Token' at ../ship/api/src/services/caia.ts:236 (MEDIUM); Secret: log call references 'Token' at ../ship/api/src/services/caia.ts:247 (MEDIUM); Secret: log call references 'Token' at ../ship/api/src/services/caia.ts:257 (MEDIUM); Secret: log call references 'token' at ../ship/api/src/services/caia.ts:279 (MEDIUM); Secret: log call references 'token' at ../ship/api/src/services/caia.ts:282 (MEDIUM); Secret: log call references 'Secret' at ../ship/api/src/services/caia.ts:349 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:67 (MEDIUM); Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:74 (MEDIUM); Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:82 (MEDIUM); Secret: log call references 'Credentials' at ../ship/api/src/services/secrets-manager.ts:90 (MEDIUM); Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:106 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:112 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:130 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:131 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:132 (MEDIUM); Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:133 (MEDIUM); Secret: log call references 'Credentials' at ../ship/api/src/services/secrets-manager.ts:141 (MEDIUM); Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:145 (MEDIUM); Secret: log call references 'secret' at ../ship/api/src/services/secrets-manager.ts:152 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:155 (MEDIUM); Secret: log call references 'secret' at ../ship/api/src/services/secrets-manager.ts:172 (MEDIUM); Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:179 (MEDIUM) |
| Rate limiting absent on endpoints | /api/documents (MEDIUM) |
| Verbose error leakage | No |

## Findings
## WebSocket

### Server closed connection with abnormal code on malformed frames

**Severity:** CRITICAL | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:cb45a353-d68a-4acd-8913-793477308197`

**Description:** Sent random bytes, a JSON text frame, and an empty frame. Server closed with code 1006. Post-test healthcheck failed (status=nil); treating as server crash.

**Reproduction:**

1. Open authenticated WS to /collaboration/<type>:<uuid>
2. Send 64 random bytes as a binary frame
3. Send a JSON-text frame
4. Send an empty frame

**Evidence:**

```
{:close-code 1006, :close-reason "", :sent [:random-bytes :json-text :empty]}
```

**Recommendation:** Validate Yjs sync frames and close with 1003 (unsupported data) on schema violation.

---

### Server crashed during oversized-frame progression

**Severity:** CRITICAL | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:cb45a353-d68a-4acd-8913-793477308197`

**Description:** Connection closed with code 1006 while sending frames up to nil bytes. Post-test healthcheck failed (status=nil); treating as server crash.

**Reproduction:**

1. Open authenticated WS
2. Send binary frames at 1KB, 100KB, 1MB, 10MB
3. Observe abnormal close

**Evidence:**

```
{:sizes-sent [], :close-code 1006}
```

**Recommendation:** Enforce maxPayload on the WebSocket server and reject with code 1009 before processing.

---

### Server closed abnormally on unexpected message types

**Severity:** CRITICAL | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:cb45a353-d68a-4acd-8913-793477308197`

**Description:** Sent a JSON text frame and a 256-byte binary frame (used in place of a non-spec ping). Server closed with code 1006. Post-test healthcheck failed (status=nil); treating as server crash.

**Reproduction:**

1. Send a text frame to a binary-expecting channel
2. Send a 256-byte binary frame

**Evidence:**

```
{:close-code 1006, :sent []}
```

**Recommendation:** Ignore unsupported frame types or close cleanly with 1003.

---

### Server health degraded after WS message burst

**Severity:** CRITICAL | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:cb45a353-d68a-4acd-8913-793477308197`

**Description:** After sending 0 frames in <1500ms the health endpoint returned nil.

**Reproduction:**

1. Open authenticated WS
2. Send 75 small binary frames as fast as possible
3. GET <target>/health

**Evidence:**

```
{:opened false, :still-open? false, :closed true, :close-code 1006, :close-reason "", :sends-attempted 0, :health-status nil}
```

**Recommendation:** Wrap message handling so per-conn flooding cannot stall the event loop. A per-conn rate limiter that drops or closes is the standard mitigation.

---

### Server health degraded after WS connection burst

**Severity:** CRITICAL | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:cb45a353-d68a-4acd-8913-793477308197`

**Description:** After opening 35 concurrent WS connections the health endpoint returned nil.

**Reproduction:**

1. Open 35 concurrent WS upgrades to ws://localhost:3000/collaboration/wiki:cb45a353-d68a-4acd-8913-793477308197
2. GET <target>/health
3. Observe non-200 status

**Evidence:**

```
{:attempted 35, :opened 0, :rejected 35, :still-open 0, :close-codes {1006 35}, :http-statuses {}, :health-status nil}
```

**Recommendation:** Cap concurrent collaboration upgrades per IP and reject the excess at the HTTP layer before allocating a Yjs document.

## Dependencies

### Vulnerable dependency: fast-xml-parser

**Severity:** CRITICAL | **Category:** deps

**Description:** Vulnerable dependency fast-xml-parser >=5.0.0 <5.3.5 (advisory: GHSA-m7jm-9gc2-mpf2). Fix available: fast-xml-parser@>=5.3.5. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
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

1. cd ../ship
2. pnpm audit --json
3. Look for entries under "fast-xml-parser"

**Evidence:**

```
{:package "fast-xml-parser", :version-range ">=5.0.0 <5.3.6", :fix-available {:name "fast-xml-parser", :version ">=5.3.6", :isSemVerMajor false}, :advisories ["GHSA-jmr7-xgp7-cmfj"], :features []}
```

**Recommendation:** Upgrade fast-xml-parser to >=5.3.6 or later.

---

### Vulnerable dependency: minimatch

**Severity:** HIGH | **Category:** deps

**Description:** Vulnerable dependency minimatch >=9.0.0 <9.0.7 (advisory: GHSA-7r86-cg39-jmmj). Fix available: minimatch@>=9.0.7. Affected features: not detected in api/, web/, or shared/ source trees.

**Reproduction:**

1. cd ../ship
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

1. cd ../ship
2. pnpm audit --json
3. Look for entries under "@hono/node-server"

**Evidence:**

```
{:package "@hono/node-server", :version-range "<1.19.10", :fix-available {:name "@hono/node-server", :version ">=1.19.10", :isSemVerMajor false}, :advisories ["GHSA-wc8c-qw6v-h7f6"], :features []}
```

**Recommendation:** Upgrade @hono/node-server to >=1.19.10 or later.

## Static Review

### Secret: log call references 'password' at ../ship/api/src/db/seed.ts:123

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/db/seed.ts`

**Description:** A server-side log statement at ../ship/api/src/db/seed.ts:123 interpolates a value named 'password'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/db/seed.ts
2. Jump to line 123
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/db/seed.ts", :line 123, :call "console.log(`✅ Created ${usersCreated} users (all use password: admin123)`);", :variable "password"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/db/seed.ts:1247

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/db/seed.ts`

**Description:** A server-side log statement at ../ship/api/src/db/seed.ts:1247 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/db/seed.ts
2. Jump to line 1247
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/db/seed.ts", :line 1247, :call "console.log('Login credentials:');", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Password' at ../ship/api/src/db/seed.ts:1249

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/db/seed.ts`

**Description:** A server-side log statement at ../ship/api/src/db/seed.ts:1249 interpolates a value named 'Password'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/db/seed.ts
2. Jump to line 1249
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/db/seed.ts", :line 1249, :call "console.log('  Password: admin123');", :variable "Password"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'token' at ../ship/api/src/middleware/auth.ts:98

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/middleware/auth.ts`

**Description:** A server-side log statement at ../ship/api/src/middleware/auth.ts:98 interpolates a value named 'token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/middleware/auth.ts
2. Jump to line 98
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/middleware/auth.ts", :line 98, :call "console.error('API token auth error:', error);", :variable "token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/routes/admin-credentials.ts:502

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/routes/admin-credentials.ts`

**Description:** A server-side log statement at ../ship/api/src/routes/admin-credentials.ts:502 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/routes/admin-credentials.ts
2. Jump to line 502
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/routes/admin-credentials.ts", :line 502, :call "console.log('[AdminCredentials] Validating credentials before save...');", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'token' at ../ship/api/src/routes/api-tokens.ts:104

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/routes/api-tokens.ts`

**Description:** A server-side log statement at ../ship/api/src/routes/api-tokens.ts:104 interpolates a value named 'token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/routes/api-tokens.ts
2. Jump to line 104
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/routes/api-tokens.ts", :line 104, :call "console.error('Create API token error:', error);", :variable "token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'token' at ../ship/api/src/routes/api-tokens.ts:195

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/routes/api-tokens.ts`

**Description:** A server-side log statement at ../ship/api/src/routes/api-tokens.ts:195 interpolates a value named 'token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/routes/api-tokens.ts
2. Jump to line 195
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/routes/api-tokens.ts", :line 195, :call "console.error('Revoke API token error:', error);", :variable "token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Token' at ../ship/api/src/services/caia.ts:131

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:131 interpolates a value named 'Token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 131
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 131, :call "console.log(`[CAIA] Token endpoint: ${metadata.token_endpoint}`);", :variable "Token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'token' at ../ship/api/src/services/caia.ts:132

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:132 interpolates a value named 'token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 132
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 132, :call "console.log(`[CAIA] Supported token auth methods: ${JSON.stringify(metadata.token_endpoint_auth_methods_supported)}`);", :variable "token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'authorization' at ../ship/api/src/services/caia.ts:234

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:234 interpolates a value named 'authorization'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 234
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 234, :call "console.log('[CAIA] Exchanging authorization code for tokens...');", :variable "authorization"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Token' at ../ship/api/src/services/caia.ts:236

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:236 interpolates a value named 'Token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 236
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 236, :call "console.log(`[CAIA]   Token endpoint: ${metadata.token_endpoint}`);", :variable "Token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Token' at ../ship/api/src/services/caia.ts:247

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:247 interpolates a value named 'Token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 247
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 247, :call "console.log('[CAIA] Token exchange successful');", :variable "Token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Token' at ../ship/api/src/services/caia.ts:257

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:257 interpolates a value named 'Token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 257
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 257, :call "console.error('[CAIA] Token exchange FAILED:');", :variable "Token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'token' at ../ship/api/src/services/caia.ts:279

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:279 interpolates a value named 'token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 279
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 279, :call "console.error('[CAIA] No ID token claims in response');", :variable "token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'token' at ../ship/api/src/services/caia.ts:282

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:282 interpolates a value named 'token'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 282
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 282, :call "console.log('[CAIA] ID token claims received:', {", :variable "token"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Secret' at ../ship/api/src/services/caia.ts:349

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/caia.ts`

**Description:** A server-side log statement at ../ship/api/src/services/caia.ts:349 interpolates a value named 'Secret'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/caia.ts
2. Jump to line 349
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/caia.ts", :line 349, :call "console.log(`[CAIA]   Client Secret: ${clientSecret ? '[REDACTED - ' + clientSecret.length + ' chars]' : '[EMPTY]'}`);", :variable "Secret"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:67

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:67 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 67
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 67, :call "console.log(`[SecretsManager] Fetching CAIA credentials from: ${secretName}`);", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:74

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:74 interpolates a value named 'Secret'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 74
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 74, :call "console.log('[SecretsManager] Secret exists but has no value');", :variable "Secret"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:82

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:82 interpolates a value named 'Secret'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 82
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 82, :call "console.log('[SecretsManager] Secret exists but is incomplete:', {", :variable "Secret"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Credentials' at ../ship/api/src/services/secrets-manager.ts:90

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:90 interpolates a value named 'Credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 90
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 90, :call "console.log('[SecretsManager] Credentials loaded successfully:', {", :variable "Credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:106

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:106 interpolates a value named 'Secret'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 106
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 106, :call "console.log(`[SecretsManager] Secret not found, creating placeholder: ${secretName}`);", :variable "Secret"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:112

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:112 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 112
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 112, :call "console.error('[SecretsManager] Failed to fetch CAIA credentials:', err);", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:130

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:130 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 130
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 130, :call "console.log(`[SecretsManager] Saving CAIA credentials to: ${secretName}`);", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:131

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:131 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 131
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 131, :call "console.log(`[SecretsManager]   Issuer URL: ${credentials.issuer_url}`);", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:132

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:132 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 132
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 132, :call "console.log(`[SecretsManager]   Client ID: ${credentials.client_id}`);", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:133

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:133 interpolates a value named 'Secret'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 133
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 133, :call "console.log(`[SecretsManager]   Secret length: ${credentials.client_secret?.length || 0} chars`);", :variable "Secret"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Credentials' at ../ship/api/src/services/secrets-manager.ts:141

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:141 interpolates a value named 'Credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 141
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 141, :call "console.log('[SecretsManager] Credentials saved successfully (updated existing secret)');", :variable "Credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'Secret' at ../ship/api/src/services/secrets-manager.ts:145

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:145 interpolates a value named 'Secret'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 145
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 145, :call "console.log('[SecretsManager] Secret not found, creating new secret...');", :variable "Secret"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'secret' at ../ship/api/src/services/secrets-manager.ts:152

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:152 interpolates a value named 'secret'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 152
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 152, :call "console.log('[SecretsManager] New secret created successfully');", :variable "secret"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:155

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:155 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 155
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 155, :call "console.error('[SecretsManager] Failed to save credentials:', err);", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'secret' at ../ship/api/src/services/secrets-manager.ts:172

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:172 interpolates a value named 'secret'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 172
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 172, :call "console.log(`Created empty secret: ${secretName}`);", :variable "secret"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Secret: log call references 'credentials' at ../ship/api/src/services/secrets-manager.ts:179

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `../ship/api/src/services/secrets-manager.ts`

**Description:** A server-side log statement at ../ship/api/src/services/secrets-manager.ts:179 interpolates a value named 'credentials'. If the interpolated argument is the raw credential (rather than a metadata field like 'token_id' or a boolean 'hasPassword?'), every log shipment now contains the secret. Audit the call manually.

**Reproduction:**

1. Open ../ship/api/src/services/secrets-manager.ts
2. Jump to line 179
3. Inspect the interpolated value; confirm whether the raw credential is logged

**Evidence:**

```
{:file "../ship/api/src/services/secrets-manager.ts", :line 179, :call "console.error('Failed to create CAIA credentials secret:', err);", :variable "credentials"}
```

**Recommendation:** Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger.

---

### Rate-limit: no HTTP 429 from sensitive endpoint under burst load

**Severity:** MEDIUM | **Category:** static-review

**Endpoint:** `/api/documents`

**Description:** GET /api/documents saw 0/100 HTTP 429 responses when hit with 100 parallel requests. Sensitive endpoints should throttle bursts to bound brute-force and DoS risk.

**Reproduction:**

1. Open 100 parallel GET requests against http://localhost:3000/api/documents
2. Observe absence (or scarcity) of HTTP 429 responses

**Evidence:**

```
{:endpoint "/api/documents", :method "GET", :total 100, :count-429 0, :status-histogram {200 100}, :credentials "shared admin session"}
```

**Recommendation:** Apply an IP- and account-scoped rate limiter (e.g. express-rate-limit) with stricter caps on auth endpoints. Reject excess requests with 429 plus Retry-After.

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
