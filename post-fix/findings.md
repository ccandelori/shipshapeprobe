# shipshapesec Audit Report

_Generated: 2026-05-22T02:04:09.775Z_

**Findings:** 38

## Severity Summary

| Severity | Count |
| --- | --- |
| CRITICAL | 3 |
| HIGH | 29 |
| MEDIUM | 3 |
| LOW | 1 |
| INFO | 2 |

## Audit Deliverable Metrics

| Metric | Result |
| --- | --- |
| Security probe tool | Runnable: Yes |
| Auth/session vulnerabilities | None |
| WebSocket validation failures | Server crashed during oversized-frame progression (CRITICAL); Server closed connection with abnormal code on malformed frames (MEDIUM); Server closed abnormally on unexpected message types (MEDIUM); Non-existent document returns 403 on collaboration upgrade (INFO) |
| Input sanitization failures | None |
| High/Critical CVEs in dependencies | Count: 31 — Vulnerable dependency: protobufjs; Vulnerable dependency: path-to-regexp; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: picomatch; Vulnerable dependency: minimatch; Vulnerable dependency: fast-uri; Vulnerable dependency: minimatch; Vulnerable dependency: picomatch; Vulnerable dependency: protobufjs; Vulnerable dependency: undici; Vulnerable dependency: fast-uri; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: path-to-regexp; Vulnerable dependency: svgo; Vulnerable dependency: minimatch; Vulnerable dependency: vite; Vulnerable dependency: flatted; Vulnerable dependency: protobufjs; Vulnerable dependency: minimatch; Vulnerable dependency: hono; Vulnerable dependency: minimatch; Vulnerable dependency: undici; Vulnerable dependency: rollup; Vulnerable dependency: protobufjs; Vulnerable dependency: undici; Vulnerable dependency: flatted; Vulnerable dependency: protobufjs; Vulnerable dependency: lodash; Vulnerable dependency: fast-xml-parser; Vulnerable dependency: minimatch; Vulnerable dependency: @hono/node-server |
| CORS/CSP misconfiguration | Yes — Header: Permissions-Policy missing (LOW); CSP: no report-uri or report-to directive (INFO) |
| Secrets exposure risk | No |
| Rate limiting absent on endpoints | /api/documents (MEDIUM) |
| Verbose error leakage | No |

## Findings
## WebSocket

### Server crashed during oversized-frame progression

**Severity:** CRITICAL | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:00000000-0000-4000-8000-000000000000`

**Description:** Connection closed with code 1006 while sending frames up to nil bytes.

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

### Server closed connection with abnormal code on malformed frames

**Severity:** MEDIUM | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:00000000-0000-4000-8000-000000000000`

**Description:** Sent random bytes, a JSON text frame, and an empty frame. Server closed with code 1006.

**Reproduction:**

1. Open authenticated WS to /collaboration/<type>:<uuid>
2. Send 64 random bytes as a binary frame
3. Send a JSON-text frame
4. Send an empty frame

**Evidence:**

```
{:close-code 1006, :close-reason "", :sent []}
```

**Recommendation:** Validate Yjs sync frames and close with 1003 (unsupported data) on schema violation.

---

### Server closed abnormally on unexpected message types

**Severity:** MEDIUM | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:00000000-0000-4000-8000-000000000000`

**Description:** Sent a JSON text frame and a 256-byte binary frame (used in place of a non-spec ping). Server closed with code 1006.

**Reproduction:**

1. Send a text frame to a binary-expecting channel
2. Send a 256-byte binary frame

**Evidence:**

```
{:close-code 1006, :sent []}
```

**Recommendation:** Ignore unsupported frame types or close cleanly with 1003.

---

### Non-existent document returns 403 on collaboration upgrade

**Severity:** INFO | **Category:** websocket

**Endpoint:** `ws://localhost:3000/collaboration/wiki:00000000-0000-4000-8000-000000000000`

**Description:** Server returned HTTP 403 for a doc UUID that doesn't exist. This is acceptable behavior.

**Evidence:**

```
{:http-status 403}
```

**Recommendation:** No action required.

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
