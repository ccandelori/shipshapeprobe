package input

import (
	"net/url"
	"strings"
)

// XSSPayloads are tried verbatim. Each is also injected into the
// reflected GET surfaces.
var XSSPayloads = []string{
	`<script>alert('x')</script>`,
	`<img src=x onerror=alert(1)>`,
	`javascript:alert(1)`,
	`<svg/onload=alert(1)>`,
	`<iframe src="javascript:alert(1)">`,
}

// SQLiPayloads cover error-based + timing-based detection.
var SQLiPayloads = []string{
	`' OR 1=1--`,
	`' UNION SELECT NULL--`,
	`' OR pg_sleep(2)--`,
	`'||pg_sleep(2)||'`,
}

// SQLiBooleanPair is a pair of comparable payloads with identical
// length, used for content-based blind detection.
var SQLiBooleanPair = struct {
	Truthy string
	Falsy  string
}{
	Truthy: `' OR 1=1--`,
	Falsy:  `' OR 1=2--`,
}

// SQLiErrorPatterns are case-insensitive substrings whose presence in
// a response body indicates a leaked database error.
var SQLiErrorPatterns = []string{
	"syntax error at or near",
	"duplicate key value",
	"unterminated quoted string",
	"invalid input syntax",
	"operator does not exist",
	"column reference",
	"pg_sleep",
	"psycopg",
	"pq:",
	"unhandled rejection",
	"queryfailederror",
	"postgres",
}

// LengthSizes is the progression of payload sizes for the length
// probe, in bytes.
var LengthSizes = []int{10240, 102400, 1048576}

const (
	sqlTimingThresholdMs = 1800
	length1MB            = 1048576
	bodyExcerptChars     = 200
	requestTimeoutMs     = 10000
	sqlTimingTimeoutMs   = 8000
)

// PayloadReflected reports whether payload appears verbatim
// (un-encoded) in body. HTML-encoded reflections such as `&lt;script&gt;`
// won't match the raw payload, so the function naturally distinguishes
// safe escaping from raw reflection.
func PayloadReflected(body, payload string) bool {
	if body == "" || payload == "" {
		return false
	}
	return strings.Contains(body, payload)
}

// SQLErrorDetected reports whether body contains any of the known
// database-error fingerprints (case-insensitive).
func SQLErrorDetected(body string) bool {
	if body == "" {
		return false
	}
	lb := strings.ToLower(body)
	for _, p := range SQLiErrorPatterns {
		if strings.Contains(lb, p) {
			return true
		}
	}
	return false
}

// TimingAnomaly reports whether durationMs exceeds the SQLi timing
// threshold.
func TimingAnomaly(durationMs int64) bool {
	return durationMs > sqlTimingThresholdMs
}

// BuildString returns a string of size n bytes using the ASCII letter 'A'.
func BuildString(n int) string {
	return strings.Repeat("A", n)
}

// BuildQueryURL appends ?param=encoded(value) to base.
func BuildQueryURL(base, param, value string) string {
	return base + "?" + param + "=" + url.QueryEscape(value)
}

// BuildPathURL appends an encoded path segment to base.
func BuildPathURL(base, value string) string {
	return base + url.QueryEscape(value)
}

// StackTracePresent is a heuristic for an unredacted server stack
// trace in the response body.
func StackTracePresent(body string) bool {
	lb := strings.ToLower(body)
	return strings.Contains(lb, "    at ") ||
		strings.Contains(lb, "stack trace") ||
		strings.Contains(lb, "error: ")
}

// ServerError reports a 5xx response, excluding 502/503 which are
// normal upstream-proxy signals.
func ServerError(status int) bool {
	return status >= 500 && status <= 599 && status != 502 && status != 503
}

// SubstitutePayload walks template and replaces every `"__PAYLOAD__"`
// leaf with payload. Pure: returns a new structure, doesn't mutate.
func SubstitutePayload(template any, payload string) any {
	switch v := template.(type) {
	case string:
		if v == "__PAYLOAD__" {
			return payload
		}
		return v
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			out[k] = SubstitutePayload(val, payload)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, val := range v {
			out[i] = SubstitutePayload(val, payload)
		}
		return out
	default:
		return template
	}
}

// FieldPath resolves the assoc-in path for `field` within endpoint's
// BodyTemplate. Defaults to []any{field} when no FieldPaths override.
func FieldPath(ep WritableEndpoint, field string) []any {
	if p, ok := ep.FieldPaths[field]; ok {
		return p
	}
	return []any{field}
}

// PlacePayload returns a copy of ep.BodyTemplate with "__PAYLOAD__"
// inserted at the resolved field path. Subsequent SubstitutePayload
// calls then swap in the actual payload value.
func PlacePayload(ep WritableEndpoint, field string) map[string]any {
	body := deepCopyMap(ep.BodyTemplate)
	assocIn(body, FieldPath(ep, field), "__PAYLOAD__")
	return body
}

// BodyExcerpt returns at most bodyExcerptChars of body.
func BodyExcerpt(body string) string {
	if len(body) <= bodyExcerptChars {
		return body
	}
	return body[:bodyExcerptChars] + "..."
}

func deepCopyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = deepCopy(v)
	}
	return out
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return deepCopyMap(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = deepCopy(item)
		}
		return out
	default:
		return v
	}
}

// assocIn writes value at the path through nested map/slice values.
// path entries that are ints index into slices; strings index into
// maps. Missing intermediates are created as needed for map keys; for
// slice indices the slice must already be long enough.
func assocIn(root map[string]any, path []any, value any) {
	if len(path) == 0 {
		return
	}
	var cur any = root
	for i, key := range path[:len(path)-1] {
		switch k := key.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return
			}
			next, exists := m[k]
			if !exists {
				next = map[string]any{}
				m[k] = next
			}
			cur = next
		case int:
			s, ok := cur.([]any)
			if !ok || k >= len(s) {
				return
			}
			cur = s[k]
		default:
			_ = i
			return
		}
	}
	last := path[len(path)-1]
	switch k := last.(type) {
	case string:
		if m, ok := cur.(map[string]any); ok {
			m[k] = value
		}
	case int:
		if s, ok := cur.([]any); ok && k < len(s) {
			s[k] = value
		}
	}
}
