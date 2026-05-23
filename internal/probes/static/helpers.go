package static

import (
	"fmt"
	"strings"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// ciHeader returns the value of `name` from `headers`, looked up
// case-insensitively. httpclient.Response already lowercases its
// header map, but the CSP / headers analyzers also accept user-built
// header maps so we re-lowercase here defensively.
func ciHeader(headers map[string]string, name string) string {
	needle := strings.ToLower(name)
	for k, v := range headers {
		if strings.ToLower(k) == needle {
			return v
		}
	}
	return ""
}

func truncateMD(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func appendNonNil(out []*finding.Finding, f *finding.Finding) []*finding.Finding {
	if f == nil {
		return out
	}
	return append(out, f)
}

// mustFinding builds a Finding and returns nil on validation error,
// so callers can chain via appendNonNil without unwrapping errors at
// each call site.
func mustFinding(f finding.Finding) *finding.Finding {
	out, err := finding.New(f)
	if err != nil {
		return nil
	}
	return out
}

func formatAny(v any) string {
	return fmt.Sprint(v)
}

// sevOf is shorthand for the type conversion the spec builders below
// use a lot. Returns severity.None for unknown strings.
func sevOf(s string) severity.Level {
	l := severity.Level(s)
	if !severity.IsValid(l) {
		return severity.None
	}
	return l
}
