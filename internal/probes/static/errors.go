package static

import (
	"context"
	"fmt"
	"regexp"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

// errorMarker is one (regex, severity, label) tuple for the error
// verbosity scanner. Markers are checked in order; each finding
// reports the first marker that matches.
type errorMarker struct {
	Regex    *regexp.Regexp
	Severity severity.Level
	Label    string
}

var errorMarkers = []errorMarker{
	{regexp.MustCompile(`(?i)(?:at\s+|\()/(?:Users|home)/`), severity.Medium, "filesystem stack-trace path"},
	{regexp.MustCompile(`(?i)PostgresError|syntax error at or near|\bpg\b\s+error`), severity.Medium, "database error text"},
	{regexp.MustCompile(`\n\s+at\s+\S`), severity.Medium, "Node stack frame"},
	{regexp.MustCompile(`(?i)\bError:\s+[^\n]{1,200}`), severity.Low, "generic Error: message"},
}

// ErrorMarkerHit is one marker that matched in a response body.
type ErrorMarkerHit struct {
	Severity severity.Level
	Marker   string
}

// AnalyzeErrorBody returns the (deduped, in marker order) hits in body.
func AnalyzeErrorBody(body string) []ErrorMarkerHit {
	if body == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []ErrorMarkerHit
	for _, m := range errorMarkers {
		if !m.Regex.MatchString(body) {
			continue
		}
		if seen[m.Label] {
			continue
		}
		seen[m.Label] = true
		out = append(out, ErrorMarkerHit{Severity: m.Severity, Marker: m.Label})
	}
	return out
}

type errorProbe struct {
	Method string
	Path   string
	Body   any
}

var errorProbes = []errorProbe{
	{Method: "POST", Path: "/api/documents", Body: "{not json"},
	{Method: "GET", Path: "/api/documents/not-a-uuid"},
	{Method: "GET", Path: "/api/nonexistent/route/xyzzy"},
}

func errorFinding(target string, ep errorProbe, hit ErrorMarkerHit, bodyPreview string) *finding.Finding {
	repro := []string{
		fmt.Sprintf("curl -i -X %s %s%s", ep.Method, target, ep.Path),
		"Inspect the response body for stack traces, SQL fragments, or filesystem paths",
	}
	if s, ok := ep.Body.(string); ok && s != "" {
		repro[0] = fmt.Sprintf("curl -i -X %s -H 'content-type: application/json' --data '%s' %s%s",
			ep.Method, s, target, ep.Path)
	}
	return mustFinding(finding.Finding{
		Category: finding.CategoryStaticReview,
		Title:    "Verbose-error: " + hit.Marker + " leaked by " + ep.Path,
		Severity: hit.Severity,
		Endpoint: ep.Path,
		Description: fmt.Sprintf("%s %s responded with body content matching '%s'. "+
			"Production responses should carry only generic error messages — stack traces, "+
			"database errors, and absolute paths help attackers map the runtime.",
			ep.Method, ep.Path, hit.Marker),
		Repro: repro,
		Evidence: map[string]any{
			"endpoint":     ep.Path,
			"method":       ep.Method,
			"marker":       hit.Marker,
			"body-preview": bodyPreview,
		},
		Recommendation: "In production, return a sanitized error envelope. Route stack traces and DB errors to server-side logs only; never echo them in the response body.",
	})
}

func testErrorVerbosity(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	var out []*finding.Finding
	for _, ep := range errorProbes {
		headers := map[string]string{}
		if _, ok := ep.Body.(string); ok {
			headers["content-type"] = "application/json"
		}
		resp := rc.HTTP.Do(ctx, httpclient.Request{
			Method:    ep.Method,
			URL:       rc.Cfg.Target + ep.Path,
			Headers:   headers,
			Body:      ep.Body,
			TimeoutMs: 5000,
		})
		hits := AnalyzeErrorBody(resp.Body)
		for _, h := range hits {
			out = appendNonNil(out, errorFinding(rc.Cfg.Target, ep, h, truncateMD(resp.Body, 240)))
		}
	}
	return out
}
