package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

func mkFinding(t *testing.T, in finding.Finding) *finding.Finding {
	t.Helper()
	f, err := finding.New(in)
	if err != nil {
		t.Fatalf("finding.New: %v", err)
	}
	return f
}

func TestBuildJSONEmpty(t *testing.T) {
	r := BuildJSON(nil)
	if r.FindingsCount != 0 {
		t.Errorf("FindingsCount = %d; want 0", r.FindingsCount)
	}
	if r.MaxSeverity != nil {
		t.Errorf("MaxSeverity = %v; want nil", r.MaxSeverity)
	}
	if r.ExitCode != 0 {
		t.Errorf("ExitCode = %d; want 0", r.ExitCode)
	}
	if r.Findings == nil {
		t.Error("Findings should be non-nil empty slice for stable JSON")
	}
}

func TestBuildJSONExcludesSuppressedFromCounts(t *testing.T) {
	supp := mkFinding(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "s", Severity: severity.Critical, Description: "d",
	})
	supp.Suppressed = true
	live := mkFinding(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "l", Severity: severity.Medium, Description: "d",
	})
	r := BuildJSON([]*finding.Finding{supp, live})

	if r.FindingsCount != 2 {
		t.Errorf("FindingsCount = %d; want 2 (array keeps suppressed)", r.FindingsCount)
	}
	if r.MaxSeverity != "medium" {
		t.Errorf("MaxSeverity = %v; suppressed critical must not drive it", r.MaxSeverity)
	}
	if r.ExitCode != severity.ExitCode(severity.Medium) {
		t.Errorf("ExitCode = %d; should reflect active findings only", r.ExitCode)
	}
	if r.SeveritySummary.Critical != 0 {
		t.Errorf("severity-summary critical = %d; suppressed must not count", r.SeveritySummary.Critical)
	}
	if r.SeveritySummary.Medium != 1 {
		t.Errorf("severity-summary medium = %d; want 1", r.SeveritySummary.Medium)
	}
	if len(r.Findings) != 2 {
		t.Errorf("Findings array = %d; should still carry suppressed entries", len(r.Findings))
	}
}

func TestBuildJSONFieldNamesMatchSchema(t *testing.T) {
	findings := []*finding.Finding{
		mkFinding(t, finding.Finding{
			Category: finding.CategoryAuth, Title: "x", Severity: severity.High, Description: "y",
		}),
		mkFinding(t, finding.Finding{
			Category: finding.CategoryDeps, Title: "z", Severity: severity.Critical, Description: "w",
		}),
	}
	r := BuildJSON(findings)
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		`"generated-at":`,
		`"findings-count":2`,
		`"severity-summary":{"info":0,"low":0,"medium":0,"high":1,"critical":1}`,
		`"max-severity":"critical"`,
		`"exit-code":4`,
		`"findings":[`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("JSON missing %q; got: %s", want, s)
		}
	}
}

func TestBuildJSONNullMaxSeverityWhenEmpty(t *testing.T) {
	r := BuildJSON([]*finding.Finding{})
	out, _ := json.Marshal(r)
	if !strings.Contains(string(out), `"max-severity":null`) {
		t.Errorf("expected null max-severity; got: %s", string(out))
	}
}

func TestWriteJSON(t *testing.T) {
	dir := t.TempDir()
	findings := []*finding.Finding{
		mkFinding(t, finding.Finding{
			Category: finding.CategoryAuth, Title: "x", Severity: severity.High, Description: "y",
		}),
	}
	path, err := WriteJSON(dir, findings)
	if err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if filepath.Base(path) != "findings.json" {
		t.Errorf("filename = %q; want findings.json", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(data), `"findings-count": 1`) {
		t.Errorf("file content missing findings-count: %s", string(data))
	}
}

func TestBuildMarkdownIncludesAllSeverityRows(t *testing.T) {
	findings := []*finding.Finding{
		mkFinding(t, finding.Finding{
			Category: finding.CategoryAuth, Title: "auth thing", Severity: severity.High, Description: "d",
		}),
	}
	md := BuildMarkdown(findings)
	for _, want := range []string{
		"# shipshapesec Audit Report",
		"## Severity Summary",
		"| CRITICAL | 0 |",
		"| HIGH | 1 |",
		"| MEDIUM | 0 |",
		"| LOW | 0 |",
		"| INFO | 0 |",
		"## Audit Deliverable Metrics",
		"| Security probe tool | Runnable: Yes |",
		"| Auth/session vulnerabilities | auth thing (HIGH) |",
		"## Findings",
		"## Auth & Session",
		"### auth thing",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in markdown:\n%s", want, md)
		}
	}
}

func TestBuildMarkdownEmpty(t *testing.T) {
	md := BuildMarkdown(nil)
	if !strings.Contains(md, "_No findings._") {
		t.Errorf("expected 'No findings' sentinel; got: %s", md)
	}
}

func TestBuildMarkdownStaticReviewRowRouting(t *testing.T) {
	findings := []*finding.Finding{
		mkFinding(t, finding.Finding{
			Category: finding.CategoryStaticReview, Title: "CSP: missing", Severity: severity.Medium,
			Description: "no header",
		}),
		mkFinding(t, finding.Finding{
			Category: finding.CategoryStaticReview, Title: "Secret: leaked", Severity: severity.High,
			Description: "in bundle",
		}),
		mkFinding(t, finding.Finding{
			Category: finding.CategoryStaticReview, Title: "Rate-limit: missing", Severity: severity.Medium,
			Description: "no 429", Endpoint: "/api/auth/login",
		}),
		mkFinding(t, finding.Finding{
			Category: finding.CategoryStaticReview, Title: "Verbose-error: stack trace", Severity: severity.Low,
			Description: "leaked",
		}),
	}
	md := BuildMarkdown(findings)
	for _, want := range []string{
		"CORS/CSP misconfiguration | Yes — CSP",
		"Secrets exposure risk | Yes — Secret",
		"Rate limiting absent on endpoints | /api/auth/login",
		"Verbose error leakage | Yes — Verbose-error",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing routing %q in markdown:\n%s", want, md)
		}
	}
}

func TestBuildMarkdownCVECount(t *testing.T) {
	findings := []*finding.Finding{
		mkFinding(t, finding.Finding{
			Category: finding.CategoryDeps, Title: "Vulnerable dependency: foo", Severity: severity.High, Description: "d",
		}),
		mkFinding(t, finding.Finding{
			Category: finding.CategoryDeps, Title: "Vulnerable dependency: bar", Severity: severity.Critical, Description: "d",
		}),
		mkFinding(t, finding.Finding{
			Category: finding.CategoryDeps, Title: "Vulnerable dependency: baz", Severity: severity.Low, Description: "d",
		}),
	}
	md := BuildMarkdown(findings)
	if !strings.Contains(md, "Count: 2 — Vulnerable dependency: foo; Vulnerable dependency: bar") {
		t.Errorf("CVE row should count only high/critical:\n%s", md)
	}
}

func TestSortBySeverityDesc(t *testing.T) {
	low := mkFinding(t, finding.Finding{Category: finding.CategoryAuth, Title: "l", Severity: severity.Low, Description: "d"})
	high := mkFinding(t, finding.Finding{Category: finding.CategoryAuth, Title: "h", Severity: severity.High, Description: "d"})
	crit := mkFinding(t, finding.Finding{Category: finding.CategoryAuth, Title: "c", Severity: severity.Critical, Description: "d"})
	sorted := SortBySeverityDesc([]*finding.Finding{low, high, crit})
	if sorted[0].Severity != severity.Critical {
		t.Errorf("first should be Critical; got %q", sorted[0].Severity)
	}
	if sorted[2].Severity != severity.Low {
		t.Errorf("last should be Low; got %q", sorted[2].Severity)
	}
}
