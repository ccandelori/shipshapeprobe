package format

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"shipshapesec/internal/diff"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

func mk(t *testing.T, in finding.Finding) *finding.Finding {
	t.Helper()
	f, err := finding.New(in)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestParseFormat(t *testing.T) {
	cases := []struct {
		in   string
		want Format
	}{
		{"json", JSON},
		{"JSON", JSON},
		{"jsonl", JSONL},
		{"ndjson", JSONL},
		{"sarif", SARIF},
		{"text", Text},
		{"table", Text},
		{"markdown", Markdown},
		{"md", Markdown},
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q) errored: %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("Parse(%q) = %q; want %q", c.in, got, c.want)
		}
	}
	if _, err := Parse("xml"); err == nil {
		t.Error("xml should be rejected")
	}
}

func TestWriteJSONEnvelope(t *testing.T) {
	f := mk(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "x",
		Severity: severity.High, Description: "d",
	})
	var buf bytes.Buffer
	if err := Write(&buf, []*finding.Finding{f}, JSON, Options{}); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{
		`"generated-at":`,
		`"findings-count": 1`,
		`"max-severity": "high"`,
		`"fingerprint":`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

func TestWriteJSONL(t *testing.T) {
	fs := []*finding.Finding{
		mk(t, finding.Finding{Category: finding.CategoryAuth, Title: "a", Severity: severity.High, Description: "d"}),
		mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "b", Severity: severity.Low, Description: "d"}),
	}
	var buf bytes.Buffer
	if err := Write(&buf, fs, JSONL, Options{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines; got %d", len(lines))
	}
	for _, line := range lines {
		var f finding.Finding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			t.Errorf("line not valid JSON: %v\n%s", err, line)
		}
		if f.Fingerprint == "" {
			t.Errorf("line missing fingerprint: %s", line)
		}
	}
}

func TestWriteSARIFEnvelope(t *testing.T) {
	f := mk(t, finding.Finding{
		Category: finding.CategoryDeps, Title: "Vulnerable dependency: lodash",
		Severity: severity.Critical, Description: "d",
		Endpoint: "/api/something",
	})
	var buf bytes.Buffer
	if err := Write(&buf, []*finding.Finding{f}, SARIF, Options{ToolVersion: "0.1.0"}); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatalf("SARIF output not valid JSON: %v", err)
	}
	if raw["version"] != "2.1.0" {
		t.Errorf("version = %v; want 2.1.0", raw["version"])
	}
	runs := raw["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("expected 1 run; got %d", len(runs))
	}
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "shipshapesec" || driver["version"] != "0.1.0" {
		t.Errorf("driver = %+v", driver)
	}
	results := run["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("expected 1 result; got %d", len(results))
	}
	r := results[0].(map[string]any)
	if r["level"] != "error" {
		t.Errorf("critical → level should be error; got %v", r["level"])
	}
	fp := r["fingerprints"].(map[string]any)
	if fp["stable/v1"] != f.Fingerprint {
		t.Errorf("fingerprint not threaded: %v vs %v", fp["stable/v1"], f.Fingerprint)
	}
}

func TestWriteTextHasHeaderAndCounts(t *testing.T) {
	fs := []*finding.Finding{
		mk(t, finding.Finding{Category: finding.CategoryAuth, Title: "Unauth GET", Severity: severity.High, Description: "d"}),
		mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "vuln", Severity: severity.Critical, Description: "d"}),
	}
	var buf bytes.Buffer
	if err := Write(&buf, fs, Text, Options{}); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{
		"SEVERITY",
		"CATEGORY",
		"TITLE",
		"CRITICAL",
		"HIGH",
		"2 total",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

func TestWriteTextHidesSuppressedByDefault(t *testing.T) {
	a := mk(t, finding.Finding{Category: finding.CategoryAuth, Title: "live", Severity: severity.High, Description: "d"})
	b := mk(t, finding.Finding{Category: finding.CategoryAuth, Title: "skip", Severity: severity.High, Description: "d"})
	b.Suppressed = true
	var buf bytes.Buffer
	if err := Write(&buf, []*finding.Finding{a, b}, Text, Options{}); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	if strings.Contains(s, "skip") {
		t.Errorf("suppressed finding should be hidden:\n%s", s)
	}
	if !strings.Contains(s, "1 total") {
		t.Errorf("count should reflect only unsuppressed:\n%s", s)
	}
}

func TestWriteTextIncludesSuppressedWhenAsked(t *testing.T) {
	b := mk(t, finding.Finding{Category: finding.CategoryAuth, Title: "skip", Severity: severity.High, Description: "d"})
	b.Suppressed = true
	var buf bytes.Buffer
	if err := Write(&buf, []*finding.Finding{b}, Text, Options{IncludeSuppressed: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "skip") {
		t.Error("suppressed finding should be visible with IncludeSuppressed")
	}
}

func TestWriteDiffJSONShape(t *testing.T) {
	a := mk(t, finding.Finding{Category: finding.CategoryAuth, Title: "stays", Severity: severity.High, Description: "d"})
	b := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "new", Severity: severity.Critical, Description: "d"})
	r := diff.Compute(nil, []*finding.Finding{a, b})
	var buf bytes.Buffer
	if err := WriteDiff(&buf, r, "from-id", "to-id", JSON, Options{}); err != nil {
		t.Fatal(err)
	}
	var payload DiffPayload
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.From != "from-id" || payload.To != "to-id" {
		t.Errorf("from/to wrong: %+v", payload)
	}
	if len(payload.New) != 2 || payload.Counts["new"] != 2 {
		t.Errorf("New count wrong: %+v", payload)
	}
}

func TestWriteDiffSARIFEmitsNewOnly(t *testing.T) {
	new := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "n", Severity: severity.High, Description: "d"})
	fixed := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "f", Severity: severity.Critical, Description: "d"})
	r := diff.Result{New: []*finding.Finding{new}, Fixed: []*finding.Finding{fixed}}
	var buf bytes.Buffer
	if err := WriteDiff(&buf, r, "a", "b", SARIF, Options{ToolVersion: "0.1"}); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	if !strings.Contains(s, new.Fingerprint) {
		t.Error("new finding fingerprint missing from SARIF diff")
	}
	if strings.Contains(s, fixed.Fingerprint) {
		t.Error("fixed finding fingerprint should NOT appear in diff SARIF")
	}
}

func TestSlugifyStable(t *testing.T) {
	a := slugify("Vulnerable dependency: lodash")
	b := slugify("Vulnerable dependency: lodash")
	if a != b {
		t.Errorf("slug not stable: %q vs %q", a, b)
	}
	if a == "" {
		t.Errorf("slug empty")
	}
}
