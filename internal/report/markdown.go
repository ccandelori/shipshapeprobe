package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// Static-review subcategorisation: each :static-review finding routes
// to a deliverable row in the markdown table by case-insensitive
// substring match against (title + " " + description). A finding may
// surface in multiple rows when its text matches multiple needles —
// intentional, so nothing is silently dropped from the deliverable.
var (
	corsCspNeedles = []string{"csp", "cors"}
	secretNeedles  = []string{"secret"}
	rateNeedles    = []string{"rate"}
	verboseNeedles = []string{"verbose", "error"}
)

// BuildMarkdown renders the full markdown report. Pure: no I/O.
func BuildMarkdown(findings []*finding.Finding) string {
	var b strings.Builder
	b.WriteString("# shipshapesec Audit Report\n\n")
	fmt.Fprintf(&b, "_Generated: %s_\n\n",
		time.Now().UTC().Format("2006-01-02T15:04:05.000Z"))
	fmt.Fprintf(&b, "**Findings:** %d\n\n", len(findings))
	b.WriteString("## Severity Summary\n\n")
	b.WriteString(renderSeverityTable(findings))
	b.WriteString("\n\n## Audit Deliverable Metrics\n\n")
	b.WriteString(renderMetricsTable(findings))
	b.WriteString("\n\n## Findings\n\n")
	if sections := renderCategorySections(findings); sections != "" {
		b.WriteString(sections)
	} else {
		b.WriteString("_No findings._")
	}
	b.WriteString("\n")
	return b.String()
}

// WriteMarkdown writes the report to outDir/findings.md, creating
// outDir when missing.
func WriteMarkdown(outDir string, findings []*finding.Finding) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", outDir, err)
	}
	abs, err := filepath.Abs(filepath.Join(outDir, "findings.md"))
	if err != nil {
		return "", err
	}
	body := BuildMarkdown(findings)
	if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
		return "", fmt.Errorf("write %s: %w", abs, err)
	}
	return abs, nil
}

func renderSeverityTable(findings []*finding.Finding) string {
	s := SummariseSeverities(findings)
	rows := []struct {
		label string
		count int
	}{
		{"CRITICAL", s.Critical},
		{"HIGH", s.High},
		{"MEDIUM", s.Medium},
		{"LOW", s.Low},
		{"INFO", s.Info},
	}
	var b strings.Builder
	b.WriteString("| Severity | Count |\n| --- | --- |")
	for _, r := range rows {
		fmt.Fprintf(&b, "\n| %s | %d |", r.label, r.count)
	}
	return b.String()
}

func sevLabel(s severity.Level) string {
	if s == severity.None {
		return "n/a"
	}
	return strings.ToUpper(string(s))
}

func listWithSeverity(findings []*finding.Finding) string {
	if len(findings) == 0 {
		return "None"
	}
	sorted := SortBySeverityDesc(findings)
	parts := make([]string, 0, len(sorted))
	for _, f := range sorted {
		parts = append(parts, fmt.Sprintf("%s (%s)", f.Title, sevLabel(f.Severity)))
	}
	return strings.Join(parts, "; ")
}

func yesNoRow(findings []*finding.Finding, needles []string) string {
	statics := FindingsByCategory(findings, finding.CategoryStaticReview)
	var matches []*finding.Finding
	for _, f := range statics {
		for _, n := range needles {
			if Matches(f, n) {
				matches = append(matches, f)
				break
			}
		}
	}
	if len(matches) == 0 {
		return "No"
	}
	return "Yes — " + listWithSeverity(matches)
}

func rateLimitRow(findings []*finding.Finding) string {
	statics := FindingsByCategory(findings, finding.CategoryStaticReview)
	var matches []*finding.Finding
	for _, f := range statics {
		if Matches(f, "rate") {
			matches = append(matches, f)
		}
	}
	if len(matches) == 0 {
		return "None observed"
	}
	matches = SortBySeverityDesc(matches)
	parts := make([]string, 0, len(matches))
	for _, f := range matches {
		if f.Endpoint != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", f.Endpoint, sevLabel(f.Severity)))
		} else {
			parts = append(parts, fmt.Sprintf("%s (%s)", f.Title, sevLabel(f.Severity)))
		}
	}
	return strings.Join(parts, "; ")
}

func cveRow(findings []*finding.Finding) string {
	deps := FindingsByCategory(findings, finding.CategoryDeps)
	var hc []*finding.Finding
	for _, f := range deps {
		if f.Severity == severity.High || f.Severity == severity.Critical {
			hc = append(hc, f)
		}
	}
	if len(hc) == 0 {
		return "0"
	}
	titles := make([]string, 0, len(hc))
	for _, f := range hc {
		titles = append(titles, f.Title)
	}
	return fmt.Sprintf("Count: %d — %s", len(hc), strings.Join(titles, "; "))
}

func renderMetricsTable(findings []*finding.Finding) string {
	rows := [][2]string{
		{"Security probe tool", "Runnable: Yes"},
		{"Auth/session vulnerabilities", listWithSeverity(FindingsByCategory(findings, finding.CategoryAuth))},
		{"WebSocket validation failures", listWithSeverity(FindingsByCategory(findings, finding.CategoryWebsocket))},
		{"Input sanitization failures", listWithSeverity(FindingsByCategory(findings, finding.CategoryInput))},
		{"High/Critical CVEs in dependencies", cveRow(findings)},
		{"CORS/CSP misconfiguration", yesNoRow(findings, corsCspNeedles)},
		{"Secrets exposure risk", yesNoRow(findings, secretNeedles)},
		{"Rate limiting absent on endpoints", rateLimitRow(findings)},
		{"Verbose error leakage", yesNoRow(findings, verboseNeedles)},
	}
	var b strings.Builder
	b.WriteString("| Metric | Result |\n| --- | --- |")
	for _, r := range rows {
		fmt.Fprintf(&b, "\n| %s | %s |", r[0], r[1])
	}
	return b.String()
}

func renderCategorySections(findings []*finding.Finding) string {
	categoryOrder := []finding.Category{
		finding.CategoryAuth,
		finding.CategoryWebsocket,
		finding.CategoryInput,
		finding.CategoryDeps,
		finding.CategoryStaticReview,
	}
	var sections []string
	for _, cat := range categoryOrder {
		in := FindingsByCategory(findings, cat)
		if len(in) == 0 {
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "## %s\n\n", CategoryLabel[cat])
		sorted := SortBySeverityDesc(in)
		parts := make([]string, 0, len(sorted))
		for _, f := range sorted {
			parts = append(parts, renderFinding(f))
		}
		b.WriteString(strings.Join(parts, "\n\n---\n\n"))
		sections = append(sections, b.String())
	}
	return strings.Join(sections, "\n\n")
}

func renderFinding(f *finding.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### %s\n\n", f.Title)
	fmt.Fprintf(&b, "**Severity:** %s | **Category:** %s\n",
		sevLabel(f.Severity), string(f.Category))
	if f.Endpoint != "" {
		fmt.Fprintf(&b, "\n**Endpoint:** `%s`\n", f.Endpoint)
	}
	if f.Description != "" {
		fmt.Fprintf(&b, "\n**Description:** %s\n", f.Description)
	}
	if len(f.Repro) > 0 {
		b.WriteString("\n**Reproduction:**\n\n")
		for i, step := range f.Repro {
			fmt.Fprintf(&b, "%d. %s\n", i+1, step)
		}
	}
	if f.Evidence != nil {
		b.WriteString("\n**Evidence:**\n\n```\n")
		switch v := f.Evidence.(type) {
		case string:
			b.WriteString(v)
		default:
			b.WriteString(fmt.Sprintf("%v", v))
		}
		b.WriteString("\n```\n")
	}
	if f.Recommendation != "" {
		fmt.Fprintf(&b, "\n**Recommendation:** %s\n", f.Recommendation)
	}
	return b.String()
}
