// Package report builds the JSON and Markdown deliverables shipshapesec
// emits per run. Output shape is fixed by the existing audit artifacts
// under baseline/ and post-fix/; do not rename fields without bumping
// those snapshots.
package report

import (
	"sort"
	"strings"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// CategoryLabel is the human-facing name for a probe category, used as
// section heading in the markdown report.
var CategoryLabel = map[finding.Category]string{
	finding.CategoryAuth:         "Auth & Session",
	finding.CategoryWebsocket:    "WebSocket",
	finding.CategoryInput:        "Input Sanitization",
	finding.CategoryDeps:         "Dependencies",
	finding.CategoryStaticReview: "Static Review",
}

// SeveritySummary is the fixed-order count breakdown emitted in
// reports. Encoded as an object with keyword keys; preserving the
// field order means the existing baseline JSON keeps byte-equality
// where the counts haven't changed.
type SeveritySummary struct {
	Info     int `json:"info"`
	Low      int `json:"low"`
	Medium   int `json:"medium"`
	High     int `json:"high"`
	Critical int `json:"critical"`
}

// SummariseSeverities tallies findings per severity. Invalid entries
// are ignored.
func SummariseSeverities(findings []*finding.Finding) SeveritySummary {
	var s SeveritySummary
	for _, f := range findings {
		switch f.Severity {
		case severity.Info:
			s.Info++
		case severity.Low:
			s.Low++
		case severity.Medium:
			s.Medium++
		case severity.High:
			s.High++
		case severity.Critical:
			s.Critical++
		}
	}
	return s
}

// SortBySeverityDesc returns a copy of findings sorted highest →
// lowest severity. Stable on ties.
func SortBySeverityDesc(findings []*finding.Finding) []*finding.Finding {
	out := make([]*finding.Finding, len(findings))
	copy(out, findings)
	sort.SliceStable(out, func(i, j int) bool {
		return severity.Rank(out[i].Severity) > severity.Rank(out[j].Severity)
	})
	return out
}

// Matches reports whether f's joined title + description contains
// needle (case-insensitive). Used by the markdown writer's
// static-review row routing.
func Matches(f *finding.Finding, needle string) bool {
	if f == nil {
		return false
	}
	hay := strings.ToLower(f.Title + " " + f.Description)
	return strings.Contains(hay, strings.ToLower(needle))
}

// FindingsByCategory returns the subset of findings whose Category
// equals cat. Order is preserved.
func FindingsByCategory(findings []*finding.Finding, cat finding.Category) []*finding.Finding {
	var out []*finding.Finding
	for _, f := range findings {
		if f.Category == cat {
			out = append(out, f)
		}
	}
	return out
}

// ActiveFindings returns the findings that are not suppressed. The
// report counts / max-severity / exit-code are computed from these so
// they agree with the process exit code; the full set (including
// suppressed) is still emitted in the Findings array with the
// `suppressed` flag set.
func ActiveFindings(findings []*finding.Finding) []*finding.Finding {
	out := make([]*finding.Finding, 0, len(findings))
	for _, f := range findings {
		if !f.Suppressed {
			out = append(out, f)
		}
	}
	return out
}

// SeverityLevels extracts the severity of each finding into a slice
// (preserves order and duplicates). Helper for severity.Max calls.
func SeverityLevels(findings []*finding.Finding) []severity.Level {
	out := make([]severity.Level, len(findings))
	for i, f := range findings {
		out[i] = f.Severity
	}
	return out
}
