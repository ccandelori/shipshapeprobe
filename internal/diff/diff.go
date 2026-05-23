// Package diff compares two finding sets by Fingerprint and returns
// New (regressions), Fixed (resolutions), and Persistent (carried)
// buckets. Pure: takes slices, returns a Result; no I/O.
package diff

import (
	"sort"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// Result is the categorised diff. New + Fixed + Persistent are
// disjoint and partition the union of A and B by Fingerprint.
type Result struct {
	// New: in B, not in A. Regressions to fix.
	New []*finding.Finding
	// Fixed: in A, not in B. Wins to celebrate (or investigate —
	// "fixed" can also mean "the probe no longer runs that test").
	Fixed []*finding.Finding
	// Persistent: in both. Body comes from B (the "to" run) so
	// any title / description drift is captured.
	Persistent []*finding.Finding
}

// Compute returns the diff between A ("from"; older) and B ("to";
// newer). Findings are matched by Fingerprint. Suppressed findings
// are included in all three buckets — callers that want to gate on
// "fresh regressions" should filter them out themselves.
func Compute(a, b []*finding.Finding) Result {
	aIdx := indexByFingerprint(a)
	bIdx := indexByFingerprint(b)

	var res Result
	// New = in B, not in A.
	for _, f := range b {
		if _, ok := aIdx[f.Fingerprint]; !ok {
			res.New = append(res.New, f)
		}
	}
	// Fixed = in A, not in B.
	for _, f := range a {
		if _, ok := bIdx[f.Fingerprint]; !ok {
			res.Fixed = append(res.Fixed, f)
		}
	}
	// Persistent = in both. Use B's copy.
	for _, f := range b {
		if _, ok := aIdx[f.Fingerprint]; ok {
			res.Persistent = append(res.Persistent, f)
		}
	}

	sortBySeverityDesc(res.New)
	sortBySeverityDesc(res.Fixed)
	sortBySeverityDesc(res.Persistent)
	return res
}

func indexByFingerprint(findings []*finding.Finding) map[string]*finding.Finding {
	out := make(map[string]*finding.Finding, len(findings))
	for _, f := range findings {
		if f.Fingerprint == "" {
			continue
		}
		out[f.Fingerprint] = f
	}
	return out
}

func sortBySeverityDesc(xs []*finding.Finding) {
	sort.SliceStable(xs, func(i, j int) bool {
		return severity.Rank(xs[i].Severity) > severity.Rank(xs[j].Severity)
	})
}

// MaxNewSeverity returns the highest severity among newly-introduced
// (non-suppressed) findings. Used by `shipshapesec diff` to drive its
// regression-aware exit code. Returns severity.None when there are
// no new findings.
func (r Result) MaxNewSeverity() severity.Level {
	levels := make([]severity.Level, 0, len(r.New))
	for _, f := range r.New {
		if !f.Suppressed {
			levels = append(levels, f.Severity)
		}
	}
	return severity.Max(levels)
}

// CountsBySeverity returns the new/fixed/persistent counts broken
// down by severity level. Convenient for the diff renderers.
func (r Result) CountsBySeverity() map[string]map[severity.Level]int {
	count := func(xs []*finding.Finding) map[severity.Level]int {
		out := map[severity.Level]int{}
		for _, f := range xs {
			out[f.Severity]++
		}
		return out
	}
	return map[string]map[severity.Level]int{
		"new":        count(r.New),
		"fixed":      count(r.Fixed),
		"persistent": count(r.Persistent),
	}
}
