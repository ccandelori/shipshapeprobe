package diff

import (
	"testing"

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

func TestComputeNewFixedPersistent(t *testing.T) {
	a := mk(t, finding.Finding{Category: finding.CategoryAuth, Title: "stays", Severity: severity.High, Description: "d"})
	b := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "fixed", Severity: severity.Medium, Description: "d"})
	c := mk(t, finding.Finding{Category: finding.CategoryAuth, Title: "stays", Severity: severity.High, Description: "d"})
	d := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "new", Severity: severity.Critical, Description: "d"})

	r := Compute([]*finding.Finding{a, b}, []*finding.Finding{c, d})
	if len(r.New) != 1 || r.New[0].Title != "new" {
		t.Errorf("New = %v", titlesOf(r.New))
	}
	if len(r.Fixed) != 1 || r.Fixed[0].Title != "fixed" {
		t.Errorf("Fixed = %v", titlesOf(r.Fixed))
	}
	if len(r.Persistent) != 1 || r.Persistent[0].Title != "stays" {
		t.Errorf("Persistent = %v", titlesOf(r.Persistent))
	}
}

func TestComputeEmpty(t *testing.T) {
	r := Compute(nil, nil)
	if len(r.New)+len(r.Fixed)+len(r.Persistent) != 0 {
		t.Errorf("expected empty diff; got %+v", r)
	}
}

func TestComputeSortByDescSeverity(t *testing.T) {
	a := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "low", Severity: severity.Low, Description: "d"})
	b := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "crit", Severity: severity.Critical, Description: "d"})
	r := Compute(nil, []*finding.Finding{a, b})
	if r.New[0].Severity != severity.Critical {
		t.Errorf("expected critical first; got %q", r.New[0].Severity)
	}
}

func TestMaxNewSeverityIgnoresSuppressed(t *testing.T) {
	a := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "a", Severity: severity.Critical, Description: "d"})
	a.Suppressed = true
	b := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "b", Severity: severity.Medium, Description: "d"})
	r := Compute(nil, []*finding.Finding{a, b})
	if got := r.MaxNewSeverity(); got != severity.Medium {
		t.Errorf("MaxNewSeverity = %q; want medium", got)
	}
}

func TestCountsBySeverity(t *testing.T) {
	a := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "a", Severity: severity.High, Description: "d"})
	b := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "b", Severity: severity.High, Description: "d"})
	c := mk(t, finding.Finding{Category: finding.CategoryDeps, Title: "c", Severity: severity.Medium, Description: "d"})
	r := Compute(nil, []*finding.Finding{a, b, c})
	counts := r.CountsBySeverity()
	if counts["new"][severity.High] != 2 || counts["new"][severity.Medium] != 1 {
		t.Errorf("counts wrong: %+v", counts["new"])
	}
}

func titlesOf(fs []*finding.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Title
	}
	return out
}
