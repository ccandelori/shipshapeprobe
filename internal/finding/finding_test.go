package finding

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"shipshapesec/internal/severity"
)

func TestValidateMissingRequired(t *testing.T) {
	f := &Finding{Title: "x"}
	err := Validate(f)
	if err == nil {
		t.Fatal("expected validation error")
	}
	ve := &ValidationError{}
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError, got %T", err)
	}
	missing := strings.Join(ve.Missing, ",")
	for _, want := range []string{"category", "severity", "description"} {
		if !strings.Contains(missing, want) {
			t.Errorf("expected %q in missing; got %v", want, ve.Missing)
		}
	}
}

func TestValidateUnknownSeverity(t *testing.T) {
	f := &Finding{
		Category:    CategoryAuth,
		Title:       "x",
		Severity:    "gigantic",
		Description: "y",
	}
	err := Validate(f)
	if err == nil {
		t.Fatal("expected validation error")
	}
	ve := &ValidationError{}
	if !errors.As(err, &ve) || ve.Severity == "" {
		t.Errorf("expected severity error; got %v", err)
	}
}

func TestValidateUnknownCategory(t *testing.T) {
	f := &Finding{
		Category:    "bogus",
		Title:       "x",
		Severity:    severity.High,
		Description: "y",
	}
	err := Validate(f)
	ve := &ValidationError{}
	if !errors.As(err, &ve) || ve.Category == "" {
		t.Errorf("expected category error; got %v", err)
	}
}

func TestNewFillsIDAndTimestamp(t *testing.T) {
	f, err := New(Finding{
		Category:    CategoryAuth,
		Title:       "Test",
		Severity:    severity.High,
		Description: "desc",
		Endpoint:    "/api/x",
		Repro:       []string{"step 1"},
	})
	if err != nil {
		t.Fatalf("New errored: %v", err)
	}
	if !IsValid(f) {
		t.Error("New returned invalid finding")
	}
	if f.ID == "" {
		t.Error("ID not populated")
	}
	if f.Timestamp == "" {
		t.Error("Timestamp not populated")
	}
	if f.Fingerprint == "" {
		t.Error("Fingerprint not populated")
	}
	if f.Severity != severity.High {
		t.Errorf("Severity = %q; want %q", f.Severity, severity.High)
	}
}

func TestFingerprintStableAcrossCalls(t *testing.T) {
	in := Finding{
		Category: CategoryDeps, Title: "Vulnerable dependency: lodash",
		Severity: severity.High, Description: "d",
		Endpoint: "/",
	}
	a, _ := New(in)
	b, _ := New(in)
	if a.Fingerprint != b.Fingerprint {
		t.Errorf("fingerprints differ across runs: %q vs %q",
			a.Fingerprint, b.Fingerprint)
	}
	if len(a.Fingerprint) != 12 {
		t.Errorf("fingerprint should be 12 hex chars; got %q (%d)",
			a.Fingerprint, len(a.Fingerprint))
	}
	// ID is time-based, expected to differ.
	if a.ID == b.ID {
		t.Errorf("IDs should differ across runs but matched: %q", a.ID)
	}
}

func TestFingerprintDependsOnFields(t *testing.T) {
	a := ComputeFingerprint("auth", "title", "/x")
	b := ComputeFingerprint("auth", "title", "/y")
	if a == b {
		t.Errorf("different endpoint should produce different fingerprint")
	}
	c := ComputeFingerprint("auth", "title", "/x")
	if a != c {
		t.Errorf("same input should produce same fingerprint: %q vs %q", a, c)
	}
}

func TestNewRejectsInvalid(t *testing.T) {
	_, err := New(Finding{Title: "no category"})
	if err == nil {
		t.Fatal("expected error for missing category")
	}
}

func TestJSONFieldNamesMatchSchema(t *testing.T) {
	f := MustNew(Finding{
		Category:       CategoryDeps,
		Title:          "test",
		Severity:       severity.High,
		Description:    "d",
		Endpoint:       "/x",
		Repro:          []string{"a"},
		Evidence:       map[string]any{"package": "foo"},
		Recommendation: "fix it",
	})
	out, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		`"id":`,
		`"category":"deps"`,
		`"title":"test"`,
		`"severity":"high"`,
		`"description":"d"`,
		`"timestamp":`,
		`"endpoint":"/x"`,
		`"repro":["a"]`,
		`"evidence":{"package":"foo"}`,
		`"recommendation":"fix it"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in JSON output: %s", want, s)
		}
	}
}

func TestJSONOmitsEmpty(t *testing.T) {
	f := MustNew(Finding{
		Category:    CategoryAuth,
		Title:       "x",
		Severity:    severity.Info,
		Description: "y",
	})
	out, _ := json.Marshal(f)
	s := string(out)
	for _, unwanted := range []string{`"endpoint"`, `"repro"`, `"evidence"`, `"recommendation"`} {
		if strings.Contains(s, unwanted) {
			t.Errorf("unexpected %s in JSON: %s", unwanted, s)
		}
	}
}
