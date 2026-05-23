package suppress

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

func TestLoadMissingReturnsEmpty(t *testing.T) {
	b, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) != 0 {
		t.Errorf("expected empty; got %d", len(b.Entries))
	}
}

func TestAddSaveLoadRoundtrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "baseline.json")
	b := &Baseline{}
	now := time.Now().UTC()
	added := b.Add(Entry{
		Fingerprint: "abc123def456",
		Reason:      "known issue, tracked in #123",
		AddedAt:     now,
		AddedBy:     "alice",
		Title:       "Vulnerable dep",
	})
	if !added {
		t.Error("Add should return true for a new entry")
	}
	if err := b.Save(p); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries) != 1 {
		t.Fatalf("loaded %d entries; want 1", len(loaded.Entries))
	}
	e := loaded.Entries[0]
	if e.Fingerprint != "abc123def456" || e.Reason != "known issue, tracked in #123" {
		t.Errorf("round-trip lost data: %+v", e)
	}
}

func TestAddReplacesExisting(t *testing.T) {
	b := &Baseline{}
	b.Add(Entry{Fingerprint: "fp1", Reason: "old"})
	added := b.Add(Entry{Fingerprint: "fp1", Reason: "new"})
	if added {
		t.Error("Add should return false when updating an existing entry")
	}
	if len(b.Entries) != 1 {
		t.Errorf("expected 1 entry; got %d", len(b.Entries))
	}
	if b.Entries[0].Reason != "new" {
		t.Errorf("Reason should have updated; got %q", b.Entries[0].Reason)
	}
}

func TestRemove(t *testing.T) {
	b := &Baseline{}
	b.Add(Entry{Fingerprint: "a"})
	b.Add(Entry{Fingerprint: "b"})
	b.Add(Entry{Fingerprint: "c"})
	if !b.Remove("b") {
		t.Error("Remove should return true on hit")
	}
	if b.Remove("z") {
		t.Error("Remove should return false on miss")
	}
	if len(b.Entries) != 2 {
		t.Errorf("expected 2 entries after removal; got %d", len(b.Entries))
	}
	if b.Has("b") {
		t.Errorf("'b' should be gone")
	}
}

func TestApplyMarksMatchingFindings(t *testing.T) {
	a, _ := finding.New(finding.Finding{
		Category: finding.CategoryAuth, Title: "x", Severity: severity.High, Description: "d",
	})
	b2, _ := finding.New(finding.Finding{
		Category: finding.CategoryAuth, Title: "y", Severity: severity.Low, Description: "d",
	})
	bl := &Baseline{}
	bl.Add(Entry{Fingerprint: a.Fingerprint, Reason: "ack"})

	n := Apply(bl, []*finding.Finding{a, b2})
	if n != 1 {
		t.Errorf("Apply should report 1 newly suppressed; got %d", n)
	}
	if !a.Suppressed {
		t.Error("a should be Suppressed")
	}
	if b2.Suppressed {
		t.Error("b should not be Suppressed")
	}
}

func TestApplyIdempotent(t *testing.T) {
	f, _ := finding.New(finding.Finding{
		Category: finding.CategoryAuth, Title: "x", Severity: severity.High, Description: "d",
	})
	bl := &Baseline{}
	bl.Add(Entry{Fingerprint: f.Fingerprint})

	if got := Apply(bl, []*finding.Finding{f}); got != 1 {
		t.Errorf("first apply should report 1; got %d", got)
	}
	if got := Apply(bl, []*finding.Finding{f}); got != 0 {
		t.Errorf("second apply should report 0 (already suppressed); got %d", got)
	}
}

func TestUnsuppressedFilters(t *testing.T) {
	a, _ := finding.New(finding.Finding{Category: finding.CategoryAuth, Title: "a", Severity: severity.High, Description: "d"})
	b2, _ := finding.New(finding.Finding{Category: finding.CategoryAuth, Title: "b", Severity: severity.High, Description: "d"})
	a.Suppressed = true
	got := Unsuppressed([]*finding.Finding{a, b2})
	if len(got) != 1 || got[0].Title != "b" {
		t.Errorf("Unsuppressed = %v; want only b", got)
	}
}

func TestSavePermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "baseline.json")
	b := &Baseline{}
	if err := b.Save(p); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v; want 0644", info.Mode().Perm())
	}
}

func TestSorted(t *testing.T) {
	b := &Baseline{}
	older := time.Now().Add(-time.Hour)
	newer := time.Now()
	b.Add(Entry{Fingerprint: "new", AddedAt: newer})
	b.Add(Entry{Fingerprint: "old", AddedAt: older})
	out := b.Sorted()
	if out[0].Fingerprint != "old" {
		t.Errorf("Sorted should be oldest-first; got %v", out)
	}
}
