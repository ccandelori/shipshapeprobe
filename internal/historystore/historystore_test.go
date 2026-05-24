package historystore

import (
	"strings"
	"testing"
	"time"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

func mkFinding(t *testing.T, in finding.Finding) *finding.Finding {
	t.Helper()
	f, err := finding.New(in)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSaveAndGet(t *testing.T) {
	s, err := New(t.TempDir() + "/h")
	if err != nil {
		t.Fatal(err)
	}
	findings := []*finding.Finding{
		mkFinding(t, finding.Finding{
			Category: finding.CategoryAuth, Title: "x",
			Severity: severity.High, Description: "d",
		}),
	}
	saved, err := s.Save(Record{
		Meta:     Meta{Config: config.Default()},
		Findings: findings,
	})
	if err != nil {
		t.Fatal(err)
	}
	if saved.Meta.ID == "" {
		t.Error("ID should be assigned")
	}
	if saved.Meta.Timestamp.IsZero() {
		t.Error("Timestamp should be set")
	}
	if !validID.MatchString(saved.Meta.ID) {
		t.Errorf("ID format wrong: %q", saved.Meta.ID)
	}
	if saved.Meta.Summary.Total != 1 || saved.Meta.Summary.MaxSeverity != severity.High {
		t.Errorf("Summary wrong: %+v", saved.Meta.Summary)
	}

	got, err := s.Get(saved.Meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].Title != "x" {
		t.Errorf("got %+v", got)
	}
}

func TestList(t *testing.T) {
	s, _ := New(t.TempDir() + "/h")
	for i := 0; i < 3; i++ {
		_, err := s.Save(Record{
			Meta:     Meta{Timestamp: time.Now().Add(time.Duration(i) * time.Hour).UTC()},
			Findings: nil,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Errorf("expected 3; got %d", len(list))
	}
	// Newest first.
	for i := 1; i < len(list); i++ {
		if list[i-1].Timestamp.Before(list[i].Timestamp) {
			t.Errorf("list not in newest-first order: %v", list)
		}
	}
}

func TestResolveLatest(t *testing.T) {
	s, _ := New(t.TempDir() + "/h")
	first, _ := s.Save(Record{
		Meta: Meta{Timestamp: time.Now().Add(-time.Hour)},
	})
	time.Sleep(2 * time.Millisecond) // ensure distinct IDs
	second, _ := s.Save(Record{
		Meta: Meta{Timestamp: time.Now()},
	})
	m, err := s.Resolve("latest")
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != second.Meta.ID {
		t.Errorf("latest should match second; got %q", m.ID)
	}
	m, err = s.Resolve("latest~1")
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != first.Meta.ID {
		t.Errorf("latest~1 should match first; got %q", m.ID)
	}
	if _, err := s.Resolve("latest~99"); err == nil {
		t.Error("out-of-range latest~N should error")
	}
}

func TestResolveShortPrefix(t *testing.T) {
	s, _ := New(t.TempDir() + "/h")
	saved, _ := s.Save(Record{Meta: Meta{Timestamp: time.Now().UTC()}})
	short := saved.Short() // the random hex suffix after the timestamp
	m, err := s.Resolve(short[:2])
	if err != nil {
		t.Fatalf("Resolve by prefix: %v", err)
	}
	if m.ID != saved.Meta.ID {
		t.Errorf("got %q want %q", m.ID, saved.Meta.ID)
	}
}

func TestResolveMissing(t *testing.T) {
	s, _ := New(t.TempDir() + "/h")
	if _, err := s.Resolve("zzz"); err == nil {
		t.Error("expected error for unknown ref")
	}
	if _, err := s.Resolve("latest"); err == nil {
		t.Error("expected error when history is empty")
	}
}

func TestPrune(t *testing.T) {
	s, _ := New(t.TempDir() + "/h")
	old, _ := s.Save(Record{Meta: Meta{Timestamp: time.Now().Add(-48 * time.Hour)}})
	_, _ = s.Save(Record{Meta: Meta{Timestamp: time.Now()}})

	n, err := s.Prune(time.Now().Add(-24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("expected 1 pruned; got %d", n)
	}
	if _, err := s.Get(old.Meta.ID); err == nil {
		t.Error("old record should be gone")
	}
}

func TestSummaryRespectsSuppression(t *testing.T) {
	suppressed := mkFinding(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "s",
		Severity: severity.Critical, Description: "d",
	})
	suppressed.Suppressed = true
	live := mkFinding(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "l",
		Severity: severity.Low, Description: "d",
	})
	sum := ComputeSummary([]*finding.Finding{suppressed, live})
	if sum.Total != 2 {
		t.Errorf("Total = %d; want 2", sum.Total)
	}
	if sum.MaxSeverity != severity.Low {
		t.Errorf("MaxSeverity = %q; suppressed critical should not count", sum.MaxSeverity)
	}
	if sum.ExitCode != 1 {
		t.Errorf("ExitCode = %d; want 1", sum.ExitCode)
	}
	if sum.BySeverity[severity.Critical] != 0 {
		t.Errorf("BySeverity[critical] = %d; suppressed critical must not be counted", sum.BySeverity[severity.Critical])
	}
	if sum.BySeverity[severity.Low] != 1 {
		t.Errorf("BySeverity[low] = %d; want 1", sum.BySeverity[severity.Low])
	}
}

func TestSaveRecordsSuppressedCount(t *testing.T) {
	s, _ := New(t.TempDir() + "/h")
	supp := mkFinding(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "s", Severity: severity.High, Description: "d",
	})
	supp.Suppressed = true
	live := mkFinding(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "l", Severity: severity.Low, Description: "d",
	})
	rec, err := s.Save(Record{Findings: []*finding.Finding{supp, live}})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Meta.Suppressed != 1 {
		t.Errorf("Meta.Suppressed = %d; want 1", rec.Meta.Suppressed)
	}
}

func TestShortHelper(t *testing.T) {
	r := Record{Meta: Meta{ID: "20260523T192231Z_abcd"}}
	if r.Short() != "abcd" {
		t.Errorf("Short = %q; want abcd", r.Short())
	}
	// IDs without underscore still resolve.
	if (Record{Meta: Meta{ID: "raw"}}).Short() != "raw" {
		t.Error("Short fallback broken")
	}
	if !strings.Contains(r.Meta.ID, "_") {
		t.Error("test setup wrong")
	}
}
