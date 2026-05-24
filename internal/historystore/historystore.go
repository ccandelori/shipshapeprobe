// Package historystore persists every scan run to disk so the diff /
// status / history subcommands have something to compare against.
//
// Layout (under .shipshapesec/history by default):
//
//	history/
//	  20260523T192231Z_abc1/
//	    findings.json   – full envelope (same shape as report.WriteJSON)
//	    meta.json       – run metadata (config snapshot, durations,
//	                      counts, binary version)
//	  20260523T201510Z_def2/
//	    ...
//
// Each run directory's name is its ID: ISO-8601 UTC timestamp (basic
// format, no separators) + a 4-char random suffix to keep IDs unique
// when two runs land in the same second. The whole directory name is
// the canonical ID; the short `Short()` helper returns just the
// suffix for compact display.
package historystore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// Meta is the per-run sidecar — everything other than the findings
// themselves. Kept separate so `history list` doesn't need to read
// every run's full findings.
type Meta struct {
	ID          string         `json:"id"`
	Timestamp   time.Time      `json:"timestamp"`
	Config      config.Config  `json:"config"`
	Summary     Summary        `json:"summary"`
	DurationMs  int64          `json:"duration_ms"`
	Version     string         `json:"version,omitempty"`
	Suppressed  int            `json:"suppressed,omitempty"`
}

// Summary mirrors the JSON envelope's severity rollup so consumers
// can decide ordering without parsing findings.json.
type Summary struct {
	Total       int                    `json:"total"`
	BySeverity  map[severity.Level]int `json:"by_severity"`
	MaxSeverity severity.Level         `json:"max_severity"`
	ExitCode    int                    `json:"exit_code"`
}

// Record is a complete history entry: metadata + findings.
type Record struct {
	Meta     Meta                `json:"meta"`
	Findings []*finding.Finding  `json:"findings"`
}

// Short returns the short identifier (the 4-char random suffix) for
// human display. List subcommand uses this for compact tables.
func (r Record) Short() string {
	parts := strings.SplitN(r.Meta.ID, "_", 2)
	if len(parts) == 2 {
		return parts[1]
	}
	return r.Meta.ID
}

// Store is a directory-backed history store.
type Store struct {
	Dir string
}

// New returns a Store rooted at `dir`. Creates the directory if
// missing. Callers should typically pass ".shipshapesec/history".
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", dir, err)
	}
	return &Store{Dir: dir}, nil
}

// Save writes a new record to disk. ID and Timestamp are filled in
// when zero. Returns the persisted Record with all fields populated.
func (s *Store) Save(rec Record) (Record, error) {
	if rec.Meta.Timestamp.IsZero() {
		rec.Meta.Timestamp = time.Now().UTC()
	}
	if rec.Meta.ID == "" {
		rec.Meta.ID = newID(rec.Meta.Timestamp)
	}
	rec.Meta.Summary = ComputeSummary(rec.Findings)
	rec.Meta.Suppressed = countSuppressed(rec.Findings)
	dir := filepath.Join(s.Dir, rec.Meta.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Record{}, fmt.Errorf("mkdir %s: %w", dir, err)
	}
	// Write findings (the data) before meta (the index): a crash between
	// the two then leaves orphaned data that List/Get ignore, rather than
	// an index entry pointing at a missing findings file.
	if err := writeJSON(filepath.Join(dir, "findings.json"), rec.Findings); err != nil {
		return Record{}, err
	}
	if err := writeJSON(filepath.Join(dir, "meta.json"), rec.Meta); err != nil {
		return Record{}, err
	}
	return rec, nil
}

func countSuppressed(findings []*finding.Finding) int {
	n := 0
	for _, f := range findings {
		if f.Suppressed {
			n++
		}
	}
	return n
}

// List returns every record's Meta (no findings), sorted newest first.
func (s *Store) List() ([]Meta, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", s.Dir, err)
	}
	out := make([]Meta, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(s.Dir, e.Name(), "meta.json")
		m, err := readMeta(path)
		if err != nil {
			continue // ignore busted entries
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out, nil
}

// Get returns the full Record for `id`.
func (s *Store) Get(id string) (Record, error) {
	dir := filepath.Join(s.Dir, id)
	m, err := readMeta(filepath.Join(dir, "meta.json"))
	if err != nil {
		return Record{}, err
	}
	var findings []*finding.Finding
	if err := readJSON(filepath.Join(dir, "findings.json"), &findings); err != nil {
		return Record{}, err
	}
	return Record{Meta: m, Findings: findings}, nil
}

// Resolve takes a "ref" (e.g., "latest", "latest~1", or a short-ID
// prefix) and returns the matching Meta. Errors when no match or
// ambiguous.
func (s *Store) Resolve(ref string) (Meta, error) {
	list, err := s.List()
	if err != nil {
		return Meta{}, err
	}
	if len(list) == 0 {
		return Meta{}, errors.New("history is empty")
	}
	switch {
	case ref == "" || ref == "latest":
		return list[0], nil
	case strings.HasPrefix(ref, "latest~"):
		n, err := strconv.Atoi(strings.TrimPrefix(ref, "latest~"))
		if err != nil || n < 0 {
			return Meta{}, fmt.Errorf("invalid history offset: %q", ref)
		}
		if n >= len(list) {
			return Meta{}, fmt.Errorf("history only has %d entries; latest~%d is out of range", len(list), n)
		}
		return list[n], nil
	}
	// Otherwise: try short-ID prefix or exact ID match.
	var matches []Meta
	for _, m := range list {
		if m.ID == ref {
			return m, nil
		}
		short := shortOf(m.ID)
		if strings.HasPrefix(short, ref) || strings.HasPrefix(m.ID, ref) {
			matches = append(matches, m)
		}
	}
	switch len(matches) {
	case 0:
		return Meta{}, fmt.Errorf("no run matches %q", ref)
	case 1:
		return matches[0], nil
	default:
		ids := make([]string, len(matches))
		for i, m := range matches {
			ids[i] = m.ID
		}
		return Meta{}, fmt.Errorf("ambiguous ref %q matches: %s", ref, strings.Join(ids, ", "))
	}
}

// Latest is a convenience for Resolve("latest").
func (s *Store) Latest() (Record, error) {
	m, err := s.Resolve("latest")
	if err != nil {
		return Record{}, err
	}
	return s.Get(m.ID)
}

// Prune removes runs whose Timestamp is before `cutoff`. Returns the
// count of removed entries.
func (s *Store) Prune(cutoff time.Time) (int, error) {
	list, err := s.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, m := range list {
		if m.Timestamp.Before(cutoff) {
			if err := os.RemoveAll(filepath.Join(s.Dir, m.ID)); err != nil {
				return n, fmt.Errorf("remove %s: %w", m.ID, err)
			}
			n++
		}
	}
	return n, nil
}

// ComputeSummary builds a Summary from a slice of findings. Suppressed
// findings still contribute to Total but ExitCode/MaxSeverity are
// computed from unsuppressed only.
func ComputeSummary(findings []*finding.Finding) Summary {
	by := map[severity.Level]int{
		severity.Info: 0, severity.Low: 0, severity.Medium: 0,
		severity.High: 0, severity.Critical: 0,
	}
	for _, f := range findings {
		if !f.Suppressed && severity.IsValid(f.Severity) {
			by[f.Severity]++
		}
	}
	var unsuppressed []severity.Level
	for _, f := range findings {
		if !f.Suppressed {
			unsuppressed = append(unsuppressed, f.Severity)
		}
	}
	max := severity.Max(unsuppressed)
	return Summary{
		Total:       len(findings),
		BySeverity:  by,
		MaxSeverity: max,
		ExitCode:    severity.ExitCode(max),
	}
}

// ---------------------------------------------------------------------------
// helpers

var idTimestampLayout = "20060102T150405Z"

func newID(ts time.Time) string {
	return ts.UTC().Format(idTimestampLayout) + "_" + randHex(4)
}

func shortOf(id string) string {
	parts := strings.SplitN(id, "_", 2)
	if len(parts) == 2 {
		return parts[1]
	}
	return id
}

// validID is for tests / future filters; runs not matching the layout
// are still loadable but shouldn't be auto-generated by us.
var validID = regexp.MustCompile(`^\d{8}T\d{6}Z_[a-f0-9]+$`)

func randHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", path, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

func readMeta(path string) (Meta, error) {
	var m Meta
	if err := readJSON(path, &m); err != nil {
		return Meta{}, err
	}
	return m, nil
}
