// Package suppress maintains the "accepted findings" baseline.
// Operators add a fingerprint to the baseline when they've decided a
// finding is a known issue / false positive / WONTFIX; the runner
// then excludes those findings from the exit-code computation while
// still reporting them in the JSON output (marked Suppressed: true).
//
// On-disk layout: a single .shipshapesec/baseline.json with the
// shape below. Editable by hand or via the `shipshapesec suppress`
// subcommands.
package suppress

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"shipshapesec/internal/finding"
)

// Entry is one suppressed fingerprint with metadata.
type Entry struct {
	Fingerprint string    `json:"fingerprint"`
	Reason      string    `json:"reason,omitempty"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by,omitempty"`
	// Title is a snapshot of the finding's title at suppression
	// time. Purely informational so `suppress list` can render a
	// human-readable line; never used for matching.
	Title string `json:"title,omitempty"`
}

// Baseline is the full list of suppressions. The JSON shape is a
// {"entries": [...]} object rather than a bare array so future
// metadata (version, last-edited, etc.) can be added without
// breaking compatibility.
type Baseline struct {
	Entries []Entry `json:"entries"`
}

// Load reads `path` and returns the baseline. A missing file is not
// an error — returns an empty Baseline so callers can always apply
// it. Malformed JSON returns an error.
func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return &Baseline{}, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &b, nil
}

// Save atomically writes the baseline to `path` (write to a tmp file
// + rename), with mode 0644. The directory is created if missing.
func (b *Baseline) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmp, path, err)
	}
	return nil
}

// Has reports whether `fp` is in the baseline.
func (b *Baseline) Has(fp string) bool {
	for _, e := range b.Entries {
		if e.Fingerprint == fp {
			return true
		}
	}
	return false
}

// Get returns the entry matching `fp`, or nil.
func (b *Baseline) Get(fp string) *Entry {
	for i := range b.Entries {
		if b.Entries[i].Fingerprint == fp {
			return &b.Entries[i]
		}
	}
	return nil
}

// Add inserts or updates `entry`. If the fingerprint already exists,
// the existing entry is replaced (so the reason / AddedAt refresh).
// Returns true when a new entry was added, false when an existing
// one was updated.
func (b *Baseline) Add(entry Entry) bool {
	for i, e := range b.Entries {
		if e.Fingerprint == entry.Fingerprint {
			b.Entries[i] = entry
			return false
		}
	}
	b.Entries = append(b.Entries, entry)
	return true
}

// Remove deletes the entry matching `fp`. Returns true if a removal
// happened, false if no match.
func (b *Baseline) Remove(fp string) bool {
	for i, e := range b.Entries {
		if e.Fingerprint == fp {
			b.Entries = append(b.Entries[:i], b.Entries[i+1:]...)
			return true
		}
	}
	return false
}

// Sorted returns a copy of Entries sorted by AddedAt (oldest first).
// Useful for stable rendering.
func (b *Baseline) Sorted() []Entry {
	out := make([]Entry, len(b.Entries))
	copy(out, b.Entries)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].AddedAt.Before(out[j].AddedAt)
	})
	return out
}

// Apply marks every finding whose fingerprint matches an entry in
// the baseline as Suppressed. Returns the count of findings that
// flipped from unsuppressed to suppressed in this call (useful for
// "N suppressed" lines in summaries).
func Apply(b *Baseline, findings []*finding.Finding) int {
	if b == nil || len(b.Entries) == 0 {
		return 0
	}
	set := make(map[string]bool, len(b.Entries))
	for _, e := range b.Entries {
		set[e.Fingerprint] = true
	}
	n := 0
	for _, f := range findings {
		if set[f.Fingerprint] && !f.Suppressed {
			f.Suppressed = true
			n++
		}
	}
	return n
}

// Unsuppressed returns the subset of findings whose Suppressed flag
// is false. Used by the runner when computing exit code so accepted
// findings don't fail CI.
func Unsuppressed(findings []*finding.Finding) []*finding.Finding {
	out := make([]*finding.Finding, 0, len(findings))
	for _, f := range findings {
		if !f.Suppressed {
			out = append(out, f)
		}
	}
	return out
}
