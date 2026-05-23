// Package finding is the canonical Finding type plus its categories and
// a small validation helper. Schema is fixed by what the existing
// findings.json deliverable expects — see baseline/findings.json for
// the field layout. Don't rename JSON tags without also bumping the
// audit artifacts.
package finding

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	"shipshapesec/internal/severity"
)

// Category is a probe family. Findings are routed to deliverable rows
// in the markdown report by category.
type Category string

const (
	CategoryAuth         Category = "auth"
	CategoryWebsocket    Category = "websocket"
	CategoryInput        Category = "input"
	CategoryDeps         Category = "deps"
	CategoryStaticReview Category = "static-review"
)

// AllCategories lists the canonical categories. Used by the probe
// registry to enumerate what's runnable.
var AllCategories = []Category{
	CategoryAuth,
	CategoryWebsocket,
	CategoryInput,
	CategoryDeps,
	CategoryStaticReview,
}

var validCategories = func() map[Category]bool {
	m := make(map[Category]bool, len(AllCategories))
	for _, c := range AllCategories {
		m[c] = true
	}
	return m
}()

// IsValidCategory reports whether c is one of the canonical categories.
func IsValidCategory(c Category) bool {
	return validCategories[c]
}

// Finding is one issue surfaced by a probe. JSON tags match the
// existing findings.json schema; do not rename.
//
// Required fields: Category, Title, Severity, Description.
// ID, Timestamp, and Fingerprint are auto-filled by New if zero.
// Endpoint, Repro, Evidence, Recommendation are optional.
//
// Identity model:
//   - ID is unique per run (time-based; changes every run).
//   - Fingerprint is stable across runs — same vulnerability gets
//     the same fingerprint each time. History/diff/suppress
//     operate on Fingerprint, not ID.
//   - Suppressed is set by the runner when the fingerprint matches
//     an entry in the suppression baseline. Suppressed findings
//     are excluded from exit-code computation.
type Finding struct {
	ID             string         `json:"id"`
	Fingerprint    string         `json:"fingerprint"`
	Category       Category       `json:"category"`
	Title          string         `json:"title"`
	Severity       severity.Level `json:"severity"`
	Description    string         `json:"description"`
	Timestamp      string         `json:"timestamp"`
	Endpoint       string         `json:"endpoint,omitempty"`
	Repro          []string       `json:"repro,omitempty"`
	Evidence       any            `json:"evidence,omitempty"`
	Recommendation string         `json:"recommendation,omitempty"`
	Suppressed     bool           `json:"suppressed,omitempty"`
}

// ComputeFingerprint returns the stable identity for a (category,
// title, endpoint) tuple — first 12 hex chars of SHA1. Same input
// → same fingerprint forever. Used to match findings across runs
// for history diffing and suppression.
func ComputeFingerprint(category, title, endpoint string) string {
	h := sha1.New()
	h.Write([]byte(category + "|" + title + "|" + endpoint))
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// ValidationError describes what's wrong with a Finding. The Missing
// slice lists required keys that are absent; the message describes
// invalid-but-present fields.
type ValidationError struct {
	Missing  []string
	Severity string // explanation when severity is non-empty but invalid
	Category string // explanation when category is non-empty but invalid
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("invalid finding: missing=%v severity=%q category=%q",
		e.Missing, e.Severity, e.Category)
}

// Validate returns nil when f is well-formed, or a *ValidationError
// listing the problems. Required fields: Category, Title, Severity,
// Description. Severity and Category, if present, must be valid.
func Validate(f *Finding) error {
	var v ValidationError
	if f.Category == "" {
		v.Missing = append(v.Missing, "category")
	} else if !IsValidCategory(f.Category) {
		v.Category = fmt.Sprintf("unknown category: %q", f.Category)
	}
	if f.Title == "" {
		v.Missing = append(v.Missing, "title")
	}
	if f.Severity == "" {
		v.Missing = append(v.Missing, "severity")
	} else if !severity.IsValid(f.Severity) {
		v.Severity = fmt.Sprintf("unknown severity: %q", f.Severity)
	}
	if f.Description == "" {
		v.Missing = append(v.Missing, "description")
	}
	if len(v.Missing) == 0 && v.Severity == "" && v.Category == "" {
		return nil
	}
	return &v
}

// IsValid is a thin predicate around Validate; convenient for filter
// chains where you don't care about the error structure.
func IsValid(f *Finding) bool {
	return Validate(f) == nil
}

var idCounter atomic.Uint64

// NextID returns a new opaque finding ID. The shape matches the
// previous Clojure implementation's "F-<base36-millis>-<counter>" so
// log/regression artifacts stay grep-able.
func NextID() string {
	n := idCounter.Add(1)
	return "F-" + strconv.FormatInt(time.Now().UnixMilli(), 36) + "-" + strconv.FormatUint(n, 10)
}

// New returns a populated Finding after filling ID, Timestamp, and
// Fingerprint when unset and validating the result. Returns the
// offending error (typed *ValidationError) when the input is
// malformed.
func New(f Finding) (*Finding, error) {
	if f.ID == "" {
		f.ID = NextID()
	}
	if f.Timestamp == "" {
		f.Timestamp = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
	if f.Fingerprint == "" {
		f.Fingerprint = ComputeFingerprint(string(f.Category), f.Title, f.Endpoint)
	}
	if err := Validate(&f); err != nil {
		return nil, err
	}
	return &f, nil
}

// MustNew is New that panics on validation error. Use only when the
// inputs are static (i.e., in tests or compile-time constants); probe
// code should use New and surface the error.
func MustNew(f Finding) *Finding {
	out, err := New(f)
	if err != nil {
		panic(err)
	}
	return out
}

// ErrInvalid is returned by helpers that expect a valid Finding but
// receive one that isn't. The concrete error from Validate carries
// more detail; this is a sentinel for errors.Is checks.
var ErrInvalid = errors.New("invalid finding")
