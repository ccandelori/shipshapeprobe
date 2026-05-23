// Package probes defines the common contract every probe satisfies
// plus a registry that maps categories to probe instances. Probes
// themselves live in subpackages (auth, deps, input, static, ws).
package probes

import (
	"context"
	"net/http"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
)

// RunContext carries the per-run state a probe needs: the user config,
// an HTTP doer, and any session state the runner has bootstrapped
// before probes start. Fields the bootstrap couldn't populate stay at
// their zero value; probes are expected to degrade gracefully (emit an
// :info skip finding rather than crashing) when their inputs are absent.
type RunContext struct {
	Cfg  config.Config
	HTTP httpclient.Doer

	// Populated by bootstrap, optional for individual probes.
	SessionJar     http.CookieJar
	SessionCookie  string
	CSRFToken      string
	NonAdminJar    http.CookieJar
	NonAdminCookie string
	WSDocID        string
	WSDocType      string
}

// Probe is the universal probe contract. Run executes the probe and
// returns the findings it produced (possibly empty). Errors should be
// rare — probes typically emit an info-level skip finding rather than
// returning an error so the runner produces a complete report.
type Probe interface {
	Category() finding.Category
	Run(ctx context.Context, rc RunContext) ([]*finding.Finding, error)
}

// Registry holds the canonical probe lineup. Display order matters:
// static-review runs last because its rate-limit burst burns the
// server's per-IP budget and would skew earlier probes if reordered.
var displayOrder = []finding.Category{
	finding.CategoryAuth,
	finding.CategoryInput,
	finding.CategoryWebsocket,
	finding.CategoryDeps,
	finding.CategoryStaticReview,
}

// Registry maps category to probe. It's populated by init functions
// in each subpackage via Register. The TUI picker and headless runner
// both read this for the canonical lineup.
var registry = map[finding.Category]Probe{}

// Register adds p to the registry. Re-registering a category replaces
// the previous probe (useful for tests).
func Register(p Probe) {
	registry[p.Category()] = p
}

// Get returns the probe for cat, or nil if none registered.
func Get(cat finding.Category) Probe {
	return registry[cat]
}

// Select returns the probes the runner should execute for cfg. When
// cfg.Only is empty, all registered probes run in display order;
// otherwise only those in cfg.Only run, in display order. Categories
// in cfg.Only that aren't registered are silently dropped (the CLI
// catches unknowns up front).
func Select(cfg config.Config) []Probe {
	set := config.CategorySet(cfg)
	out := make([]Probe, 0, len(displayOrder))
	for _, cat := range displayOrder {
		if !set[cat] {
			continue
		}
		if p := registry[cat]; p != nil {
			out = append(out, p)
		}
	}
	return out
}

// KnownCategories returns the display-order slice for the CLI / picker
// to render. Returns a fresh slice.
func KnownCategories() []finding.Category {
	out := make([]finding.Category, len(displayOrder))
	copy(out, displayOrder)
	return out
}
