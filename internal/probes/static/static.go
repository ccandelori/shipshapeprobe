// Package static is the "static review" probe: passive HTTP checks
// (CORS / CSP / adjacent security headers / verbose error bodies /
// rate-limit burst on sensitive endpoints) + filesystem scans
// (client-bundle secrets, server log statements that interpolate
// sensitive variable names, committed log/report artifacts that
// embed credentials).
//
// Title prefixes are load-bearing — the markdown report's deliverable
// table routes :static-review findings to rows by case-insensitive
// substring match against (title + " " + description), so don't
// rename "CORS:", "CSP:", "Header:", "Secret:", "Rate-limit:", or
// "Verbose-error:" without bumping the report writer's needles.
package static

import (
	"context"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/probes"
)

// Probe satisfies probes.Probe.
type Probe struct{}

func (p Probe) Category() finding.Category { return finding.CategoryStaticReview }

func init() { probes.Register(Probe{}) }

// Run executes every sub-test in turn. A sub-test that errors is
// converted into a single :info finding so the report records the
// gap rather than failing the whole probe.
func (p Probe) Run(ctx context.Context, rc probes.RunContext) ([]*finding.Finding, error) {
	var out []*finding.Finding
	subtests := []struct {
		name string
		fn   func(context.Context, probes.RunContext) []*finding.Finding
	}{
		{"test-cors", testCORS},
		{"test-csp", testCSP},
		{"test-security-headers", testSecurityHeaders},
		{"test-secrets-exposure", testSecretsExposure},
		{"test-server-log-leak", testServerLogLeak},
		{"test-committed-artifacts-secrets", testCommittedArtifactsSecrets},
		{"test-rate-limiting", testRateLimiting},
		{"test-error-verbosity", testErrorVerbosity},
	}
	for _, st := range subtests {
		out = append(out, safelyRun(ctx, rc, st.name, st.fn)...)
	}
	// Drop invalid findings (defensive — the helpers should already
	// reject these, but a misuse upstream shouldn't blow up the run).
	keep := make([]*finding.Finding, 0, len(out))
	for _, f := range out {
		if finding.IsValid(f) {
			keep = append(keep, f)
		}
	}
	return keep, nil
}

func safelyRun(
	ctx context.Context,
	rc probes.RunContext,
	name string,
	fn func(context.Context, probes.RunContext) []*finding.Finding,
) (out []*finding.Finding) {
	defer func() {
		if r := recover(); r != nil {
			out = []*finding.Finding{
				finding.MustNew(finding.Finding{
					Category:       finding.CategoryStaticReview,
					Title:          "Static-review sub-test crashed: " + name,
					Severity:       "info",
					Description:    "The " + name + " sub-test panicked: " + sprint(r),
					Recommendation: "Inspect the probe logs; the underlying target may be unreachable.",
				}),
			}
		}
	}()
	return fn(ctx, rc)
}

func sprint(v any) string {
	return formatAny(v)
}
