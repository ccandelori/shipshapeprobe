package static

import (
	"context"
	"strings"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

const attackerOrigin = "https://attacker.example"

// CORSSpec is the data returned by AnalyzeCORSResponse. Empty Severity
// signals "no finding".
type CORSSpec struct {
	Severity    severity.Level
	Title       string
	Description string
	ACAO        string
	ACAC        string
}

// AnalyzeCORSResponse is the pure classifier shared by the live test
// and unit tests. Returns the zero CORSSpec when the response is
// clean.
func AnalyzeCORSResponse(acao, acac string) CORSSpec {
	reflected := acao == attackerOrigin
	wildcard := acao == "*"
	creds := strings.EqualFold(strings.TrimSpace(acac), "true")

	switch {
	case reflected && creds:
		return CORSSpec{
			Severity: severity.High,
			Title:    "arbitrary Origin reflected with credentials allowed",
			Description: "Server reflected the attacker-controlled Origin '" +
				attackerOrigin + "' in Access-Control-Allow-Origin AND set " +
				"Access-Control-Allow-Credentials: true. Any attacker page can " +
				"issue authenticated cross-origin requests against this target.",
			ACAO: acao, ACAC: acac,
		}
	case reflected:
		return CORSSpec{
			Severity: severity.Medium,
			Title:    "arbitrary Origin reflected",
			Description: "Server echoed Origin '" + attackerOrigin + "' in " +
				"Access-Control-Allow-Origin without credentials. Without credentials " +
				"this still leaks response data to arbitrary cross-origin pages.",
			ACAO: acao, ACAC: acac,
		}
	case wildcard && creds:
		return CORSSpec{
			Severity: severity.Low,
			Title:    "wildcard origin advertised together with credentials",
			Description: "Server returned Access-Control-Allow-Origin: '*' alongside " +
				"Access-Control-Allow-Credentials: true. Browsers will reject this " +
				"combination, but the configuration signals intent to allow " +
				"credentialed cross-origin requests.",
			ACAO: acao, ACAC: acac,
		}
	default:
		return CORSSpec{}
	}
}

func corsFinding(target string, spec CORSSpec) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryStaticReview,
		Title:       "CORS: " + spec.Title,
		Severity:    spec.Severity,
		Endpoint:    "/api/health",
		Description: spec.Description,
		Repro: []string{
			"curl -i -H 'Origin: " + attackerOrigin + "' " + target + "/api/health",
			"Inspect Access-Control-Allow-Origin and Access-Control-Allow-Credentials",
		},
		Evidence: map[string]any{
			"access-control-allow-origin":      spec.ACAO,
			"access-control-allow-credentials": spec.ACAC,
			"request-origin":                   attackerOrigin,
		},
		Recommendation: "Restrict Access-Control-Allow-Origin to a known allow-list. " +
			"Never reflect the request Origin verbatim. If credentials must be " +
			"sent cross-origin, pair an explicit single origin with " +
			"Access-Control-Allow-Credentials: true (the wildcard '*' is " +
			"incompatible with credentials).",
	})
}

func testCORS(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	resp := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    "GET",
		URL:       rc.Cfg.Target + "/api/health",
		Headers:   map[string]string{"origin": attackerOrigin},
		TimeoutMs: 5000,
	})
	spec := AnalyzeCORSResponse(
		ciHeader(resp.Headers, "access-control-allow-origin"),
		ciHeader(resp.Headers, "access-control-allow-credentials"),
	)
	if spec.Severity == severity.None {
		return nil
	}
	return appendNonNil(nil, corsFinding(rc.Cfg.Target, spec))
}
