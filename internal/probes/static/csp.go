package static

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

// hstsMinSeconds is 6 months (per the spec).
const hstsMinSeconds = 60 * 60 * 24 * 30 * 6

// Referrer-Policy values that are "strict-origin-when-cross-origin or
// stricter" per the spec.
var referrerAllowed = map[string]bool{
	"no-referrer":                     true,
	"same-origin":                     true,
	"strict-origin":                   true,
	"strict-origin-when-cross-origin": true,
}

// ParseCSP parses a Content-Security-Policy header into a directive
// map. Source tokens are kept verbatim (with surrounding quotes) so
// callers can substring-search for "unsafe-inline" etc.
func ParseCSP(csp string) map[string][]string {
	if strings.TrimSpace(csp) == "" {
		return nil
	}
	out := map[string][]string{}
	for _, dir := range strings.Split(csp, ";") {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		parts := strings.Fields(dir)
		if len(parts) == 0 {
			continue
		}
		name := strings.ToLower(parts[0])
		out[name] = parts[1:]
	}
	return out
}

func cspHasToken(parsed map[string][]string, directive, token string) bool {
	low := strings.ToLower(token)
	for _, v := range parsed[directive] {
		if strings.ToLower(v) == low {
			return true
		}
	}
	return false
}

// CSPSpec is one CSP-related issue.
type CSPSpec struct {
	Severity    severity.Level
	Title       string
	Description string
	Evidence    map[string]any
}

// AnalyzeCSP returns the list of issues found in a CSP header. Empty
// header → one :medium "missing" spec; otherwise the directive checks.
func AnalyzeCSP(cspHeader string) []CSPSpec {
	if strings.TrimSpace(cspHeader) == "" {
		return []CSPSpec{{
			Severity:    severity.Medium,
			Title:       "Content-Security-Policy header missing",
			Description: "No Content-Security-Policy header on the document response. Without CSP, injected scripts run with no allow-list constraints.",
			Evidence:    map[string]any{"header": nil},
		}}
	}
	parsed := ParseCSP(cspHeader)
	var out []CSPSpec
	if cspHasToken(parsed, "script-src", "'unsafe-inline'") {
		out = append(out, CSPSpec{
			Severity:    severity.Medium,
			Title:       "script-src allows 'unsafe-inline'",
			Description: "'unsafe-inline' in script-src defeats CSP's primary XSS mitigation; any injected <script> tag executes.",
			Evidence:    map[string]any{"script-src": parsed["script-src"]},
		})
	}
	if cspHasToken(parsed, "style-src", "'unsafe-inline'") {
		out = append(out, CSPSpec{
			Severity:    severity.Medium,
			Title:       "style-src allows 'unsafe-inline'",
			Description: "'unsafe-inline' in style-src enables CSS exfiltration vectors and undermines the policy's intent.",
			Evidence:    map[string]any{"style-src": parsed["style-src"]},
		})
	}
	if cspHasToken(parsed, "script-src", "'unsafe-eval'") || cspHasToken(parsed, "default-src", "'unsafe-eval'") {
		out = append(out, CSPSpec{
			Severity:    severity.Medium,
			Title:       "policy allows 'unsafe-eval'",
			Description: "'unsafe-eval' permits eval() and equivalent dynamic code paths; payloads that reach them bypass the rest of CSP.",
			Evidence:    map[string]any{"script-src": parsed["script-src"]},
		})
	}
	if _, ok := parsed["default-src"]; !ok {
		out = append(out, CSPSpec{
			Severity:    severity.Low,
			Title:       "no default-src directive",
			Description: "Without default-src, directives that aren't listed inherit nothing and fall open. Set a restrictive default-src ('self' or 'none').",
			Evidence:    map[string]any{"directives": directiveNames(parsed)},
		})
	}
	_, hasReportURI := parsed["report-uri"]
	_, hasReportTo := parsed["report-to"]
	if !hasReportURI && !hasReportTo {
		out = append(out, CSPSpec{
			Severity:    severity.Info,
			Title:       "no report-uri or report-to directive",
			Description: "Without a reporting endpoint, CSP violations are invisible. Add report-uri (legacy) or report-to so policy regressions surface.",
			Evidence:    map[string]any{"directives": directiveNames(parsed)},
		})
	}
	return out
}

func directiveNames(parsed map[string][]string) []string {
	names := make([]string, 0, len(parsed))
	for k := range parsed {
		names = append(names, k)
	}
	// Sort for stable output.
	stringsSort(names)
	return names
}

func stringsSort(xs []string) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j-1] > xs[j]; j-- {
			xs[j], xs[j-1] = xs[j-1], xs[j]
		}
	}
}

func cspFinding(target string, spec CSPSpec) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryStaticReview,
		Title:       "CSP: " + spec.Title,
		Severity:    spec.Severity,
		Endpoint:    "/",
		Description: spec.Description,
		Repro: []string{
			"curl -i " + target + "/",
			"Inspect Content-Security-Policy header",
		},
		Evidence:       spec.Evidence,
		Recommendation: "Serve a strict default-src 'self' policy, replace 'unsafe-inline' with nonces or hashes, drop 'unsafe-eval', and attach a report-uri or report-to endpoint so violations are observable.",
	})
}

func testCSP(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	resp := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    "GET",
		URL:       rc.Cfg.Target + "/",
		TimeoutMs: 5000,
	})
	specs := AnalyzeCSP(ciHeader(resp.Headers, "content-security-policy"))
	var out []*finding.Finding
	for _, s := range specs {
		out = appendNonNil(out, cspFinding(rc.Cfg.Target, s))
	}
	return out
}

// ---------------------------------------------------------------------------
// Adjacent security headers

// HeaderSpec is one header-related issue.
type HeaderSpec struct {
	Title       string
	Description string
	Evidence    map[string]any
}

var reHSTSMaxAge = regexp.MustCompile(`(?i)max-age\s*=\s*(\d+)`)
var reHSTSSubs = regexp.MustCompile(`(?i)includeSubDomains`)

func parseHSTSMaxAge(hsts string) (int, bool) {
	m := reHSTSMaxAge.FindStringSubmatch(hsts)
	if len(m) < 2 {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

// AnalyzeSecurityHeaders walks the adjacent security headers (X-Frame,
// X-Content-Type, HSTS, Referrer-Policy, Permissions-Policy) and
// returns one HeaderSpec per missing-or-weak header.
func AnalyzeSecurityHeaders(headers map[string]string) []HeaderSpec {
	var out []HeaderSpec

	xfo := ciHeader(headers, "x-frame-options")
	xfoLow := strings.ToLower(strings.TrimSpace(xfo))
	if xfoLow != "deny" && xfoLow != "sameorigin" {
		out = append(out, HeaderSpec{
			Title:       "X-Frame-Options missing or weak",
			Description: fmt.Sprintf("X-Frame-Options should be DENY or SAMEORIGIN; actual: %q. Clickjacking via iframe embedding is otherwise unrestricted.", xfo),
			Evidence:    map[string]any{"x-frame-options": xfo},
		})
	}

	xcto := ciHeader(headers, "x-content-type-options")
	if strings.ToLower(strings.TrimSpace(xcto)) != "nosniff" {
		out = append(out, HeaderSpec{
			Title:       "X-Content-Type-Options missing",
			Description: fmt.Sprintf("X-Content-Type-Options should be 'nosniff'; actual: %q. Without it browsers may MIME-sniff responses into executable types.", xcto),
			Evidence:    map[string]any{"x-content-type-options": xcto},
		})
	}

	hsts := ciHeader(headers, "strict-transport-security")
	if maxAge, ok := parseHSTSMaxAge(hsts); !ok {
		out = append(out, HeaderSpec{
			Title:       "Strict-Transport-Security missing",
			Description: "HSTS is not advertised; a downgrade attack can strip TLS on the next visit.",
			Evidence:    map[string]any{"strict-transport-security": hsts},
		})
	} else if maxAge < hstsMinSeconds {
		out = append(out, HeaderSpec{
			Title: "Strict-Transport-Security max-age too short",
			Description: fmt.Sprintf("HSTS max-age=%d s is below the recommended %d s (6 months).",
				maxAge, hstsMinSeconds),
			Evidence: map[string]any{
				"strict-transport-security": hsts,
				"max-age":                   maxAge,
				"min-required":              hstsMinSeconds,
			},
		})
	} else if !reHSTSSubs.MatchString(hsts) {
		out = append(out, HeaderSpec{
			Title:       "Strict-Transport-Security missing includeSubDomains",
			Description: "HSTS is set but does not include subdomains; subdomains can still be downgraded.",
			Evidence:    map[string]any{"strict-transport-security": hsts},
		})
	}

	ref := ciHeader(headers, "referrer-policy")
	if !referrerAllowed[strings.ToLower(strings.TrimSpace(ref))] {
		out = append(out, HeaderSpec{
			Title: "Referrer-Policy missing or too permissive",
			Description: fmt.Sprintf("Referrer-Policy should be one of {no-referrer, same-origin, strict-origin, strict-origin-when-cross-origin}; actual: %q. Default browser policy leaks the full URL in cross-origin requests.",
				ref),
			Evidence: map[string]any{"referrer-policy": ref},
		})
	}

	perm := ciHeader(headers, "permissions-policy")
	if strings.TrimSpace(perm) == "" {
		out = append(out, HeaderSpec{
			Title:       "Permissions-Policy missing",
			Description: "Permissions-Policy is unset; sensitive browser APIs (camera, microphone, geolocation, etc.) are not constrained by allow-list.",
			Evidence:    map[string]any{"permissions-policy": perm},
		})
	}

	return out
}

func headerFinding(target string, spec HeaderSpec) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryStaticReview,
		Title:       "Header: " + spec.Title,
		Severity:    severity.Low,
		Endpoint:    "/",
		Description: spec.Description + " Findings in this family complement the CSP probe and feed the CORS/CSP audit row.",
		Repro: []string{
			"curl -i " + target + "/",
			"Inspect security-relevant response headers",
		},
		Evidence:       spec.Evidence,
		Recommendation: "Set this header on every HTML response from the API and the static host.",
	})
}

func testSecurityHeaders(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	resp := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    "GET",
		URL:       rc.Cfg.Target + "/",
		TimeoutMs: 5000,
	})
	specs := AnalyzeSecurityHeaders(resp.Headers)
	var out []*finding.Finding
	for _, s := range specs {
		out = appendNonNil(out, headerFinding(rc.Cfg.Target, s))
	}
	return out
}
