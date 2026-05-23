package static

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

func TestAnalyzeCORSReflectedWithCreds(t *testing.T) {
	spec := AnalyzeCORSResponse(attackerOrigin, "true")
	if spec.Severity != severity.High {
		t.Errorf("severity = %q; want high", spec.Severity)
	}
	if !strings.Contains(spec.Title, "credentials") {
		t.Errorf("title = %q", spec.Title)
	}
}

func TestAnalyzeCORSReflectedWithoutCreds(t *testing.T) {
	spec := AnalyzeCORSResponse(attackerOrigin, "")
	if spec.Severity != severity.Medium {
		t.Errorf("severity = %q; want medium", spec.Severity)
	}
}

func TestAnalyzeCORSWildcardCreds(t *testing.T) {
	spec := AnalyzeCORSResponse("*", "true")
	if spec.Severity != severity.Low {
		t.Errorf("severity = %q; want low", spec.Severity)
	}
}

func TestAnalyzeCORSClean(t *testing.T) {
	spec := AnalyzeCORSResponse("", "")
	if spec.Severity != severity.None {
		t.Errorf("clean server should produce no spec; got %+v", spec)
	}
}

func TestAnalyzeCSPMissing(t *testing.T) {
	specs := AnalyzeCSP("")
	if len(specs) != 1 || specs[0].Severity != severity.Medium {
		t.Errorf("missing CSP should produce 1 medium spec; got %+v", specs)
	}
}

func TestAnalyzeCSPUnsafeInline(t *testing.T) {
	specs := AnalyzeCSP("default-src 'self'; script-src 'self' 'unsafe-inline'; report-uri /csp")
	titles := specTitles(specs)
	if !slices.Contains(titles, "script-src allows 'unsafe-inline'") {
		t.Errorf("expected unsafe-inline spec; got %v", titles)
	}
}

func TestAnalyzeCSPMissingReportURI(t *testing.T) {
	specs := AnalyzeCSP("default-src 'self'; script-src 'self'")
	titles := specTitles(specs)
	if !slices.Contains(titles, "no report-uri or report-to directive") {
		t.Errorf("expected no-report-uri spec; got %v", titles)
	}
}

func specTitles(specs []CSPSpec) []string {
	out := make([]string, len(specs))
	for i, s := range specs {
		out[i] = s.Title
	}
	return out
}

func TestAnalyzeSecurityHeadersAllMissing(t *testing.T) {
	specs := AnalyzeSecurityHeaders(nil)
	got := headerTitles(specs)
	want := []string{
		"X-Frame-Options missing or weak",
		"X-Content-Type-Options missing",
		"Strict-Transport-Security missing",
		"Referrer-Policy missing or too permissive",
		"Permissions-Policy missing",
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("expected %q in titles; got %v", w, got)
		}
	}
}

func TestAnalyzeSecurityHeadersStrictQuiet(t *testing.T) {
	specs := AnalyzeSecurityHeaders(map[string]string{
		"x-frame-options":           "DENY",
		"x-content-type-options":    "nosniff",
		"strict-transport-security": "max-age=63072000; includeSubDomains",
		"referrer-policy":           "strict-origin",
		"permissions-policy":        "camera=()",
	})
	if len(specs) != 0 {
		t.Errorf("strict server should yield no specs; got: %v", headerTitles(specs))
	}
}

func headerTitles(specs []HeaderSpec) []string {
	out := make([]string, len(specs))
	for i, s := range specs {
		out[i] = s.Title
	}
	return out
}

func TestClassifyRateLimitNo429HighOnLogin(t *testing.T) {
	c := ClassifyRateLimit(map[int]int{200: 100}, 100, true)
	if c.Severity != severity.High {
		t.Errorf("severity = %q; want high", c.Severity)
	}
}

func TestClassifyRateLimitNo429MediumOnNonLogin(t *testing.T) {
	c := ClassifyRateLimit(map[int]int{200: 100}, 100, false)
	if c.Severity != severity.Medium {
		t.Errorf("severity = %q; want medium", c.Severity)
	}
}

func TestClassifyRateLimitHealthy(t *testing.T) {
	c := ClassifyRateLimit(map[int]int{200: 20, 429: 80}, 100, true)
	if c.Severity != severity.None {
		t.Errorf("healthy rate limiter should not surface; got %+v", c)
	}
}

func TestAnalyzeErrorBodyStackTrace(t *testing.T) {
	body := "Error: oops\n    at /Users/dev/app/server.ts:10\n    at handler"
	hits := AnalyzeErrorBody(body)
	if len(hits) == 0 {
		t.Fatal("expected hits")
	}
	gotMarkers := make([]string, len(hits))
	for i, h := range hits {
		gotMarkers[i] = h.Marker
	}
	if !slices.Contains(gotMarkers, "filesystem stack-trace path") {
		t.Errorf("expected filesystem path marker; got %v", gotMarkers)
	}
}

func TestAnalyzeErrorBodyDatabaseError(t *testing.T) {
	body := `{"error":"PostgresError: syntax error at or near \"SELECT\""}`
	hits := AnalyzeErrorBody(body)
	gotMarkers := make([]string, len(hits))
	for i, h := range hits {
		gotMarkers[i] = h.Marker
	}
	if !slices.Contains(gotMarkers, "database error text") {
		t.Errorf("expected database marker; got %v", gotMarkers)
	}
}

func TestAnalyzeErrorBodyCleanQuiet(t *testing.T) {
	hits := AnalyzeErrorBody(`{"message":"not found"}`)
	if len(hits) != 0 {
		t.Errorf("clean body should produce no hits; got %v", hits)
	}
}

func TestScanFileForSecretsFlagsStripe(t *testing.T) {
	hits := ScanFileForSecrets("/tmp/x.js", `const key = "sk-`+strings.Repeat("a", 35)+`";`)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit; got %d", len(hits))
	}
	if !strings.HasPrefix(hits[0].Match, "sk-a") {
		t.Errorf("match prefix wrong: %q", hits[0].Match)
	}
	if !strings.Contains(hits[0].Match, "REDACTED") {
		t.Errorf("expected redaction; got %q", hits[0].Match)
	}
}

func TestScanFileForSecretsSkipsComments(t *testing.T) {
	contents := `// const key = "sk-` + strings.Repeat("a", 35) + `";`
	hits := ScanFileForSecrets("/tmp/x.js", contents)
	if len(hits) != 0 {
		t.Errorf("comment line should be skipped; got %v", hits)
	}
}

func TestScanFileForLogLeaksFlagsToken(t *testing.T) {
	contents := `
console.log("login", { token: tokenValue });
// console.log("safe", "metadata");
console.error("got", credentials);
`
	hits := ScanFileForLogLeaks("/tmp/x.ts", contents)
	if len(hits) != 2 {
		t.Errorf("expected 2 hits; got %d (%v)", len(hits), hits)
	}
}

func TestTestSecretsExposureSkipsWhenDistMissing(t *testing.T) {
	rc := probes.RunContext{
		Cfg: config.Config{ShipDir: t.TempDir()},
	}
	got := testSecretsExposure(context.Background(), rc)
	if len(got) != 1 || got[0].Severity != severity.Info {
		t.Errorf("expected single info skip; got %v", titlesOf(got))
	}
}

func TestTestServerLogLeakFindsHits(t *testing.T) {
	ship := t.TempDir()
	src := filepath.Join(ship, "api", "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "logs.ts"),
		[]byte(`console.error("got", token);`), 0o644); err != nil {
		t.Fatal(err)
	}
	rc := probes.RunContext{Cfg: config.Config{ShipDir: ship}}
	got := testServerLogLeak(context.Background(), rc)
	if len(got) == 0 {
		t.Fatal("expected a log-leak finding")
	}
	if got[0].Severity != severity.Medium {
		t.Errorf("severity = %q", got[0].Severity)
	}
}

func TestRunSubtestsAgainstMockServer(t *testing.T) {
	// Server with a sketchy CORS + missing CSP + missing headers
	// and a verbose error endpoint.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		switch r.URL.Path {
		case "/api/health":
			w.WriteHeader(200)
		case "/":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html></html>"))
		default:
			w.WriteHeader(500)
			_, _ = w.Write([]byte("Error: server fail\n    at /Users/x/app.ts:1"))
		}
	}))
	defer srv.Close()

	rc := probes.RunContext{
		Cfg:  config.Config{Target: srv.URL, ShipDir: t.TempDir()},
		HTTP: httpclient.New(),
	}

	out, err := Probe{}.Run(context.Background(), rc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	titles := titlesOf(out)
	for _, want := range []string{
		"CORS:",
		"CSP:",
		"Header:",
		"Verbose-error:",
	} {
		found := false
		for _, ti := range titles {
			if strings.HasPrefix(ti, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected a title with prefix %q; titles=%v", want, titles)
		}
	}
}

func titlesOf(fs []*finding.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Title
	}
	return out
}
