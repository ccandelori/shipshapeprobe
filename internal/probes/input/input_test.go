package input

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

func TestPayloadReflected(t *testing.T) {
	if !PayloadReflected("<html><script>x</script></html>", "<script>x</script>") {
		t.Error("expected raw payload to reflect")
	}
	if PayloadReflected("&lt;script&gt;x&lt;/script&gt;", "<script>x</script>") {
		t.Error("encoded reflection should NOT match raw payload")
	}
	if PayloadReflected("", "x") || PayloadReflected("y", "") {
		t.Error("empty body or payload should not match")
	}
}

func TestSQLErrorDetected(t *testing.T) {
	if !SQLErrorDetected(`{"error":"syntax error at or near \"SELECT\""}`) {
		t.Error("expected detection")
	}
	if SQLErrorDetected("{}") {
		t.Error("empty json should not match")
	}
}

func TestTimingAnomaly(t *testing.T) {
	if !TimingAnomaly(2500) {
		t.Error("2500 should trip threshold")
	}
	if TimingAnomaly(100) {
		t.Error("100 should not trip")
	}
}

func TestSubstitutePayloadDeep(t *testing.T) {
	tpl := map[string]any{
		"content": map[string]any{
			"content": []any{
				map[string]any{
					"type": "text",
					"text": "__PAYLOAD__",
				},
			},
		},
	}
	out := SubstitutePayload(tpl, "X").(map[string]any)
	inner := out["content"].(map[string]any)["content"].([]any)[0].(map[string]any)
	if inner["text"] != "X" {
		t.Errorf("payload not substituted: %v", out)
	}
}

func TestPlacePayloadWithFieldPath(t *testing.T) {
	ep := WritableEndpoint{
		BodyTemplate: map[string]any{
			"content": map[string]any{
				"content": []any{
					map[string]any{
						"text": "",
					},
				},
			},
		},
		Fields:     []string{"text"},
		FieldPaths: map[string][]any{"text": {"content", "content", 0, "text"}},
	}
	body := PlacePayload(ep, "text")
	got := body["content"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"]
	if got != "__PAYLOAD__" {
		t.Errorf("expected placeholder; got %v", got)
	}
}

func TestServerErrorThresholds(t *testing.T) {
	if !ServerError(500) || !ServerError(599) {
		t.Error("5xx range should match")
	}
	if ServerError(502) || ServerError(503) {
		t.Error("502/503 are excluded")
	}
	if ServerError(200) || ServerError(404) {
		t.Error("non-5xx should not match")
	}
}

func TestRunSkipsWithoutSession(t *testing.T) {
	rc := probes.RunContext{
		Cfg:  config.Config{Target: "http://example.invalid"},
		HTTP: httpclient.New(),
	}
	out, err := Probe{}.Run(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("expected at least the bootstrap-skip finding")
	}
	if out[0].Severity != severity.High {
		t.Errorf("first finding should be the :high coverage-loss skip; got %q", out[0].Severity)
	}
}

func TestReflectedXSSAgainstMockServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Echo q + type back verbatim.
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>" + r.URL.RawQuery + r.URL.Path + "</html>"))
	}))
	defer srv.Close()

	rc := probes.RunContext{
		Cfg:  config.Config{Target: srv.URL},
		HTTP: httpclient.New(),
	}
	out := runReflectedXSS(context.Background(), rc)
	if len(out) == 0 {
		t.Fatal("expected reflected XSS findings")
	}
	titles := titlesOf(out)
	for _, ti := range titles {
		if !strings.HasPrefix(ti, "Reflected XSS in") {
			t.Errorf("unexpected title: %q", ti)
		}
	}
}

func TestStoredXSSAgainstMockServer(t *testing.T) {
	// Simulate Ship's POST /api/documents → returns id; GET echoes payload.
	type stored struct{ payload string }
	var saved stored
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/documents") {
			body := readJSON(r)
			if title, ok := body["title"].(string); ok && title != "" {
				saved.payload = title
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"doc-1"}`))
			return
		}
		if r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/api/documents/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"doc-1","title":"` + saved.payload + `"}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	rc := probes.RunContext{
		Cfg:        config.Config{Target: srv.URL},
		HTTP:       httpclient.New(),
		SessionJar: httpclient.NewJar(),
	}
	out := runStoredXSS(context.Background(), rc)
	if len(out) == 0 {
		t.Fatal("expected stored XSS finding")
	}
	gotTitle := false
	for _, f := range out {
		if strings.HasPrefix(f.Title, "Stored XSS reflected un-encoded") {
			gotTitle = true
		}
		if f.Severity != severity.High {
			t.Errorf("severity = %q; want high", f.Severity)
		}
	}
	if !gotTitle {
		t.Errorf("titles = %v", titlesOf(out))
	}
}

func TestLengthAcceptsTreatsLargePayloadAsLow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"doc-1"}`))
	}))
	defer srv.Close()

	rc := probes.RunContext{
		Cfg:        config.Config{Target: srv.URL},
		HTTP:       httpclient.New(),
		SessionJar: httpclient.NewJar(),
	}
	out := runLength(context.Background(), rc)
	var sawLow bool
	for _, f := range out {
		if f.Severity == severity.Low && strings.Contains(f.Title, "1048576-byte") {
			sawLow = true
		}
	}
	if !sawLow {
		t.Errorf("expected a 1MB low finding; got titles=%v", titlesOf(out))
	}
}

func TestLength500ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			body := readJSON(r)
			// Trigger 500 for any large title.
			if t, ok := body["title"].(string); ok && len(t) > 50000 {
				w.WriteHeader(500)
				_, _ = w.Write([]byte("Error: too big\n    at /Users/dev/app.ts:1"))
				return
			}
		}
		_, _ = w.Write([]byte(`{"id":"x"}`))
	}))
	defer srv.Close()

	rc := probes.RunContext{
		Cfg:        config.Config{Target: srv.URL},
		HTTP:       httpclient.New(),
		SessionJar: httpclient.NewJar(),
	}
	out := runLength(context.Background(), rc)
	saw500 := false
	for _, f := range out {
		if strings.Contains(f.Title, "Server 500") {
			saw500 = true
			if f.Severity != severity.Medium {
				t.Errorf("severity = %q; want medium", f.Severity)
			}
		}
	}
	if !saw500 {
		t.Errorf("expected 500 finding; got %v", titlesOf(out))
	}
}

func readJSON(r *http.Request) map[string]any {
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	return out
}

func titlesOf(fs []*finding.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Title
	}
	return out
}

func TestWritableEndpointsCatalogue(t *testing.T) {
	// Sanity: each entry has Method, Path, BodyTemplate, Fields.
	for _, ep := range WritableEndpoints {
		if ep.Method == "" || ep.Path == "" || len(ep.Fields) == 0 {
			t.Errorf("incomplete endpoint: %+v", ep)
		}
		if ep.Kind == "update" && ep.PathTemplate == "" {
			t.Errorf("update endpoint missing PathTemplate: %+v", ep)
		}
	}
	// Sanity: there's at least one entry per kind.
	kinds := map[string]bool{}
	for _, ep := range WritableEndpoints {
		kinds[ep.Kind] = true
	}
	if !kinds["create"] || !kinds["update"] {
		t.Errorf("expected both create and update kinds; got %v", kinds)
	}
}

func TestReflectedEndpointsCatalogue(t *testing.T) {
	if len(ReflectedEndpoints) < 2 {
		t.Errorf("expected multiple reflected endpoints; got %d", len(ReflectedEndpoints))
	}
	styles := map[string]bool{}
	for _, ep := range ReflectedEndpoints {
		styles[ep.Style] = true
	}
	if !slices.Contains([]string{"query"}, "query") {
		t.Error("static check")
	}
	if !styles["query"] || !styles["path"] {
		t.Errorf("expected both styles; got %v", styles)
	}
}
