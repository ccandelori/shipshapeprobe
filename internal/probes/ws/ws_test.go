package ws

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/coder/websocket"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

// wsServer returns a minimal WebSocket server that accepts upgrades
// according to opts. healthy controls /health responses.
type wsServerOpts struct {
	requireCookie  bool
	rejectAll      bool
	dropConnection bool
}

func wsServer(t *testing.T, opts wsServerOpts, healthy *atomic.Bool) (*httptest.Server, string) {
	t.Helper()
	healthy.Store(true)
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if healthy.Load() {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(500)
	})
	mux.HandleFunc("/collaboration/", func(w http.ResponseWriter, r *http.Request) {
		if opts.rejectAll {
			http.Error(w, "rejected", http.StatusUnauthorized)
			return
		}
		if opts.requireCookie && r.Header.Get("Cookie") == "" {
			http.Error(w, "no cookie", http.StatusUnauthorized)
			return
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		if opts.dropConnection {
			_ = c.Close(websocket.StatusInternalError, "boom")
			return
		}
		// Stay open until client closes.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		for {
			_, _, err := c.Read(ctx)
			if err != nil {
				_ = c.CloseNow()
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	u, _ := url.Parse(srv.URL)
	wsURL := "ws://" + u.Host
	return srv, wsURL
}

func TestUnauthConnectionFlagsHigh(t *testing.T) {
	var healthy atomic.Bool
	srv, wsBase := wsServer(t, wsServerOpts{}, &healthy)
	defer srv.Close()

	rc := probes.RunContext{
		Cfg:           config.Config{Target: srv.URL, WS: wsBase},
		HTTP:          httpclient.New(),
		SessionCookie: "session_id=test",
		WSDocID:       "doc-1",
		WSDocType:     "wiki",
	}
	f := testUnauthConnection(context.Background(), rc)
	if f == nil {
		t.Fatal("expected finding when server accepts unauth")
	}
	if f.Severity != severity.High {
		t.Errorf("severity = %q; want high", f.Severity)
	}
}

func TestUnauthConnectionQuietWhenRejected(t *testing.T) {
	var healthy atomic.Bool
	srv, wsBase := wsServer(t, wsServerOpts{rejectAll: true}, &healthy)
	defer srv.Close()
	rc := probes.RunContext{
		Cfg:           config.Config{Target: srv.URL, WS: wsBase},
		HTTP:          httpclient.New(),
		SessionCookie: "session_id=test",
		WSDocID:       "doc-1",
		WSDocType:     "wiki",
	}
	if got := testUnauthConnection(context.Background(), rc); got != nil {
		t.Errorf("expected nil; got: %+v", got)
	}
}

func TestPostTestHealthAttribution(t *testing.T) {
	var healthy atomic.Bool
	srv, wsBase := wsServer(t, wsServerOpts{}, &healthy)
	defer srv.Close()
	rc := probes.RunContext{
		Cfg:  config.Config{Target: srv.URL, WS: wsBase},
		HTTP: httpclient.New(),
	}
	ctx := context.Background()
	okBaseline := HealthResult{OK: true, Status: 200}
	downBaseline := HealthResult{OK: false, Status: 502}

	// The false positive the fix prevents: server already unhealthy at
	// baseline -> a post-test failure is NOT the test's fault.
	healthy.Store(false)
	if _, crashed := postTestHealth(ctx, rc, downBaseline, true); crashed {
		t.Error("must not attribute a crash when the server was already unhealthy at baseline")
	}

	// Test never exercised the server -> not attributable.
	if _, crashed := postTestHealth(ctx, rc, okBaseline, false); crashed {
		t.Error("must not attribute a crash when the test never ran (testRan=false)")
	}

	// Healthy baseline + test ran + sustained post-test failure ->
	// attributable.
	if _, crashed := postTestHealth(ctx, rc, okBaseline, true); !crashed {
		t.Error("sustained post-test failure after a healthy baseline should be attributed")
	}

	// Transient failure that recovers on re-poll -> not attributable.
	healthy.Store(true)
	if _, crashed := postTestHealth(ctx, rc, okBaseline, true); crashed {
		t.Error("a recovered health check should not be attributed as a crash")
	}
}

func TestCrashDetected(t *testing.T) {
	if crashDetected(sendWatchResult{Closed: false}) {
		t.Error("not closed -> no crash")
	}
	if crashDetected(sendWatchResult{Closed: true, CloseCode: 1000}) {
		t.Error("1000 (normal) -> no crash")
	}
	if !crashDetected(sendWatchResult{Closed: true, CloseCode: 1011}) {
		t.Error("1011 -> crash")
	}
}

func TestSecureRejection(t *testing.T) {
	if !secureRejection(ConnectResult{HTTPStatus: 429}) {
		t.Error("429 should be rejection")
	}
	if !secureRejection(ConnectResult{Closed: true, CloseCode: 1008}) {
		t.Error("1008 (policy) should be rejection")
	}
	if secureRejection(ConnectResult{Opened: true, HTTPStatus: 0}) {
		t.Error("open connection is not a rejection")
	}
}

func TestRunWithoutSessionCookieSkips(t *testing.T) {
	rc := probes.RunContext{
		Cfg:  config.Config{Target: "http://example.invalid"},
		HTTP: httpclient.New(),
	}
	out, err := Probe{}.Run(context.Background(), rc)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 || out[0].Severity != severity.High {
		t.Errorf("expected single :high coverage-loss skip; got %v", titlesOf(out))
	}
	if !strings.Contains(out[0].Title, "coverage lost") {
		t.Errorf("title = %q", out[0].Title)
	}
}

func titlesOf(fs []*finding.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Title
	}
	return out
}
