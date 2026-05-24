package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

func TestParseLoginFlag(t *testing.T) {
	cases := []struct {
		in       string
		ok       bool
		email    string
		password string
	}{
		{"u:p", true, "u", "p"},
		{"a@b.com:secret", true, "a@b.com", "secret"},
		{"", false, "", ""},
		{":no-email", false, "", ""},
		{"no-colon", false, "", ""},
		{"user:", false, "", ""},
	}
	for _, c := range cases {
		got, ok := ParseLoginFlag(c.in)
		if ok != c.ok {
			t.Errorf("ParseLoginFlag(%q) ok = %v; want %v", c.in, ok, c.ok)
		}
		if ok {
			if got.Email != c.email || got.Password != c.password {
				t.Errorf("ParseLoginFlag(%q) = %+v; want %s/%s", c.in, got, c.email, c.password)
			}
		}
	}
}

func TestResolveCredsFallsBackToDefaults(t *testing.T) {
	got := ResolveAdminCreds(config.Config{})
	if got != DefaultAdminCreds {
		t.Errorf("default admin = %+v; want %+v", got, DefaultAdminCreds)
	}
	got = ResolveNonAdminCreds(config.Config{NonAdminLogin: "alt@x:pw"})
	if got.Email != "alt@x" {
		t.Errorf("non-admin = %+v", got)
	}
}

// loginServer returns an httptest.Server that handles /api/csrf-token
// + /api/auth/login with the canned shape Ship uses.
func loginServer(t *testing.T, opts loginServerOpts) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/csrf-token", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "csrf-sync", Value: "csrf-cookie", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"abc"}`))
	})
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if opts.loginStatus == 0 {
			opts.loginStatus = 200
		}
		if opts.setCookie {
			http.SetCookie(w, &http.Cookie{
				Name:    "session_id",
				Value:   opts.cookieValue,
				Path:    "/",
				Expires: opts.cookieExpires,
				MaxAge:  opts.cookieMaxAge,
			})
		}
		w.WriteHeader(opts.loginStatus)
		_, _ = w.Write([]byte(opts.loginBody))
	})
	if opts.extra != nil {
		opts.extra(mux)
	}
	return httptest.NewServer(mux)
}

type loginServerOpts struct {
	loginStatus   int
	loginBody     string
	setCookie     bool
	cookieValue   string
	cookieMaxAge  int
	cookieExpires time.Time
	extra         func(*http.ServeMux)
}

func TestLoginPopulatesSessionAndCSRF(t *testing.T) {
	srv := loginServer(t, loginServerOpts{
		setCookie:    true,
		cookieValue:  "tok-xyz",
		cookieMaxAge: 900,
	})
	defer srv.Close()

	r := Login(context.Background(), httpclient.New(), srv.URL, DefaultAdminCreds)
	if !r.OK {
		t.Fatalf("Login.OK = false; status=%d err=%v", r.Status, r.Err)
	}
	if r.CSRFToken != "abc" {
		t.Errorf("CSRFToken = %q; want abc", r.CSRFToken)
	}
	if r.TokenCookie == nil || r.TokenCookie.Value != "tok-xyz" {
		t.Errorf("TokenCookie = %+v; want session_id=tok-xyz", r.TokenCookie)
	}
	u, _ := url.Parse(srv.URL)
	if h := httpclient.FormatCookieHeader(r.Jar, u); !strings.Contains(h, "session_id=tok-xyz") {
		t.Errorf("Cookie header missing session_id: %q", h)
	}
}

func TestLoginPreservesCookieAttributes(t *testing.T) {
	// Regression for the false-positive expiry bug: TokenCookie must
	// carry Max-Age/Expires from the Set-Cookie header. Reading it from
	// the cookie jar instead strips every attribute, making
	// tokenExpiryFindings report "missing expiry" on every target.
	srv := loginServer(t, loginServerOpts{
		setCookie:    true,
		cookieValue:  "tok-xyz",
		cookieMaxAge: 900,
	})
	defer srv.Close()

	r := Login(context.Background(), httpclient.New(), srv.URL, DefaultAdminCreds)
	if r.TokenCookie == nil {
		t.Fatal("TokenCookie nil")
	}
	if r.TokenCookie.MaxAge != 900 {
		t.Errorf("TokenCookie.MaxAge = %d; want 900 (attrs must survive, not be stripped by the jar)", r.TokenCookie.MaxAge)
	}
}

func TestTokenExpiryFindingsRespectsMaxAge(t *testing.T) {
	// A cookie with a sane Max-Age yields no expiry finding...
	c := &http.Cookie{Name: "session_id", Value: "x", MaxAge: 900}
	if got := tokenExpiryFindings("http://t", c, "x"); len(got) != 0 {
		t.Errorf("expected no expiry finding for a 900s cookie; got %d", len(got))
	}
	// ...while a cookie with no expiry attributes is flagged.
	c2 := &http.Cookie{Name: "session_id", Value: "x"}
	got := tokenExpiryFindings("http://t", c2, "x")
	if len(got) != 1 || !strings.Contains(got[0].Title, "missing expiry") {
		t.Errorf("expected one missing-expiry finding; got %v", got)
	}
	// A delete signal (Max-Age<0) or an already-past Expires HAS an
	// expiry attribute, so it must NOT be reported as "missing expiry".
	del := &http.Cookie{Name: "session_id", Value: "x", MaxAge: -1}
	if got := tokenExpiryFindings("http://t", del, "x"); len(got) != 0 {
		t.Errorf("delete-cookie (Max-Age<0) should not be flagged; got %v", got)
	}
	past := &http.Cookie{Name: "session_id", Value: "x", Expires: time.Now().Add(-time.Hour)}
	if got := tokenExpiryFindings("http://t", past, "x"); len(got) != 0 {
		t.Errorf("past-Expires cookie should not be flagged as missing expiry; got %v", got)
	}
}

func TestLoginFailureFlagsOK(t *testing.T) {
	srv := loginServer(t, loginServerOpts{
		loginStatus: 401,
		loginBody:   "Unauthorized",
	})
	defer srv.Close()
	r := Login(context.Background(), httpclient.New(), srv.URL, DefaultAdminCreds)
	if r.OK {
		t.Error("Login.OK should be false on 401")
	}
	if r.Status != 401 {
		t.Errorf("Status = %d; want 401", r.Status)
	}
}

func TestBootstrapAdmin(t *testing.T) {
	srv := loginServer(t, loginServerOpts{
		setCookie:    true,
		cookieValue:  "ses",
		cookieMaxAge: 900,
	})
	defer srv.Close()

	s := BootstrapAdmin(context.Background(), httpclient.New(),
		config.Config{Target: srv.URL})
	if s.Err != nil {
		t.Fatalf("BootstrapAdmin err: %v", s.Err)
	}
	if s.Jar == nil {
		t.Fatal("Jar should be populated")
	}
	if !strings.Contains(s.CookieHeader, "session_id=ses") {
		t.Errorf("CookieHeader = %q", s.CookieHeader)
	}
	if s.CSRFToken != "abc" {
		t.Errorf("CSRFToken = %q", s.CSRFToken)
	}
}

func TestRunBootstrapFailureEmitsHigh(t *testing.T) {
	// Server returns 401 on login.
	srv := loginServer(t, loginServerOpts{
		loginStatus: 401,
	})
	defer srv.Close()

	rc := probes.RunContext{
		Cfg:  config.Config{Target: srv.URL},
		HTTP: httpclient.New(),
	}
	got, err := Probe{}.Run(context.Background(), rc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 coverage-loss finding; got %d", len(got))
	}
	if got[0].Severity != severity.High {
		t.Errorf("severity = %q; want high (lost authenticated coverage)", got[0].Severity)
	}
	if !strings.Contains(got[0].Title, "could not bootstrap") {
		t.Errorf("title = %q", got[0].Title)
	}
}

func TestRunHappyPathFindsUnauthRoutes(t *testing.T) {
	srv := loginServer(t, loginServerOpts{
		setCookie:    true,
		cookieValue:  "abcdef01234567890123456789abcdef", // 32 hex; ~128 bits entropy
		cookieMaxAge: 900,
		extra: func(mux *http.ServeMux) {
			// All protected routes return 200 unauthenticated.
			for _, p := range []string{
				"/api/auth/me", "/api/documents", "/api/issues",
				"/api/projects", "/api/programs", "/api/weeks",
				"/api/team", "/api/workspaces", "/api/admin/users",
				"/api/dashboard", "/api/accountability/action-items",
			} {
				mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(200)
					_, _ = w.Write([]byte("leaked"))
				})
			}
		},
	})
	defer srv.Close()

	rc := probes.RunContext{
		Cfg:  config.Config{Target: srv.URL},
		HTTP: httpclient.New(),
	}
	got, err := Probe{}.Run(context.Background(), rc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	gotEndpoints := map[string]bool{}
	for _, f := range got {
		if strings.HasPrefix(f.Title, "Unauthenticated") {
			gotEndpoints[f.Endpoint] = true
			if f.Severity != severity.High {
				t.Errorf("unauth route severity = %q; want high", f.Severity)
			}
		}
	}
	if !gotEndpoints["/api/admin/users"] {
		t.Error("expected /api/admin/users in findings")
	}
	if len(gotEndpoints) < 5 {
		t.Errorf("expected most protected routes flagged; got %d", len(gotEndpoints))
	}
}

func TestPrivilegeEscalationSkipWithoutNonAdminJar(t *testing.T) {
	out := privilegeEscalationFindings(context.Background(), httpclient.New(),
		"http://example.invalid", nil)
	if len(out) != 1 {
		t.Fatalf("expected 1 :info; got %d", len(out))
	}
	if out[0].Severity != severity.Info {
		t.Errorf("severity = %q", out[0].Severity)
	}
	if !strings.Contains(out[0].Title, "skipped") {
		t.Errorf("title = %q", out[0].Title)
	}
}

func TestPrivilegeEscalationFlagsIDOR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/documents/"):
			w.WriteHeader(200)
			_, _ = w.Write([]byte("{\"id\":\"...\"}"))
		case strings.HasPrefix(r.URL.Path, "/api/admin/users"):
			w.WriteHeader(403)
		}
	}))
	defer srv.Close()

	jar := httpclient.NewJar()
	out := privilegeEscalationFindings(context.Background(), httpclient.New(), srv.URL, jar)
	var sawIDOR, sawAdmin bool
	for _, f := range out {
		if strings.Contains(f.Title, "IDOR") {
			sawIDOR = true
		}
		if strings.Contains(f.Title, "Admin route") {
			sawAdmin = true
		}
	}
	if !sawIDOR {
		t.Errorf("expected IDOR finding; got titles=%v", titlesOf(out))
	}
	if sawAdmin {
		t.Errorf("admin route 403 should not flag; got titles=%v", titlesOf(out))
	}
}

func titlesOf(fs []*finding.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Title
	}
	return out
}
