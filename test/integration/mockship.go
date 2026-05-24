// Package integration spins up a mock Ship-like HTTP server and
// drives the real shipshapesec binary against it as a subprocess.
// Catches regressions in the runner+probes+report+CLI wiring that
// unit tests can't see (probe interface drift, JSON envelope shape,
// exit-code computation, suppression flow).
package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// MockShipOpts controls the canned responses the mock returns.
// Zero value = "everything clean" baseline.
type MockShipOpts struct {
	// UnauthAdminRoute makes /api/admin/users return 200 without a
	// session cookie — triggers the auth probe's privesc + unauth-
	// routes findings.
	UnauthAdminRoute bool

	// MissingHSTS / MissingCSP / etc. drop the named header from /,
	// triggering static-review findings.
	MissingHSTS bool
	MissingCSP  bool
}

// NewMockShip returns an httptest.Server that simulates the auth
// surface enough for the auth probe to bootstrap + run all four
// sub-tests. Sessions carry a role (admin / member) tracked by the
// returned cookie value so /api/admin/* can correctly gate on the
// caller — without this distinction, every probe run would
// "discover" privilege-escalation against the mock.
//
// Other probes (deps, static-review file-scan, input, ws) either
// skip cleanly or run against this surface with reasonable defaults.
func NewMockShip(opts MockShipOpts) *httptest.Server {
	mux := http.NewServeMux()

	// Session table: cookie value → role.
	roles := map[string]string{}
	var mu sync.Mutex
	mintSession := func(role string) string {
		// Role-prefixed high-entropy cookie. Prefix lets the test
		// classify; entropy keeps the weak-token finding quiet.
		val := role + "-0123456789abcdef0123456789abcdef0123456789abcdef"
		mu.Lock()
		roles[val] = role
		mu.Unlock()
		return val
	}
	roleOf := func(r *http.Request) string {
		c, err := r.Cookie("session_id")
		if err != nil {
			return ""
		}
		mu.Lock()
		defer mu.Unlock()
		return roles[c.Value]
	}

	// CSRF bootstrap.
	mux.HandleFunc("/api/csrf-token", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "csrf-sync", Value: "csrf", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"abc"}`))
	})

	// Login — admin or member based on the supplied email.
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Email string `json:"email"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		role := "member"
		if strings.HasPrefix(body.Email, "dev@") {
			role = "admin"
		}
		http.SetCookie(w, &http.Cookie{
			Name:   "session_id",
			Value:  mintSession(role),
			Path:   "/",
			MaxAge: 900,
		})
		w.WriteHeader(http.StatusOK)
	})

	// Protected routes — 401 without session, 200 with any valid one.
	authed := func(w http.ResponseWriter, r *http.Request) {
		if roleOf(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}
	for _, p := range []string{
		"/api/auth/me", "/api/documents", "/api/issues", "/api/projects",
		"/api/programs", "/api/weeks", "/api/team", "/api/workspaces",
		"/api/dashboard", "/api/accountability/action-items",
	} {
		mux.HandleFunc(p, authed)
	}

	// /api/admin/users — admin-gated unless UnauthAdminRoute is on.
	mux.HandleFunc("/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		if opts.UnauthAdminRoute {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"users":[]}`))
			return
		}
		if roleOf(r) != "admin" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[]}`))
	})

	// /api/documents/<uuid> — 404 by default (so IDOR doesn't trip).
	mux.HandleFunc("/api/documents/", func(w http.ResponseWriter, r *http.Request) {
		if roleOf(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	// / — for CSP + headers probe.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !opts.MissingHSTS {
			w.Header().Set("Strict-Transport-Security",
				"max-age=63072000; includeSubDomains")
		}
		w.Header().Set("Referrer-Policy", "strict-origin")
		w.Header().Set("Permissions-Policy", "camera=()")
		if !opts.MissingCSP {
			w.Header().Set("Content-Security-Policy",
				"default-src 'self'; script-src 'self'; report-uri /csp")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html></html>"))
	})

	// /api/health — for CORS probe + WS healthcheck.
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	return httptest.NewServer(mux)
}
