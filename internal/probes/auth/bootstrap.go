// Bootstrap: CSRF + login helpers shared by the auth probe and the
// runner. The runner calls BootstrapAdmin + BootstrapNonAdmin once
// per session and threads the results into every probe via the
// RunContext, so probes don't each spam /api/auth/login (Ship rate-
// limits that endpoint to 5/15min).
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"shipshapesec/internal/config"
	"shipshapesec/internal/httpclient"
)

// Credentials are an email + password pair. Both fields are required.
type Credentials struct {
	Email    string
	Password string
}

// Ship's seed.ts hardcodes admin123 for every seeded user.
// dev@ship.local is super-admin; alice.chen@ship.local is a regular
// workspace member, needed by the privilege-escalation probe to
// distinguish "admin route accidentally exposed" from "super-admin
// legitimately allowed in."
var (
	DefaultAdminCreds    = Credentials{Email: "dev@ship.local", Password: "admin123"}
	DefaultNonAdminCreds = Credentials{Email: "alice.chen@ship.local", Password: "admin123"}
)

// ParseLoginFlag parses an "email:password" string. Returns
// (Credentials{}, false) when s is blank, missing a colon, or has
// empty email/password segments.
func ParseLoginFlag(s string) (Credentials, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Credentials{}, false
	}
	idx := strings.Index(s, ":")
	if idx <= 0 || idx >= len(s)-1 {
		return Credentials{}, false
	}
	return Credentials{
		Email:    s[:idx],
		Password: s[idx+1:],
	}, true
}

// ResolveAdminCreds returns the admin creds for a run: the parsed
// --login flag if present, otherwise DefaultAdminCreds.
func ResolveAdminCreds(cfg config.Config) Credentials {
	if c, ok := ParseLoginFlag(cfg.Login); ok {
		return c
	}
	return DefaultAdminCreds
}

// AdminLoginProvided reports whether the run supplied explicit admin
// credentials via --login. When false, the scan falls back to the
// built-in seed creds, which callers surface loudly (a non-dev target
// won't have dev@ship.local seeded).
func AdminLoginProvided(cfg config.Config) bool {
	_, ok := ParseLoginFlag(cfg.Login)
	return ok
}

// ResolveNonAdminCreds returns the non-admin creds for a run.
func ResolveNonAdminCreds(cfg config.Config) Credentials {
	if c, ok := ParseLoginFlag(cfg.NonAdminLogin); ok {
		return c
	}
	return DefaultNonAdminCreds
}

// LoginResult is the shape returned by Login. OK reports whether a
// session_id cookie was set and the response was 200; Err captures
// transport-level failures.
type LoginResult struct {
	OK          bool
	Status      int
	Body        string
	Headers     map[string]string
	Jar         http.CookieJar
	TokenCookie *http.Cookie // session_id cookie, nil when missing
	CSRFToken   string
	Err         error
}

// bootstrapCSRF reads /api/csrf-token to populate jar with the
// csrf-sync cookie and to return the matching token. Returns "" when
// the endpoint doesn't exist (older Ship builds).
func bootstrapCSRF(ctx context.Context, doer httpclient.Doer, target string, jar http.CookieJar) string {
	resp := doer.Do(ctx, httpclient.Request{
		Method:    "GET",
		URL:       target + "/api/csrf-token",
		Jar:       jar,
		TimeoutMs: 5000,
	})
	if resp.Status != 200 {
		return ""
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(resp.Body), &out); err != nil {
		return ""
	}
	return out.Token
}

// Login bootstraps a CSRF token then POSTs creds to /api/auth/login.
// Reuse the returned jar to make authenticated requests (it carries
// session_id + the csrf-sync cookie).
func Login(ctx context.Context, doer httpclient.Doer, target string, creds Credentials) LoginResult {
	jar := httpclient.NewJar()
	csrf := bootstrapCSRF(ctx, doer, target, jar)
	headers := map[string]string{}
	if csrf != "" {
		headers["x-csrf-token"] = csrf
	}
	resp := doer.Do(ctx, httpclient.Request{
		Method:    "POST",
		URL:       target + "/api/auth/login",
		Headers:   headers,
		Body:      map[string]string{"email": creds.Email, "password": creds.Password},
		Jar:       jar,
		TimeoutMs: 5000,
	})

	// Read the session cookie from the raw Set-Cookie response, not the
	// jar: jar.Cookies() strips Max-Age/Expires, which the expiry
	// analysis depends on.
	var tokenCookie *http.Cookie
	for _, c := range resp.Cookies {
		if c.Name == "session_id" {
			tokenCookie = c
			break
		}
	}

	return LoginResult{
		OK:          resp.Status == 200 && tokenCookie != nil,
		Status:      resp.Status,
		Body:        resp.Body,
		Headers:     resp.Headers,
		Jar:         jar,
		TokenCookie: tokenCookie,
		CSRFToken:   csrf,
		Err:         resp.Err,
	}
}

// Session is the shape the runner threads into probes. Failure is
// signalled by Err being non-nil OR Jar being nil; callers should
// check both. CookieHeader is the formatted "Cookie:" request header
// for the target's host, useful for raw socket libraries (e.g.,
// WebSocket clients) that don't grok a Go CookieJar.
type Session struct {
	Jar          http.CookieJar
	CookieHeader string
	CSRFToken    string
	TokenCookie  *http.Cookie
	Err          error
}

// BootstrapAdmin runs the shared admin login. Returns Session with
// Err set on failure and the rest of the fields populated on success.
func BootstrapAdmin(ctx context.Context, doer httpclient.Doer, cfg config.Config) Session {
	return bootstrap(ctx, doer, cfg, ResolveAdminCreds(cfg))
}

// BootstrapNonAdmin runs the non-admin login used by the privilege-
// escalation probe. Same shape as BootstrapAdmin.
func BootstrapNonAdmin(ctx context.Context, doer httpclient.Doer, cfg config.Config) Session {
	return bootstrap(ctx, doer, cfg, ResolveNonAdminCreds(cfg))
}

func bootstrap(ctx context.Context, doer httpclient.Doer, cfg config.Config, creds Credentials) Session {
	if strings.TrimSpace(cfg.Target) == "" {
		return Session{Err: errors.New("empty target")}
	}
	login := Login(ctx, doer, cfg.Target, creds)
	if !login.OK {
		return Session{Err: loginError(login)}
	}
	u, _ := url.Parse(cfg.Target)
	return Session{
		Jar:          login.Jar,
		CookieHeader: httpclient.FormatCookieHeader(login.Jar, u),
		CSRFToken:    login.CSRFToken,
		TokenCookie:  login.TokenCookie,
	}
}

func loginError(r LoginResult) error {
	if r.Err != nil {
		return r.Err
	}
	if r.Status == 0 {
		return errors.New("no response")
	}
	return errors.New("login failed: HTTP " + strconv.Itoa(r.Status))
}
