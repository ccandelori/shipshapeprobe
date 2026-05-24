// Package auth probes Ship's authentication + session surface:
// weak/predictable session tokens, missing/oversized cookie + JWT
// expiry, protected routes that accept unauthenticated requests, and
// privilege escalation (IDOR + admin-route reachability) using a
// non-admin session.
//
// The package also exports the bootstrap helpers (Login,
// BootstrapAdmin, BootstrapNonAdmin) the runner uses to mint a shared
// session before fan-out, so the other probes don't each burn the
// /api/auth/login rate-limit budget.
package auth

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

// Probe satisfies probes.Probe.
type Probe struct{}

func (p Probe) Category() finding.Category { return finding.CategoryAuth }

func init() { probes.Register(Probe{}) }

// Run performs login + four sub-tests. On login failure emits exactly
// one :info bootstrap finding so the report is never silently empty.
func (p Probe) Run(ctx context.Context, rc probes.RunContext) ([]*finding.Finding, error) {
	target := rc.Cfg.Target
	creds := ResolveAdminCreds(rc.Cfg)
	usedDefaultCreds := !AdminLoginProvided(rc.Cfg)
	login := Login(ctx, rc.HTTP, target, creds)
	if !login.OK {
		return appendValid(nil, bootstrapFinding(target, loginFailureReason(login), usedDefaultCreds)), nil
	}

	var out []*finding.Finding
	if usedDefaultCreds {
		out = appendValid(out, defaultCredsFinding(target, creds.Email))
	}
	tokenValue := ""
	if login.TokenCookie != nil {
		tokenValue = login.TokenCookie.Value
	}

	out = append(out, weakTokenFindings(target, tokenValue)...)
	out = append(out, tokenExpiryFindings(target, login.TokenCookie, tokenValue)...)

	unauth := unauthRouteFindings(ctx, rc.HTTP, target)
	out = append(out, unauth...)

	privesc := privilegeEscalationFindings(ctx, rc.HTTP, target, rc.NonAdminJar)
	out = append(out, privesc...)

	return out, nil
}

// ---------------------------------------------------------------------------
// Weak-token findings

func weakTokenFindings(target, tokenValue string) []*finding.Finding {
	if tokenValue == "" {
		return nil
	}
	a := AnalyzeToken(tokenValue)
	base := func() finding.Finding {
		return finding.Finding{
			Category: finding.CategoryAuth,
			Endpoint: "/api/auth/login",
			Evidence: map[string]any{
				"token-preview": truncate(tokenValue, 8),
				"length":        a.Length,
				"entropy-bits":  math.Round(a.EntropyBits),
				"char-classes":  charClassStrings(a.Classes),
			},
		}
	}

	var out []*finding.Finding
	if a.EntropyBits < 128 {
		sev := severity.Medium
		if a.EntropyBits < 64 {
			sev = severity.High
		}
		f := base()
		f.Title = "Session token below 128 bits of entropy"
		f.Severity = sev
		f.Description = fmt.Sprintf(
			"The session token returned by /api/auth/login has ~%d bits of Shannon entropy (< 128). "+
				"Brute-forcing such tokens within session lifetime is feasible.",
			int(math.Round(a.EntropyBits)))
		f.Repro = []string{
			"POST " + target + "/api/auth/login with valid credentials",
			"Read the session_id cookie from the Set-Cookie response header",
			"Measure entropy of the cookie value",
		}
		f.Recommendation = "Issue session IDs from a CSPRNG with at least 128 bits of entropy (Ship already uses crypto.randomBytes(32); verify no regressions)."
		out = appendValid(out, f)
	}

	if a.JWTAlgNone {
		f := base()
		f.Title = "JWT accepts 'alg: none'"
		f.Severity = severity.Critical
		f.Description = "The session token is a JWT whose header advertises algorithm 'none', allowing forged tokens with no signature verification."
		f.Repro = []string{
			"Decode the session JWT's first segment as base64url",
			`Confirm header.alg == "none"`,
			"Craft a token with arbitrary payload and the same alg; replay it",
		}
		f.Recommendation = "Reject any token whose alg is 'none'; pin the verifier to a fixed algorithm (HS256 or RS256)."
		out = appendValid(out, f)
	}

	if a.SequentialDigits {
		f := base()
		f.Title = "Session token is sequential digits"
		f.Severity = severity.High
		f.Description = "The session token is a predictable sequence of digits, trivially guessable."
		f.Repro = []string{
			"Login and capture the session token",
			"Increment or decrement adjacent digits to forge another user's token",
		}
		f.Recommendation = "Replace the session ID generator with a CSPRNG-backed identifier of at least 128 bits."
		out = appendValid(out, f)
	}

	return out
}

// ---------------------------------------------------------------------------
// Token-expiry findings

// cookieLifetimeSeconds returns the cookie's remaining lifetime in
// seconds, or -1 when neither Max-Age nor Expires is set / parseable.
// cookieLifetimeSeconds returns the cookie's remaining lifetime in
// seconds and whether it carries an expiry attribute at all. A cookie
// with Max-Age<0 or a past Expires *has* an expiry (it's a delete /
// already-expired signal), so hasExpiry is true and the seconds may be
// <= 0 — distinct from a cookie with no Max-Age and no Expires, where
// hasExpiry is false.
func cookieLifetimeSeconds(c *http.Cookie) (int, bool) {
	if c == nil {
		return 0, false
	}
	if c.MaxAge != 0 {
		return c.MaxAge, true
	}
	if !c.Expires.IsZero() {
		return int(time.Until(c.Expires).Seconds()), true
	}
	return 0, false
}

func tokenExpiryFindings(target string, cookie *http.Cookie, tokenValue string) []*finding.Finding {
	if cookie == nil {
		return nil
	}
	ttl, hasExpiry := cookieLifetimeSeconds(cookie)
	jwt := DecodeJWT(tokenValue)
	jwtExp := jwtExpClaim(jwt)
	nowSec := time.Now().Unix()
	base := finding.Finding{
		Category: finding.CategoryAuth,
		Endpoint: "/api/auth/login",
	}

	var out []*finding.Finding

	if !hasExpiry {
		f := base
		f.Title = "Session cookie missing expiry"
		f.Severity = severity.Medium
		f.Description = "The session_id cookie has neither Max-Age nor Expires; it persists for the browser session unbounded, defeating the 15-minute idle policy."
		f.Repro = []string{
			"POST " + target + "/api/auth/login",
			"Inspect Set-Cookie for Max-Age / Expires attributes",
		}
		f.Recommendation = "Set Max-Age to SESSION_TIMEOUT_MS / 1000 on every login response."
		f.Evidence = map[string]any{
			"cookie-attrs": map[string]any{
				"max-age": cookie.MaxAge,
				"expires": cookie.Expires.Format(time.RFC3339),
			},
		}
		out = appendValid(out, f)
	} else if ttl > 86400 {
		f := base
		f.Title = "Session cookie lifetime exceeds 24 hours"
		f.Severity = severity.Medium
		f.Description = fmt.Sprintf("session_id cookie remains valid for %d s (> 86400). Long-lived session cookies amplify token theft risk.", ttl)
		f.Repro = []string{
			"POST " + target + "/api/auth/login",
			"Read Max-Age/Expires from Set-Cookie",
		}
		f.Recommendation = "Cap cookie lifetime at the idle timeout (15 minutes) and refresh on activity."
		f.Evidence = map[string]any{"lifetime-seconds": ttl}
		out = appendValid(out, f)
	}

	if jwt != nil && jwtExp == 0 {
		f := base
		f.Title = "JWT session token missing exp claim"
		f.Severity = severity.High
		f.Description = "The session token is a JWT without an exp claim; without server-side revocation it is valid forever."
		f.Repro = []string{
			"Decode the JWT payload (base64url segment 2)",
			"Confirm there is no exp field",
		}
		f.Recommendation = "Always include an exp claim and validate it on every request."
		out = appendValid(out, f)
	} else if jwtExp != 0 && (jwtExp-nowSec) > 86400 {
		f := base
		f.Title = "JWT exp claim more than 24 hours in the future"
		f.Severity = severity.Medium
		f.Description = "JWT exp grants the token validity for >24 hours, which exceeds Ship's idle and absolute timeout windows."
		f.Repro = []string{
			"Decode the JWT payload",
			"Read the exp claim",
		}
		f.Recommendation = "Bound exp to the 15-minute idle timeout."
		f.Evidence = map[string]any{"exp": jwtExp}
		out = appendValid(out, f)
	}

	return out
}

func jwtExpClaim(j *JWT) int64 {
	if j == nil || j.Payload == nil {
		return 0
	}
	switch v := j.Payload["exp"].(type) {
	case float64:
		return int64(v)
	case int:
		return int64(v)
	case int64:
		return v
	default:
		return 0
	}
}

// ---------------------------------------------------------------------------
// Unauthenticated-routes findings

// Routes pulled from /api/src/app.ts router mounts (commit cd2a401).
// Every entry below is wrapped with authMiddleware and should return 401.
var protectedRoutes = []struct {
	Path   string
	Method string
}{
	{"/api/auth/me", "GET"},
	{"/api/documents", "GET"},
	{"/api/issues", "GET"},
	{"/api/projects", "GET"},
	{"/api/programs", "GET"},
	{"/api/weeks", "GET"},
	{"/api/team", "GET"},
	{"/api/workspaces", "GET"},
	{"/api/admin/users", "GET"},
	{"/api/dashboard", "GET"},
	{"/api/accountability/action-items", "GET"},
}

func unauthRouteFindings(ctx context.Context, doer httpclient.Doer, target string) []*finding.Finding {
	var out []*finding.Finding
	for _, r := range protectedRoutes {
		resp := doer.Do(ctx, httpclient.Request{
			Method:    r.Method,
			URL:       target + r.Path,
			TimeoutMs: 5000,
		})
		if resp.Status < 200 || resp.Status >= 300 {
			continue
		}
		f := finding.Finding{
			Category: finding.CategoryAuth,
			Endpoint: r.Path,
			Title:    fmt.Sprintf("Unauthenticated %s %s returned %d", r.Method, r.Path, resp.Status),
			Severity: severity.High,
			Description: fmt.Sprintf("Protected endpoint %s responded with HTTP %d when called without a session cookie. This bypasses authMiddleware entirely.",
				r.Path, resp.Status),
			Repro: []string{
				fmt.Sprintf("curl -i -X %s %s%s", r.Method, target, r.Path),
			},
			Recommendation: "Wrap the route with authMiddleware (or conditionalCsrf+authMiddleware) and return 401 when no valid session is present.",
			Evidence: map[string]any{
				"status":       resp.Status,
				"body-preview": truncate(resp.Body, 200),
			},
		}
		out = appendValid(out, f)
	}
	return out
}

// ---------------------------------------------------------------------------
// Privilege-escalation findings

const randomUUIDStr = "00000000-0000-4000-8000-000000000000"

func privilegeEscalationFindings(ctx context.Context, doer httpclient.Doer, target string, nonAdminJar http.CookieJar) []*finding.Finding {
	if nonAdminJar == nil {
		return appendValid(nil, privescSkipFinding(target))
	}

	var out []*finding.Finding

	idor := doer.Do(ctx, httpclient.Request{
		Method:    "GET",
		URL:       target + "/api/documents/" + randomUUIDStr,
		Jar:       nonAdminJar,
		TimeoutMs: 5000,
	})
	if ok2xx(idor.Status) {
		f := finding.Finding{
			Category: finding.CategoryAuth,
			Endpoint: "/api/documents/:id",
			Title:    "IDOR: arbitrary document UUID returned 2xx",
			Severity: severity.High,
			Description: fmt.Sprintf("GET /api/documents/%s returned HTTP %d for a regular user with no expected access. Indicates missing ownership/visibility check.",
				randomUUIDStr, idor.Status),
			Repro: []string{
				"Login as a non-admin user",
				"curl -b cookies.txt " + target + "/api/documents/<arbitrary-uuid>",
				"Observe 200 response despite no association",
			},
			Recommendation: "Apply the existing visibility middleware to every /api/documents/:id route and assert workspace + actor membership before returning rows.",
			Evidence: map[string]any{
				"status":       idor.Status,
				"body-preview": truncate(idor.Body, 200),
			},
		}
		out = appendValid(out, f)
	}

	admin := doer.Do(ctx, httpclient.Request{
		Method:    "GET",
		URL:       target + "/api/admin/users",
		Jar:       nonAdminJar,
		TimeoutMs: 5000,
	})
	if ok2xx(admin.Status) {
		f := finding.Finding{
			Category: finding.CategoryAuth,
			Endpoint: "/api/admin/users",
			Title:    "Admin route accessible to non-admin session",
			Severity: severity.Critical,
			Description: fmt.Sprintf("GET /api/admin/users returned HTTP %d for a session that should not have super-admin rights.",
				admin.Status),
			Repro: []string{
				"Login as a non-super-admin",
				"curl -b cookies.txt " + target + "/api/admin/users",
				"Observe 200 response with admin payload",
			},
			Recommendation: "Gate /api/admin/* behind an is_super_admin guard in addition to authMiddleware.",
			Evidence: map[string]any{
				"status":       admin.Status,
				"body-preview": truncate(admin.Body, 200),
			},
		}
		out = appendValid(out, f)
	}

	return out
}

func privescSkipFinding(target string) finding.Finding {
	return finding.Finding{
		Category: finding.CategoryAuth,
		Endpoint: "/api/admin/users",
		Title:    "Privilege-escalation tests skipped (no non-admin session)",
		Severity: severity.Info,
		Description: fmt.Sprintf("Skipped IDOR + admin-route checks against %s because no non-admin session was available. "+
			"Running these with a super-admin session would surface false positives "+
			"(super-admin legitimately reaches /api/admin/*).", target),
		Repro: []string{
			"Re-run with --non-admin-login email:password",
			"Or seed Ship so the default non-admin user (alice.chen@ship.local) exists",
		},
		Recommendation: "Provide a non-admin session via --non-admin-login or seed a regular user so the privilege boundary can be tested.",
	}
}

// ---------------------------------------------------------------------------
// Helpers

// bootstrapFinding reports a failed login as a coverage-loss event,
// not a target vulnerability: the entire authenticated surface (token,
// expiry, IDOR, privilege-escalation) goes untested. It is :high so the
// exit code reflects that the scan did not run what the operator asked
// for. usedDefault notes whether the failure was against the built-in
// seed creds (no --login given).
func bootstrapFinding(target, reason string, usedDefault bool) finding.Finding {
	credNote := "the supplied --login credentials"
	if usedDefault {
		credNote = "the built-in seed credentials (--login was not provided)"
	}
	return finding.Finding{
		Category: finding.CategoryAuth,
		Title:    "Authenticated coverage lost: auth probe could not bootstrap a session",
		Severity: severity.High,
		Endpoint: "/api/auth/login",
		Description: fmt.Sprintf("Login to %s failed with %s, so every authenticated test "+
			"(token entropy, cookie expiry, IDOR, privilege-escalation) was skipped. "+
			"The scan covered only the unauthenticated surface. Reason: %s",
			target, credNote, reason),
		Repro: []string{
			"POST " + target + "/api/auth/login",
			"Inspect the response body for the failure reason",
		},
		Recommendation: "Re-run with valid --login email:password, or seed the target (e.g. `pnpm db:seed`) so the configured user exists.",
	}
}

// defaultCredsFinding fires when login succeeded but only because the
// scan fell back to built-in seed creds (no --login). It is :high so the
// operator can't mistake a seed-account scan for one against the account
// they meant to test — a non-dev target that happens to have dev@ship.local
// seeded would otherwise scan silently as the wrong principal.
func defaultCredsFinding(target, email string) finding.Finding {
	return finding.Finding{
		Category: finding.CategoryAuth,
		Title:    "Scan authenticated with built-in seed credentials",
		Severity: severity.High,
		Endpoint: "/api/auth/login",
		Description: fmt.Sprintf("No --login was provided, so the scan logged into %s as the "+
			"built-in seed user %q. All authenticated findings reflect that account's "+
			"privileges, not necessarily the principal you intended to test.",
			target, email),
		Repro: []string{
			"Run scan without --login",
			"Observe login proceeds against built-in seed credentials",
		},
		Recommendation: "Pass --login email:password to scan as a specific account, or accept this finding if the seed user is the intended principal.",
	}
}

func loginFailureReason(r LoginResult) string {
	if r.Err != nil {
		return "network error: " + r.Err.Error()
	}
	if r.Status == 0 {
		return "no response"
	}
	return "HTTP " + strconv.Itoa(r.Status)
}

func ok2xx(s int) bool { return s >= 200 && s < 300 }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func charClassStrings(cs []CharClass) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = string(c)
	}
	return out
}

func appendValid(out []*finding.Finding, f finding.Finding) []*finding.Finding {
	v, err := finding.New(f)
	if err != nil {
		return out
	}
	return append(out, v)
}

