package static

import (
	"context"
	"fmt"
	"sync"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

const defaultRateLimitRequests = 100

type rateLimitEndpoint struct {
	Path        string
	Method      string
	Body        any
	Login       bool // login endpoint (use junk creds + flag accordingly)
	Auth        bool // requires session — needs shared jar
	Credentials string
}

// :Auth marks routes that sit behind Ship's authMiddleware. Bursting
// those without a session 401s before any rate limiter fires, which
// produces a false "no 429" finding — the burst stresses auth, not
// the route's limiter. Endpoints with :Auth only fire when the runner
// injects a shared session; otherwise we emit an :info skip rather
// than a misleading result.
var rateLimitEndpoints = []rateLimitEndpoint{
	{
		Path:   "/api/auth/login",
		Method: "POST",
		Body: map[string]string{
			"email":    "shipshapesec-probe@example.invalid",
			"password": "shipshapesec-probe-junk-credential",
		},
		Login:       true,
		Credentials: "junk: shipshapesec-probe@example.invalid",
	},
	{
		Path:        "/api/documents",
		Method:      "GET",
		Auth:        true,
		Credentials: "shared admin session",
	},
}

// RateLimitClassification is the pure result of classifying a status
// histogram against the burst total. Empty Severity means "OK; no
// finding".
type RateLimitClassification struct {
	Severity severity.Level
	Title    string
	Count429 int
	Ratio    float64
}

// ClassifyRateLimit returns the classification given the observed
// status histogram, total requests sent, and whether the burst
// targeted the login endpoint.
func ClassifyRateLimit(histogram map[int]int, total int, login bool) RateLimitClassification {
	c429 := histogram[429]
	ratio := 0.0
	if total > 0 {
		ratio = float64(c429) / float64(total)
	}
	if c429 == 0 {
		sev := severity.Medium
		if login {
			sev = severity.High
		}
		return RateLimitClassification{
			Severity: sev,
			Title: fmt.Sprintf("no HTTP 429 from %s under burst load",
				orStr(login, "login endpoint", "sensitive endpoint")),
			Count429: 0,
			Ratio:    0,
		}
	}
	if ratio < 0.10 {
		title := "rate limiter throttles fewer than 10% of burst requests"
		if login {
			title += " on login endpoint"
		}
		return RateLimitClassification{
			Severity: severity.Medium,
			Title:    title,
			Count429: c429,
			Ratio:    ratio,
		}
	}
	return RateLimitClassification{}
}

func orStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func rateLimitFinding(target string, ep rateLimitEndpoint, total int, cls RateLimitClassification, hist map[int]int) *finding.Finding {
	return mustFinding(finding.Finding{
		Category: finding.CategoryStaticReview,
		Title:    "Rate-limit: " + cls.Title,
		Severity: cls.Severity,
		Endpoint: ep.Path,
		Description: fmt.Sprintf(
			"%s %s saw %d/%d HTTP 429 responses when hit with %d parallel requests. "+
				"Sensitive endpoints should throttle bursts to bound brute-force and DoS risk.",
			ep.Method, ep.Path, cls.Count429, total, total),
		Repro: []string{
			fmt.Sprintf("Open %d parallel %s requests against %s%s", total, ep.Method, target, ep.Path),
			"Observe absence (or scarcity) of HTTP 429 responses",
		},
		Evidence: map[string]any{
			"endpoint":         ep.Path,
			"method":           ep.Method,
			"total":            total,
			"count-429":        cls.Count429,
			"status-histogram": hist,
			"credentials":      ep.Credentials,
		},
		Recommendation: "Apply an IP- and account-scoped rate limiter (e.g. express-rate-limit) with stricter caps on auth endpoints. Reject excess requests with 429 plus Retry-After.",
	})
}

func rateLimitSkipFinding(target string, ep rateLimitEndpoint) *finding.Finding {
	return mustFinding(finding.Finding{
		Category: finding.CategoryStaticReview,
		Title:    "Rate-limit: burst skipped for " + ep.Path + " (no shared session)",
		Severity: severity.Info,
		Endpoint: ep.Path,
		Description: "Skipped " + ep.Method + " burst against " + target + ep.Path +
			" because the route requires authentication and no shared session was bootstrapped. " +
			"Bursting unauthenticated only stresses authMiddleware, never the route's rate limiter, " +
			"so the result would be a false negative.",
		Repro: []string{
			"Re-run with --login or seed the target so /api/auth/login succeeds",
			fmt.Sprintf("Confirm burst on %s then sees a mix of 200 and 429", ep.Path),
		},
		Recommendation: "Bootstrap a session so authenticated burst probes reach the route handler.",
	})
}

func testRateLimiting(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	n := defaultRateLimitRequests
	target := rc.Cfg.Target

	// Sequentially issue bursts to avoid total request-storm volume.
	var out []*finding.Finding
	for _, ep := range rateLimitEndpoints {
		if ep.Auth && rc.SessionJar == nil {
			out = appendNonNil(out, rateLimitSkipFinding(target, ep))
			continue
		}
		hist := sendBurstSimple(ctx, rc, target+ep.Path, ep, n)
		cls := ClassifyRateLimit(hist, n, ep.Login)
		if cls.Severity == severity.None {
			continue
		}
		out = appendNonNil(out, rateLimitFinding(target, ep, n, cls, hist))
	}
	return out
}

// sendBurstSimple is the test-friendly real burst impl. Uses the
// shared httpclient.Doer and respects rc.SessionJar for auth routes.
func sendBurstSimple(ctx context.Context, rc probes.RunContext, url string, ep rateLimitEndpoint, n int) map[int]int {
	hist := make(map[int]int, 8)
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			req := httpclient.Request{
				Method:    ep.Method,
				URL:       url,
				Body:      ep.Body,
				TimeoutMs: 5000,
			}
			if ep.Auth {
				req.Jar = rc.SessionJar
			}
			resp := rc.HTTP.Do(ctx, req)
			mu.Lock()
			hist[resp.Status]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	return hist
}

