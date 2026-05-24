// Package httpclient is the shared HTTP transport used by every probe.
//
// Design goals:
//   - one call site shape (Doer.Do) so probes don't reach into net/http
//     directly and rebuild boilerplate
//   - cookie jars are explicit per-request, so probes can hand a single
//     jar across the bootstrap → probe flow (matching the previous
//     Clojure surface where the jar was an arg, not a client field)
//   - timeouts as a per-request integer in ms (probes have wildly
//     different time budgets)
//   - network and timeout errors come back IN the Response rather than
//     as Go errors, so probe code can treat them uniformly with non-2xx
//     responses without ten layers of error handling
//   - a Doer interface so tests stub the whole transport with one
//     line, no monkey-patching of package-level state.
package httpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

// Request is the shape of one HTTP call. Method and URL are required;
// everything else is optional.
type Request struct {
	Method          string
	URL             string
	Headers         map[string]string
	// Body may be:
	//   nil      — no body
	//   string   — sent as-is (no Content-Type added)
	//   []byte   — sent as-is (no Content-Type added)
	//   any map  — JSON-encoded, Content-Type: application/json
	Body            any
	Jar             http.CookieJar
	FollowRedirects bool
	// TimeoutMs caps the entire call (connection + read). 0 means
	// "no timeout"; negative values are treated as zero. Defaults to
	// 5000 inside Do when the caller passes 0.
	TimeoutMs int
}

// Response carries the result of a Request. Status is the HTTP status
// code (or 0 on transport error). Headers are keyed by lower-cased
// name. Body is the full decoded text. Err is non-nil iff the request
// could not be made or completed (network error, timeout, etc.) — a
// non-2xx HTTP response is not an error.
type Response struct {
	Status     int
	Headers    map[string]string
	Body       string
	DurationMs int64
	// Cookies are the Set-Cookie cookies from this response with all
	// attributes (Max-Age, Expires, HttpOnly, SameSite) preserved.
	// Read these instead of a CookieJar when attributes matter: a
	// jar's Cookies() returns only Name+Value.
	Cookies []*http.Cookie
	Err     error
}

// Doer is implemented by anything that executes one Request. Probes
// take a Doer rather than a concrete *Client so tests can plug in a
// scripted transport without touching net/http internals.
type Doer interface {
	Do(ctx context.Context, r Request) Response
}

// Client is the production Doer. Use New to construct.
type Client struct {
	transport http.RoundTripper
	sem       chan struct{} // optional concurrency limiter; nil = unlimited
}

// New returns a Client backed by http.DefaultTransport. SetTransport
// can be used to swap the underlying RoundTripper in tests that want
// to intercept at the http layer instead of the Doer layer.
func New() *Client {
	return &Client{transport: http.DefaultTransport}
}

// SetMaxConcurrent installs a semaphore that caps concurrent Do calls
// to at most n. Useful when probing small targets where the natural
// probe parallelism would otherwise look like a DoS. Passing 0 or a
// negative value disables the limiter (default).
func (c *Client) SetMaxConcurrent(n int) {
	if n <= 0 {
		c.sem = nil
		return
	}
	c.sem = make(chan struct{}, n)
}

// SetTransport replaces the underlying RoundTripper. Returns the
// previous transport so the caller can restore it.
func (c *Client) SetTransport(rt http.RoundTripper) http.RoundTripper {
	prev := c.transport
	c.transport = rt
	return prev
}

// NewJar returns an empty cookie jar. The returned jar is safe for
// use across the lifetime of one logical session.
func NewJar() http.CookieJar {
	jar, _ := cookiejar.New(nil)
	return jar
}

// Do runs r and returns a Response. Network and timeout failures
// surface as Response{Err: ...}; the function never returns an error
// via Go's err return. ctx is used to propagate cancellation from
// callers (e.g., the runner stopping all in-flight probes).
//
// When SetMaxConcurrent has installed a semaphore, Do blocks until a
// slot is free (or ctx is cancelled, in which case it returns a
// timeout-shaped Response immediately).
func (c *Client) Do(ctx context.Context, r Request) Response {
	if c.sem != nil {
		select {
		case c.sem <- struct{}{}:
			defer func() { <-c.sem }()
		case <-ctx.Done():
			return Response{
				Headers: map[string]string{},
				Err:     ctx.Err(),
			}
		}
	}

	start := time.Now()
	out := Response{Headers: map[string]string{}}
	durationMs := func() int64 { return time.Since(start).Milliseconds() }
	out.DurationMs = 0

	body, contentType, err := encodeBody(r.Body)
	if err != nil {
		out.Err = fmt.Errorf("encode body: %w", err)
		out.DurationMs = durationMs()
		return out
	}

	method := r.Method
	if method == "" {
		method = "GET"
	}
	method = strings.ToUpper(method)

	httpReq, err := http.NewRequestWithContext(ctx, method, r.URL, body)
	if err != nil {
		out.Err = fmt.Errorf("build request: %w", err)
		out.DurationMs = durationMs()
		return out
	}
	if contentType != "" {
		httpReq.Header.Set("Content-Type", contentType)
	}
	for k, v := range r.Headers {
		httpReq.Header.Set(k, v)
	}

	timeoutMs := r.TimeoutMs
	if timeoutMs == 0 {
		timeoutMs = 5000
	}

	client := &http.Client{Transport: c.transport, Jar: r.Jar}
	if timeoutMs > 0 {
		client.Timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	if !r.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		// Treat timeout as the same "no response" shape probes expect.
		out.Err = err
		out.DurationMs = durationMs()
		return out
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		out.Err = fmt.Errorf("read body: %w", err)
		out.Status = resp.StatusCode
		out.DurationMs = durationMs()
		return out
	}

	// Set Cookies only on a fully successful response so callers can
	// trust that a populated Cookies slice implies Err == nil.
	out.Cookies = resp.Cookies()
	out.Status = resp.StatusCode
	out.Body = string(bodyBytes)
	for k, vs := range resp.Header {
		if len(vs) > 0 {
			out.Headers[strings.ToLower(k)] = vs[0]
		}
	}
	out.DurationMs = durationMs()
	return out
}

// encodeBody turns r.Body into an io.Reader + optional Content-Type.
func encodeBody(body any) (io.Reader, string, error) {
	switch v := body.(type) {
	case nil:
		return nil, "", nil
	case string:
		if v == "" {
			return nil, "", nil
		}
		return strings.NewReader(v), "", nil
	case []byte:
		if len(v) == 0 {
			return nil, "", nil
		}
		return bytes.NewReader(v), "", nil
	case io.Reader:
		return v, "", nil
	default:
		// Treat as JSON-encodable.
		data, err := json.Marshal(v)
		if err != nil {
			return nil, "", err
		}
		return bytes.NewReader(data), "application/json", nil
	}
}

// HostCookies returns the named cookie's value for u's host, or "" if
// no such cookie is stored. Helper for probes that want to verify the
// server set a specific session cookie.
func HostCookies(jar http.CookieJar, u *url.URL, name string) string {
	if jar == nil || u == nil {
		return ""
	}
	for _, c := range jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// FormatCookieHeader builds a "Cookie" request header value from the
// jar's contents for u, or "" if no cookies are stored.
func FormatCookieHeader(jar http.CookieJar, u *url.URL) string {
	if jar == nil || u == nil {
		return ""
	}
	cookies := jar.Cookies(u)
	if len(cookies) == 0 {
		return ""
	}
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// IsTimeoutErr reports whether the error chain includes a context
// deadline / cancellation. Probes use this to distinguish "server too
// slow" from "server returned bad data".
func IsTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		strings.Contains(err.Error(), "timeout") ||
		strings.Contains(err.Error(), "deadline")
}
