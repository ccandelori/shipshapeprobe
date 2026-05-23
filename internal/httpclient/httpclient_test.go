package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDoGetReturnsBodyAndStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "hi")
		w.WriteHeader(202)
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	c := New()
	resp := c.Do(context.Background(), Request{Method: "GET", URL: srv.URL})
	if resp.Err != nil {
		t.Fatalf("unexpected err: %v", resp.Err)
	}
	if resp.Status != 202 {
		t.Errorf("Status = %d; want 202", resp.Status)
	}
	if resp.Body != "hello" {
		t.Errorf("Body = %q; want hello", resp.Body)
	}
	if resp.Headers["x-test"] != "hi" {
		t.Errorf("Headers[x-test] = %q; want hi", resp.Headers["x-test"])
	}
	if resp.DurationMs < 0 {
		t.Errorf("DurationMs should be >= 0; got %d", resp.DurationMs)
	}
}

func TestDoPostJSONBody(t *testing.T) {
	var receivedBody string
	var receivedCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedCT = r.Header.Get("Content-Type")
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		receivedBody = string(buf[:n])
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c := New()
	resp := c.Do(context.Background(), Request{
		Method: "POST",
		URL:    srv.URL,
		Body:   map[string]string{"hello": "world"},
	})
	if resp.Err != nil {
		t.Fatalf("err: %v", resp.Err)
	}
	if receivedCT != "application/json" {
		t.Errorf("Content-Type = %q; want application/json", receivedCT)
	}
	if !strings.Contains(receivedBody, `"hello":"world"`) {
		t.Errorf("Body = %q; expected JSON encoding", receivedBody)
	}
}

func TestDoStringBodyIsRaw(t *testing.T) {
	var receivedCT string
	var receivedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedCT = r.Header.Get("Content-Type")
		buf := make([]byte, 64)
		n, _ := r.Body.Read(buf)
		receivedBody = string(buf[:n])
		w.WriteHeader(204)
	}))
	defer srv.Close()

	c := New()
	c.Do(context.Background(), Request{
		Method: "POST",
		URL:    srv.URL,
		Body:   "raw text payload",
	})
	if receivedCT != "" {
		t.Errorf("Content-Type should not be auto-set for string body; got %q", receivedCT)
	}
	if receivedBody != "raw text payload" {
		t.Errorf("Body = %q; want raw text payload", receivedBody)
	}
}

func TestDoCookieJarRoundtrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "session_id", Value: "tok-xyz", Path: "/"})
			w.WriteHeader(200)
			return
		}
		if r.URL.Path == "/echo" {
			c, err := r.Cookie("session_id")
			if err != nil {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(c.Value))
			return
		}
	}))
	defer srv.Close()

	jar := NewJar()
	client := New()

	set := client.Do(context.Background(), Request{URL: srv.URL + "/set", Jar: jar})
	if set.Err != nil {
		t.Fatalf("set: %v", set.Err)
	}

	echo := client.Do(context.Background(), Request{URL: srv.URL + "/echo", Jar: jar})
	if echo.Err != nil {
		t.Fatalf("echo: %v", echo.Err)
	}
	if echo.Body != "tok-xyz" {
		t.Errorf("Body = %q; want tok-xyz", echo.Body)
	}

	u, _ := url.Parse(srv.URL)
	if got := HostCookies(jar, u, "session_id"); got != "tok-xyz" {
		t.Errorf("HostCookies = %q; want tok-xyz", got)
	}
	if h := FormatCookieHeader(jar, u); !strings.Contains(h, "session_id=tok-xyz") {
		t.Errorf("FormatCookieHeader = %q; want session_id=tok-xyz", h)
	}
}

func TestDoTimeoutCapturedInErr(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
	}))
	defer srv.Close()

	c := New()
	resp := c.Do(context.Background(), Request{
		URL:       srv.URL,
		TimeoutMs: 50,
	})
	if resp.Err == nil {
		t.Fatal("expected timeout error")
	}
	if resp.Status != 0 {
		t.Errorf("Status on timeout = %d; want 0", resp.Status)
	}
}

func TestDoHeadersForwarded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-CSRF-Token") != "abc" {
			t.Errorf("X-CSRF-Token = %q; want abc", r.Header.Get("X-CSRF-Token"))
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	New().Do(context.Background(), Request{
		URL:     srv.URL,
		Headers: map[string]string{"X-CSRF-Token": "abc"},
	})
}

func TestDoNoFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/from" {
			http.Redirect(w, r, "/to", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	resp := New().Do(context.Background(), Request{URL: srv.URL + "/from"})
	if resp.Status != http.StatusFound {
		t.Errorf("default should not follow redirects; Status = %d", resp.Status)
	}
}

func TestDoFollowRedirectsWhenOpted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/from" {
			http.Redirect(w, r, "/to", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("landed"))
	}))
	defer srv.Close()

	resp := New().Do(context.Background(), Request{
		URL:             srv.URL + "/from",
		FollowRedirects: true,
	})
	if resp.Status != 200 || resp.Body != "landed" {
		t.Errorf("expected to land at /to; got status=%d body=%q", resp.Status, resp.Body)
	}
}

func TestDoInvalidMethodReturnsErr(t *testing.T) {
	resp := New().Do(context.Background(), Request{
		Method: "BAD METHOD WITH SPACES",
		URL:    "http://example.invalid",
	})
	if resp.Err == nil {
		t.Error("expected error for invalid method")
	}
}

func TestIsTimeoutErrChecks(t *testing.T) {
	if !IsTimeoutErr(context.DeadlineExceeded) {
		t.Error("DeadlineExceeded should be a timeout")
	}
	if IsTimeoutErr(nil) {
		t.Error("nil should not be a timeout")
	}
}

// transportFn lets a test plug in scripted responses without a real
// http server.
type transportFn func(*http.Request) (*http.Response, error)

func (t transportFn) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }

func TestSetTransportSwapsTransport(t *testing.T) {
	c := New()
	prev := c.SetTransport(transportFn(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 418,
			Body:       http.NoBody,
			Header:     http.Header{"X-Probe": []string{"yes"}},
		}, nil
	}))
	if prev == nil {
		t.Error("SetTransport should return the previous transport")
	}
	resp := c.Do(context.Background(), Request{URL: "http://example.invalid"})
	if resp.Status != 418 {
		t.Errorf("Status = %d; want 418", resp.Status)
	}
	if resp.Headers["x-probe"] != "yes" {
		t.Errorf("Headers[x-probe] = %q; want yes", resp.Headers["x-probe"])
	}
}
