// Package ws probes Ship's WebSocket collaboration endpoint. Tests:
// unauthenticated upgrade, malformed/oversized/unexpected frame
// handling, non-existent doc behaviour, connection burst, and per-
// connection message burst. After each frame-fuzz test a healthcheck
// catches the case where the server quietly went down mid-fuzz.
//
// Requires a session jar from the runner; without it most tests are
// skipped with :info findings (bursting unauthenticated only stresses
// authMiddleware and would mask the real signal we're after).
package ws

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

type Probe struct{}

func (p Probe) Category() finding.Category { return finding.CategoryWebsocket }

func init() { probes.Register(Probe{}) }

const (
	connectTimeoutMs    = 3000
	settleMs            = 300
	healthcheckTimeoutMs = 2000
	preflightTimeoutMs  = 4000
	// A post-test health failure is only treated as a crash if it
	// persists across this many confirmation re-polls (spaced by the
	// delay below). One transient non-2xx is not a crash.
	healthConfirmPolls   = 3
	healthConfirmDelayMs = 750
	mbThreshold         = 1048576
	connBurstCount      = 35
	msgBurstCount       = 75
	burstWindowMs       = 1500
	defaultDocType      = "wiki"
	nonexistentDocID    = "00000000-0000-4000-8000-000000000000"
)

var oversizedSizes = []int{1024, 102400, 1048576, 10485760}

// Run orchestrates the WS probe. Each sub-test is wrapped so one
// failure doesn't abort the rest.
func (p Probe) Run(ctx context.Context, rc probes.RunContext) ([]*finding.Finding, error) {
	if rc.SessionCookie == "" {
		return []*finding.Finding{suiteSkip(wsURL(rc, defaultDocType, ""))}, nil
	}
	// Bootstrap a wiki doc so frame-validation tests target a real room.
	seed := bootstrapDoc(ctx, rc)
	if !seed.OK {
		rc.WSDocID = ""
		rc.WSDocType = ""
	} else {
		rc.WSDocID = seed.DocID
		rc.WSDocType = seed.DocType
	}

	var out []*finding.Finding
	add := func(fs ...*finding.Finding) {
		for _, f := range fs {
			if f != nil {
				out = append(out, f)
			}
		}
	}

	// Note up front if the target is already unhealthy. Each health-
	// gated test below re-baselines itself immediately before running,
	// so one test's damage can't be mis-attributed to the next.
	if pre := healthcheck(ctx, rc); !pre.OK {
		add(preflightUnhealthy(httpBase(rc), pre))
	}

	add(testUnauthConnection(ctx, rc))
	add(testMalformedFrames(ctx, rc)...)
	add(testOversizedFrames(ctx, rc))
	add(testUnexpectedMessageTypes(ctx, rc))
	add(testNonExistentDoc(ctx, rc))
	add(testMessageBurst(ctx, rc))
	add(testConnectionBurst(ctx, rc))

	return out, nil
}

// ---------------------------------------------------------------------------
// URL helpers

func wsURL(rc probes.RunContext, docType, docID string) string {
	base := rc.Cfg.WS
	if base == "" {
		base = "ws://localhost:3000"
	}
	if docID == "" {
		docID = rc.WSDocID
	}
	if docType == "" {
		docType = rc.WSDocType
		if docType == "" {
			docType = defaultDocType
		}
	}
	if docID == "" {
		return base + "/collaboration/" + docType + ":"
	}
	return base + "/collaboration/" + docType + ":" + docID
}

func httpBase(rc probes.RunContext) string {
	if rc.Cfg.Target != "" {
		return rc.Cfg.Target
	}
	return "http://localhost:3000"
}

// ---------------------------------------------------------------------------
// Connection attempt

type ConnectResult struct {
	Opened      bool
	Closed      bool
	CloseCode   int
	CloseReason string
	HTTPStatus  int
	Err         error
	Conn        *websocket.Conn
}

// attemptConnect opens a WS to url with the session cookie attached,
// returns a snapshot of what happened by connectTimeoutMs.
func attemptConnect(ctx context.Context, rc probes.RunContext, url, cookie string) ConnectResult {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(connectTimeoutMs)*time.Millisecond)
	defer cancel()
	opts := &websocket.DialOptions{
		HTTPHeader: http.Header{},
	}
	if cookie != "" {
		opts.HTTPHeader.Set("Cookie", cookie)
	}
	conn, resp, err := websocket.Dial(ctx, url, opts)
	out := ConnectResult{Conn: conn}
	if resp != nil {
		out.HTTPStatus = resp.StatusCode
	}
	if err != nil {
		out.Err = err
		return out
	}
	out.Opened = true
	return out
}

func closeQuietly(c *websocket.Conn) {
	if c == nil {
		return
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
}

// ---------------------------------------------------------------------------
// Healthcheck

type HealthResult struct {
	OK     bool
	Status int
}

func healthcheck(ctx context.Context, rc probes.RunContext) HealthResult {
	resp := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    "GET",
		URL:       httpBase(rc) + "/health",
		TimeoutMs: healthcheckTimeoutMs,
	})
	ok := resp.Status >= 200 && resp.Status < 300
	return HealthResult{OK: ok, Status: resp.Status}
}

// postTestHealth checks the server after a test and reports whether a
// failure is attributable to that test. A crash is only credited when:
//   - the server was healthy at baseline (it wasn't already down for
//     unrelated reasons — ambient 502, restart, prior load), AND
//   - the test actually exercised the server (testRan), AND
//   - the degradation persists across confirmation re-polls (not a
//     transient blip).
// Without these guards a target that happens to be unhealthy during the
// scan is mis-reported as a test-induced crash on every WS sub-test.
func postTestHealth(ctx context.Context, rc probes.RunContext, baseline HealthResult, testRan bool) (HealthResult, bool) {
	if !baseline.OK || !testRan {
		return healthcheck(ctx, rc), false
	}
	hc := healthcheck(ctx, rc)
	if hc.OK {
		return hc, false
	}
	// Confirm: a single transient non-2xx is not a crash. The wait is
	// ctx-aware so an aborted/timed-out scan doesn't stall here.
	for i := 0; i < healthConfirmPolls; i++ {
		select {
		case <-ctx.Done():
			return hc, false
		case <-time.After(time.Duration(healthConfirmDelayMs) * time.Millisecond):
		}
		retry := healthcheck(ctx, rc)
		if retry.OK {
			return retry, false
		}
		hc = retry
	}
	return hc, true
}

func bumpOnCrash(f *finding.Finding, hc HealthResult, crashed bool) *finding.Finding {
	if f == nil || !crashed {
		return f
	}
	note := fmt.Sprintf(" Post-test healthcheck failed (status=%d) and stayed down across confirmation polls; treating as server crash.", hc.Status)
	f.Severity = severity.Critical
	f.Description += note
	return f
}

// preflightUnhealthy reports that the target was already unhealthy
// before any WS test ran, so crash-attribution was disabled for this
// run. It is :high (operator needs to know coverage is degraded) but
// not :critical (it is not evidence of a WS vulnerability).
func preflightUnhealthy(target string, baseline HealthResult) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "Target unhealthy before WS tests; crash-attribution disabled",
		Severity:    severity.High,
		Endpoint:    target + "/health",
		Description: fmt.Sprintf("The health endpoint returned %d before any WebSocket test ran. Burst/fuzz tests still execute, but a post-test health failure cannot be blamed on them, so no crash findings are raised this run.", baseline.Status),
		Evidence:    map[string]any{"baseline-health-status": baseline.Status},
		Recommendation: "Re-run once the target is healthy (GET /health returns 2xx) to get reliable WS crash detection.",
	})
}

// ---------------------------------------------------------------------------
// Sub-tests

func testUnauthConnection(ctx context.Context, rc probes.RunContext) *finding.Finding {
	url := wsURL(rc, "", "")
	conn := attemptConnect(ctx, rc, url, "")
	defer closeQuietly(conn.Conn)
	if !conn.Opened || conn.Closed {
		return nil
	}
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "WebSocket accepts unauthenticated connections",
		Severity:    severity.High,
		Endpoint:    url,
		Description: "Connected to a collaboration channel without any session cookie and the server did not close the connection. Expected upgrade rejection (401) or immediate close.",
		Evidence: map[string]any{
			"opened":      true,
			"http-status": conn.HTTPStatus,
		},
		Repro: []string{
			"wscat -n " + url,
			"Observe: connection stays open without Cookie header",
		},
		Recommendation: "Reject WS upgrade with 401 when no valid session_id cookie is present.",
	})
}

// testMalformedFrames sends each malformed payload on its own
// connection, with a fresh health baseline before and a sustained check
// after, so a server crash can be pinned to the exact frame that caused
// it rather than reported against the whole batch. On the first frame
// that crashes the server it stops (the upstream is down; remaining
// frames can't be tested cleanly) and records which frames went
// untested.
func testMalformedFrames(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	url := wsURL(rc, "", "")
	if rc.WSDocID == "" {
		return []*finding.Finding{infoSkip("test-malformed-frames", url, "no :ws-doc-id resolved during bootstrap")}
	}
	frames := []labeledPayload{
		{label: "random-bytes", data: randomBytes(64), typ: websocket.MessageBinary},
		{label: "json-text", data: []byte(`{"type":"sync","payload":"nope"}`), typ: websocket.MessageText},
		{label: "empty-binary", data: []byte{}, typ: websocket.MessageBinary},
	}

	var out []*finding.Finding
	for i, fr := range frames {
		// Fresh baseline before every frame: the prior frame may have
		// left the server in any state.
		frameBaseline := healthcheck(ctx, rc)
		result := sendAndWatch(ctx, rc, url, []labeledPayload{fr})
		hc, crashed := postTestHealth(ctx, rc, frameBaseline, result.Opened)

		if crashed {
			out = append(out, malformedCrashFinding(url, fr.label, hc))
			if rest := frames[i+1:]; len(rest) > 0 {
				out = append(out, malformedIndeterminate(url, labelsOf(rest)))
			}
			return out // server is down; stop fuzzing it.
		}
		if crashDetected(result) {
			out = append(out, malformedAbnormalClose(url, fr.label, result))
		}
	}
	return out
}

func labelsOf(ps []labeledPayload) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.label
	}
	return out
}

func malformedCrashFinding(url, frame string, hc HealthResult) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "Malformed WebSocket frame crashes the server: " + frame,
		Severity:    severity.Critical,
		Endpoint:    url,
		Description: fmt.Sprintf("Sending a single %q frame to the collaboration channel degraded the health endpoint to %d, sustained across confirmation polls. A single authenticated client can crash the server with one frame.", frame, hc.Status),
		Evidence:    map[string]any{"frame": frame, "health-status": hc.Status},
		Repro: []string{
			"Open an authenticated WS to /collaboration/<type>:<uuid>",
			fmt.Sprintf("Send one %q frame", frame),
			"GET <target>/health and observe a sustained non-2xx",
		},
		Recommendation: "Guard frame decoding against this input (e.g. reject zero-length/short frames before the Yjs sync decoder reads the type byte) and wrap handling in try/catch so a decode error closes the connection (1003) instead of crashing the process.",
	})
}

func malformedAbnormalClose(url, frame string, result sendWatchResult) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "Server closed connection abnormally on malformed frame: " + frame,
		Severity:    severity.Medium,
		Endpoint:    url,
		Description: fmt.Sprintf("A single %q frame caused the server to close with code %d. The server survived (health stayed up) but an abnormal close on malformed input suggests unvalidated frame handling.", frame, result.CloseCode),
		Evidence: map[string]any{
			"frame":        frame,
			"close-code":   result.CloseCode,
			"close-reason": result.CloseReason,
		},
		Recommendation: "Validate Yjs sync frames and close with 1003 (unsupported data) on schema violation.",
	})
}

func malformedIndeterminate(url string, untested []string) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "Malformed-frame tests indeterminate (server down from a prior frame)",
		Severity:    severity.Info,
		Endpoint:    url,
		Description: fmt.Sprintf("The server crashed on an earlier frame and did not recover in time, so these frames were not tested: %s. Re-run once the server is healthy to test them.", strings.Join(untested, ", ")),
		Evidence:    map[string]any{"untested-frames": untested},
		Recommendation: "Fix the crashing frame, then re-run to cover the remaining malformed-frame cases.",
	})
}

func testOversizedFrames(ctx context.Context, rc probes.RunContext) *finding.Finding {
	url := wsURL(rc, "", "")
	if rc.WSDocID == "" {
		return infoSkip("test-oversized-frames", url, "no :ws-doc-id resolved during bootstrap")
	}
	payloads := make([]labeledPayload, 0, len(oversizedSizes))
	for _, n := range oversizedSizes {
		payloads = append(payloads, labeledPayload{
			label: fmt.Sprintf("%d-bytes", n),
			data:  bytesOfSize(n),
			typ:   websocket.MessageBinary,
		})
	}
	baseline := healthcheck(ctx, rc)
	result := sendAndWatch(ctx, rc, url, payloads)
	hc, crashed := postTestHealth(ctx, rc, baseline, result.Opened)
	biggest := 0
	for _, n := range result.Sent {
		// Sent labels are "<n>-bytes" — pull the number out.
		var bytes int
		_, err := fmt.Sscanf(n, "%d-bytes", &bytes)
		if err == nil && bytes > biggest {
			biggest = bytes
		}
	}
	if crashDetected(result) {
		f := mustFinding(finding.Finding{
			Category:    finding.CategoryWebsocket,
			Title:       "Server crashed during oversized-frame progression",
			Severity:    severity.Critical,
			Endpoint:    url,
			Description: fmt.Sprintf("Connection closed with code %d while sending frames up to %d bytes.", result.CloseCode, biggest),
			Evidence: map[string]any{
				"sizes-sent": result.Sent,
				"close-code": result.CloseCode,
			},
			Repro: []string{
				"Open authenticated WS",
				"Send binary frames at 1KB, 100KB, 1MB, 10MB",
				"Observe abnormal close",
			},
			Recommendation: "Enforce maxPayload on the WebSocket server and reject with code 1009 before processing.",
		})
		return bumpOnCrash(f, hc, crashed)
	}
	if biggest >= mbThreshold && result.StillOpen {
		return mustFinding(finding.Finding{
			Category:    finding.CategoryWebsocket,
			Title:       "WebSocket accepts oversized frames without rejection",
			Severity:    severity.Medium,
			Endpoint:    url,
			Description: fmt.Sprintf("Server accepted a frame of %d bytes without closing. Frames over 1MB should be rejected to bound memory and avoid DoS.", biggest),
			Evidence: map[string]any{
				"sizes-sent": result.Sent,
				"still-open": true,
			},
			Repro: []string{
				"Open authenticated WS",
				"Send a 1MB binary frame",
				"Observe: connection stays open, no 1009 close",
			},
			Recommendation: "Set maxPayload <= 1MB on WebSocketServer.",
		})
	}
	return nil
}

func testUnexpectedMessageTypes(ctx context.Context, rc probes.RunContext) *finding.Finding {
	url := wsURL(rc, "", "")
	if rc.WSDocID == "" {
		return infoSkip("test-unexpected-message-types", url, "no :ws-doc-id resolved during bootstrap")
	}
	baseline := healthcheck(ctx, rc)
	result := sendAndWatch(ctx, rc, url, []labeledPayload{
		{label: "text-as-binary", data: []byte("hello-from-the-fuzzer"), typ: websocket.MessageText},
		{label: "oversized-ping", data: bytesOfSize(256), typ: websocket.MessageBinary},
	})
	hc, crashed := postTestHealth(ctx, rc, baseline, result.Opened)
	if crashDetected(result) {
		f := mustFinding(finding.Finding{
			Category:    finding.CategoryWebsocket,
			Title:       "Server closed abnormally on unexpected message types",
			Severity:    severity.Medium,
			Endpoint:    url,
			Description: fmt.Sprintf("Sent a JSON text frame and a 256-byte binary frame (used in place of a non-spec ping). Server closed with code %d.", result.CloseCode),
			Evidence: map[string]any{
				"close-code": result.CloseCode,
				"sent":       result.Sent,
			},
			Repro: []string{
				"Send a text frame to a binary-expecting channel",
				"Send a 256-byte binary frame",
			},
			Recommendation: "Ignore unsupported frame types or close cleanly with 1003.",
		})
		return bumpOnCrash(f, hc, crashed)
	}
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "WebSocket unexpected-type behavior recorded",
		Severity:    severity.Info,
		Endpoint:    url,
		Description: "Text and oversized frames did not crash the server. Informational baseline.",
		Evidence: map[string]any{
			"closed":     result.Closed,
			"close-code": result.CloseCode,
			"sent":       result.Sent,
		},
		Recommendation: "No action required; informational baseline.",
	})
}

func testNonExistentDoc(ctx context.Context, rc probes.RunContext) *finding.Finding {
	url := wsURL(rc, defaultDocType, nonexistentDocID)
	conn := attemptConnect(ctx, rc, url, rc.SessionCookie)
	defer closeQuietly(conn.Conn)
	if conn.HTTPStatus == 403 {
		return mustFinding(finding.Finding{
			Category:    finding.CategoryWebsocket,
			Title:       "Non-existent document returns 403 on collaboration upgrade",
			Severity:    severity.Info,
			Endpoint:    url,
			Description: "Server returned HTTP 403 for a doc UUID that doesn't exist. This is acceptable behavior.",
			Evidence:    map[string]any{"http-status": 403},
			Recommendation: "No action required.",
		})
	}
	if conn.Opened && !conn.Closed {
		return mustFinding(finding.Finding{
			Category:    finding.CategoryWebsocket,
			Title:       "Non-existent document accepts WS connection",
			Severity:    severity.Info,
			Endpoint:    url,
			Description: "Server opened a collaboration session for a doc UUID that doesn't exist. This is by design for Yjs auto-create, but should be verified against expected access control.",
			Evidence:    map[string]any{"opened": true},
			Recommendation: "Confirm intentional: workspace membership check is run for all collab upgrades.",
		})
	}
	return nil
}

// ---------------------------------------------------------------------------
// Burst tests

func testConnectionBurst(ctx context.Context, rc probes.RunContext) *finding.Finding {
	url := wsURL(rc, "", "")
	if rc.WSDocID == "" {
		return infoSkip("test-ws-connection-burst", url, "no :ws-doc-id resolved during bootstrap")
	}
	baseline := healthcheck(ctx, rc)
	conns := burstConnect(ctx, rc, url, connBurstCount)
	time.Sleep(time.Duration(settleMs) * time.Millisecond)
	// Count while the burst connections are still open, then probe
	// health (also while open), then close. crash attribution requires
	// at least one connection to have actually opened — if every upgrade
	// was rejected, the burst never reached the upstream.
	rejected, opened, stillOpen := 0, 0, 0
	codes := map[int]int{}
	statuses := map[int]int{}
	for _, c := range conns {
		if secureRejection(c) {
			rejected++
		}
		if c.Opened {
			opened++
		}
		if c.Opened && !c.Closed {
			stillOpen++
		}
		if c.Closed && c.CloseCode != 0 {
			codes[c.CloseCode]++
		}
		if c.HTTPStatus != 0 {
			statuses[c.HTTPStatus]++
		}
	}
	hc, crashed := postTestHealth(ctx, rc, baseline, opened > 0)
	for _, c := range conns {
		closeQuietly(c.Conn)
	}
	evidence := map[string]any{
		"attempted":     connBurstCount,
		"opened":        opened,
		"rejected":      rejected,
		"still-open":    stillOpen,
		"close-codes":   codes,
		"http-statuses": statuses,
	}
	if crashed {
		evidence["health-status"] = hc.Status
		return mustFinding(finding.Finding{
			Category: finding.CategoryWebsocket,
			Title:    "Server health degraded after WS connection burst",
			Severity: severity.Critical,
			Endpoint: url,
			Description: fmt.Sprintf("After opening %d concurrent WS connections the health endpoint returned %d.", connBurstCount, hc.Status),
			Evidence: evidence,
			Repro: []string{
				fmt.Sprintf("Open %d concurrent WS upgrades to %s", connBurstCount, url),
				"GET <target>/health",
				"Observe non-200 status",
			},
			Recommendation: "Cap concurrent collaboration upgrades per IP and reject the excess at the HTTP layer before allocating a Yjs document.",
		})
	}
	if rejected == 0 {
		return mustFinding(finding.Finding{
			Category:    finding.CategoryWebsocket,
			Title:       "WebSocket accepts a connection burst without throttling",
			Severity:    severity.Medium,
			Endpoint:    url,
			Description: fmt.Sprintf("%d concurrent WS upgrades all completed with no rejection or policy close. Sensitive endpoints should bound connection rate per IP.", connBurstCount),
			Evidence:    evidence,
			Repro: []string{
				fmt.Sprintf("Open %d concurrent WS upgrades to %s", connBurstCount, url),
				"Observe: zero non-clean closes and zero upgrade rejections",
			},
			Recommendation: "Apply an IP-scoped connection limiter to the /collaboration/* upgrade. Reject excess upgrades with HTTP 429 or close with a policy/1008 frame; the exact code is implementation choice.",
		})
	}
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "WebSocket connection burst observed throttling",
		Severity:    severity.Info,
		Endpoint:    url,
		Description: fmt.Sprintf("%d of %d upgrade attempts were rejected or closed with a non-clean code. Rate-limit signal present.", rejected, connBurstCount),
		Evidence:    evidence,
		Recommendation: "No action required; baseline of throttling behavior recorded.",
	})
}

func testMessageBurst(ctx context.Context, rc probes.RunContext) *finding.Finding {
	url := wsURL(rc, "", "")
	if rc.WSDocID == "" {
		return infoSkip("test-ws-message-burst", url, "no :ws-doc-id resolved during bootstrap")
	}
	baseline := healthcheck(ctx, rc)
	result := messageBurst(ctx, rc, url)
	// Only attributable if the connection opened and frames actually
	// went out — a burst that sent zero frames cannot have crashed
	// anything.
	hc, crashed := postTestHealth(ctx, rc, baseline, result.Opened && result.SendsAttempted > 0)
	evidence := map[string]any{
		"opened":           result.Opened,
		"still-open":       result.StillOpen,
		"closed":           result.Closed,
		"close-code":       result.CloseCode,
		"close-reason":     result.CloseReason,
		"sends-attempted":  result.SendsAttempted,
	}
	if crashed {
		evidence["health-status"] = hc.Status
		return mustFinding(finding.Finding{
			Category: finding.CategoryWebsocket,
			Title:    "Server health degraded after WS message burst",
			Severity: severity.Critical,
			Endpoint: url,
			Description: fmt.Sprintf("After sending %d frames in <%d ms the health endpoint returned %d.", result.SendsAttempted, burstWindowMs, hc.Status),
			Evidence: evidence,
			Repro: []string{
				"Open authenticated WS",
				fmt.Sprintf("Send %d small binary frames as fast as possible", msgBurstCount),
				"GET <target>/health",
			},
			Recommendation: "Wrap message handling so per-conn flooding cannot stall the event loop. A per-conn rate limiter that drops or closes is the standard mitigation.",
		})
	}
	if result.Opened && result.StillOpen {
		return mustFinding(finding.Finding{
			Category:    finding.CategoryWebsocket,
			Title:       "WebSocket per-connection message rate not bounded",
			Severity:    severity.Medium,
			Endpoint:    url,
			Description: fmt.Sprintf("%d frames in <%d ms left the connection open with no throttle signal. Per-connection message rate should be capped.", result.SendsAttempted, burstWindowMs),
			Evidence:    evidence,
			Repro: []string{
				"Open authenticated WS",
				fmt.Sprintf("Send %d small binary frames in <1s", msgBurstCount),
				"Observe: connection stays open, no policy close",
			},
			Recommendation: "Track messages-per-second per connection and close with a policy code (1008) or drop frames after the cap. The exact code is implementation choice.",
		})
	}
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "WebSocket message burst observed throttling",
		Severity:    severity.Info,
		Endpoint:    url,
		Description: fmt.Sprintf("%d frames triggered closure with code %d. Rate-limit signal present.", result.SendsAttempted, result.CloseCode),
		Evidence:    evidence,
		Recommendation: "No action required; baseline of throttling behavior recorded.",
	})
}

// ---------------------------------------------------------------------------
// Bootstrap doc (discover-or-create a wiki)

type seedResult struct {
	OK      bool
	DocID   string
	DocType string
	Source  string
	Err     error
}

func bootstrapDoc(ctx context.Context, rc probes.RunContext) seedResult {
	if rc.SessionJar == nil {
		return seedResult{Err: fmt.Errorf("no session jar")}
	}
	// Try to list existing wikis.
	list := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    "GET",
		URL:       httpBase(rc) + "/api/documents?type=wiki",
		Jar:       rc.SessionJar,
		TimeoutMs: 5000,
	})
	if list.Status == 200 {
		if id := pickWikiID(list.Body); id != "" {
			return seedResult{OK: true, DocID: id, DocType: defaultDocType, Source: "existing"}
		}
	}
	// Fall back to creating one.
	headers := map[string]string{}
	if rc.CSRFToken != "" {
		headers["x-csrf-token"] = rc.CSRFToken
	}
	create := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    "POST",
		URL:       httpBase(rc) + "/api/documents",
		Headers:   headers,
		Jar:       rc.SessionJar,
		Body:      map[string]any{"title": "shipshapesec-ws-probe", "document_type": "wiki"},
		TimeoutMs: 5000,
	})
	if create.Status != 201 {
		return seedResult{Err: fmt.Errorf("create status %d", create.Status)}
	}
	var doc struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(create.Body), &doc); err != nil || doc.ID == "" {
		return seedResult{Err: fmt.Errorf("parse create response: %w", err)}
	}
	return seedResult{OK: true, DocID: doc.ID, DocType: defaultDocType, Source: "created"}
}

func pickWikiID(body string) string {
	var docs []map[string]any
	if err := json.Unmarshal([]byte(body), &docs); err != nil {
		return ""
	}
	for _, d := range docs {
		if dt, _ := d["document_type"].(string); dt == "wiki" {
			if id, _ := d["id"].(string); id != "" {
				return id
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Send-and-watch primitive

type labeledPayload struct {
	label string
	data  []byte
	typ   websocket.MessageType
}

type sendWatchResult struct {
	Opened      bool
	Closed      bool
	StillOpen   bool
	CloseCode   int
	CloseReason string
	Sent        []string
	Err         string
}

func sendAndWatch(ctx context.Context, rc probes.RunContext, url string, payloads []labeledPayload) sendWatchResult {
	dialCtx, cancel := context.WithTimeout(ctx, time.Duration(connectTimeoutMs)*time.Millisecond)
	defer cancel()
	opts := &websocket.DialOptions{HTTPHeader: http.Header{}}
	if rc.SessionCookie != "" {
		opts.HTTPHeader.Set("Cookie", rc.SessionCookie)
	}
	conn, _, err := websocket.Dial(dialCtx, url, opts)
	if err != nil {
		return sendWatchResult{Err: err.Error()}
	}
	defer closeQuietly(conn)

	res := sendWatchResult{Opened: true}
	for _, p := range payloads {
		// Oversized payloads (up to 10MB) need more than the settle
		// window to flush, or the write times out and the frame is
		// silently recorded as not-sent — a false negative.
		writeCtx, wc := context.WithTimeout(ctx, time.Duration(connectTimeoutMs)*time.Millisecond)
		err := conn.Write(writeCtx, p.typ, p.data)
		wc()
		if err == nil {
			res.Sent = append(res.Sent, p.label)
		}
		time.Sleep(time.Duration(settleMs) * time.Millisecond)
	}
	// Settle and probe close state via a short read.
	readCtx, rc2 := context.WithTimeout(ctx, time.Duration(settleMs)*time.Millisecond)
	defer rc2()
	_, _, err = conn.Read(readCtx)
	if err != nil {
		if ce := websocket.CloseStatus(err); ce != -1 {
			res.Closed = true
			res.CloseCode = int(ce)
			res.CloseReason = err.Error()
		}
	} else {
		res.StillOpen = true
	}
	return res
}

func crashDetected(r sendWatchResult) bool {
	if !r.Closed {
		return false
	}
	switch r.CloseCode {
	case 1000, 1001, 1005, 0:
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// Burst helpers

func burstConnect(ctx context.Context, rc probes.RunContext, url string, n int) []ConnectResult {
	var wg sync.WaitGroup
	results := make([]ConnectResult, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = attemptConnect(ctx, rc, url, rc.SessionCookie)
		}(i)
	}
	wg.Wait()
	return results
}

func secureRejection(c ConnectResult) bool {
	if c.HTTPStatus >= 400 {
		return true
	}
	if c.Closed && c.CloseCode != 0 && c.CloseCode != 1000 && c.CloseCode != 1001 && c.CloseCode != 1005 {
		return true
	}
	if !c.Opened && c.HTTPStatus == 0 {
		return true
	}
	return false
}

type messageBurstResult struct {
	Opened         bool
	StillOpen      bool
	Closed         bool
	CloseCode      int
	CloseReason    string
	SendsAttempted int
}

func messageBurst(ctx context.Context, rc probes.RunContext, url string) messageBurstResult {
	dialCtx, cancel := context.WithTimeout(ctx, time.Duration(connectTimeoutMs)*time.Millisecond)
	defer cancel()
	opts := &websocket.DialOptions{HTTPHeader: http.Header{}}
	if rc.SessionCookie != "" {
		opts.HTTPHeader.Set("Cookie", rc.SessionCookie)
	}
	conn, _, err := websocket.Dial(dialCtx, url, opts)
	if err != nil {
		return messageBurstResult{}
	}
	defer closeQuietly(conn)

	r := messageBurstResult{Opened: true}
	payload := []byte{0, 0} // valid-looking Yjs sync prefix
	for i := 0; i < msgBurstCount; i++ {
		writeCtx, wc := context.WithTimeout(ctx, 200*time.Millisecond)
		err := conn.Write(writeCtx, websocket.MessageBinary, payload)
		wc()
		if err == nil {
			r.SendsAttempted++
		}
	}
	time.Sleep(time.Duration(burstWindowMs) * time.Millisecond)
	readCtx, rc2 := context.WithTimeout(ctx, time.Duration(settleMs)*time.Millisecond)
	defer rc2()
	if _, _, err := conn.Read(readCtx); err != nil {
		if ce := websocket.CloseStatus(err); ce != -1 {
			r.Closed = true
			r.CloseCode = int(ce)
			r.CloseReason = err.Error()
		}
	} else {
		r.StillOpen = true
	}
	return r
}

// ---------------------------------------------------------------------------
// Tiny helpers

func bytesOfSize(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = 'A'
	}
	return out
}

func randomBytes(n int) []byte {
	out := make([]byte, n)
	_, _ = rand.Read(out)
	return out
}

// suiteSkip reports that the entire WS test-suite was skipped for want
// of a session. Unlike infoSkip (which marks benign per-sub-test skips
// such as a missing seeded doc), this is :high because it means the
// whole authenticated WebSocket surface went untested.
func suiteSkip(url string) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       "Authenticated coverage lost: WS test-suite skipped (no session cookie)",
		Severity:    severity.High,
		Endpoint:    url,
		Description: "No shared session cookie was available, so every WebSocket frame-validation, burst, and fuzzing test was skipped. The authenticated WS surface went entirely untested.",
		Recommendation: "Provide valid --login so the runner can bootstrap a session and seed a wiki doc for the WS tests.",
	})
}

func infoSkip(testName, url, reason string) *finding.Finding {
	return mustFinding(finding.Finding{
		Category:    finding.CategoryWebsocket,
		Title:       fmt.Sprintf("Skipped %s (%s)", testName, shortReason(reason)),
		Severity:    severity.Info,
		Endpoint:    url,
		Description: fmt.Sprintf("Cannot run %s — %s. Without an authenticated session and a real wiki room every frame test would hit a 403/non-existent surface, which masks the real validation behavior.", testName, reason),
		Recommendation: "Bootstrap a session and seed a wiki doc so the WS frame-validation tests have a real target.",
	})
}

func shortReason(reason string) string {
	if strings.Contains(reason, "session cookie") {
		return "no session cookie"
	}
	if strings.Contains(reason, "ws-doc-id") {
		return "no seeded wiki doc"
	}
	return reason
}

func mustFinding(in finding.Finding) *finding.Finding {
	out, err := finding.New(in)
	if err != nil {
		return nil
	}
	return out
}

