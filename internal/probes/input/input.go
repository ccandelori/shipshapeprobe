// Package input probes Ship's user-content surfaces for stored XSS,
// reflected XSS, SQL injection (error / timing / boolean), and missing
// length validation. The endpoint catalogue lives in endpoints.go;
// payload sets + pure helpers in payloads.go.
//
// Stored-XSS + length probes need an authenticated session — the
// runner threads it in via RunContext.SessionJar. Without a jar, those
// sub-tests are skipped (emitting an :info bootstrap finding) but
// reflected-XSS + SQLi against the unauthenticated reflected endpoints
// still run.
package input

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

type Probe struct{}

func (p Probe) Category() finding.Category { return finding.CategoryInput }

func init() { probes.Register(Probe{}) }

func (p Probe) Run(ctx context.Context, rc probes.RunContext) ([]*finding.Finding, error) {
	var out []*finding.Finding
	if rc.SessionJar == nil {
		out = append(out, bootstrapSkip(rc.Cfg.Target))
	} else {
		out = append(out, runStoredXSS(ctx, rc)...)
		out = append(out, runLength(ctx, rc)...)
	}
	out = append(out, runReflectedXSS(ctx, rc)...)
	out = append(out, runSQLi(ctx, rc)...)
	return out, nil
}

func bootstrapSkip(target string) *finding.Finding {
	return finding.MustNew(finding.Finding{
		Category: finding.CategoryInput,
		Title:    "Authenticated coverage lost: input probe could not bootstrap a session",
		Severity: severity.High,
		Endpoint: "/api/auth/login",
		Description: fmt.Sprintf(
			"Input probe could not authenticate against %s. Stored-XSS and length probes were "+
				"skipped; reflected-XSS and SQLi probes still ran (those endpoints will "+
				"return 401 without a session, yielding no findings).",
			target),
		Repro: []string{
			"POST " + target + "/api/auth/login with the configured credentials",
			"Inspect the response body for the failure reason",
		},
		Recommendation: "Re-run with --login email:password against a target seeded with credentials.",
	})
}

// ---------------------------------------------------------------------------
// Stored XSS

func runStoredXSS(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	var out []*finding.Finding
	for _, ep := range WritableEndpoints {
		for _, field := range ep.Fields {
			for _, payload := range XSSPayloads {
				body := SubstitutePayload(PlacePayload(ep, field), payload).(map[string]any)
				result := exerciseWrite(ctx, rc, ep, body)
				if result.Read.Body == "" || !PayloadReflected(result.Read.Body, payload) {
					continue
				}
				out = appendValid(out, storedXSSFinding(ep, field, payload, result))
			}
		}
	}
	return out
}

type writeResult struct {
	Create    httpclient.Response
	Read      httpclient.Response
	CreatedID string
}

// exerciseWrite dispatches on ep.Kind. CREATE entries POST body and
// readback by id; UPDATE entries seed a doc, PATCH it, then read back.
func exerciseWrite(ctx context.Context, rc probes.RunContext, ep WritableEndpoint, body map[string]any) writeResult {
	if ep.Kind == "update" {
		return seedPatchReadback(ctx, rc, ep, body)
	}
	return postAndReadback(ctx, rc, ep, body)
}

func postAndReadback(ctx context.Context, rc probes.RunContext, ep WritableEndpoint, body map[string]any) writeResult {
	create := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    ep.Method,
		URL:       rc.Cfg.Target + ep.Path,
		Jar:       rc.SessionJar,
		Body:      body,
		TimeoutMs: requestTimeoutMs,
	})
	id := parseIDFromBody(create.Body)
	var read httpclient.Response
	if id != "" && ep.Readback.Path != "" {
		read = rc.HTTP.Do(ctx, httpclient.Request{
			Method:    ep.Readback.Method,
			URL:       rc.Cfg.Target + ep.Readback.Path + id,
			Jar:       rc.SessionJar,
			TimeoutMs: requestTimeoutMs,
		})
	}
	return writeResult{Create: create, Read: read, CreatedID: id}
}

func seedPatchReadback(ctx context.Context, rc probes.RunContext, ep WritableEndpoint, body map[string]any) writeResult {
	seed := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    ep.Seed.Method,
		URL:       rc.Cfg.Target + ep.Seed.Path,
		Jar:       rc.SessionJar,
		Body:      ep.Seed.Body,
		TimeoutMs: requestTimeoutMs,
	})
	id := parseIDFromBody(seed.Body)
	var update httpclient.Response
	if id != "" {
		update = rc.HTTP.Do(ctx, httpclient.Request{
			Method:    ep.Method,
			URL:       rc.Cfg.Target + strings.ReplaceAll(ep.PathTemplate, "{id}", id),
			Jar:       rc.SessionJar,
			Body:      body,
			TimeoutMs: requestTimeoutMs,
		})
	}
	var read httpclient.Response
	if id != "" && ep.Readback.Path != "" {
		read = rc.HTTP.Do(ctx, httpclient.Request{
			Method:    ep.Readback.Method,
			URL:       rc.Cfg.Target + ep.Readback.Path + id,
			Jar:       rc.SessionJar,
			TimeoutMs: requestTimeoutMs,
		})
	}
	return writeResult{Create: update, Read: read, CreatedID: id}
}

func parseIDFromBody(body string) string {
	if body == "" {
		return ""
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		return ""
	}
	return out.ID
}

func storedXSSFinding(ep WritableEndpoint, field, payload string, r writeResult) finding.Finding {
	return finding.Finding{
		Category: finding.CategoryInput,
		Endpoint: ep.Path,
		Title: fmt.Sprintf("Stored XSS reflected un-encoded in %s (%s)",
			ep.Path, field),
		Severity: severity.High,
		Description: fmt.Sprintf("Payload %q was posted to %s in the %s field and subsequently "+
			"returned verbatim in the GET response, indicating no server-side HTML escaping on read.",
			payload, ep.Path, field),
		Repro: []string{
			fmt.Sprintf("POST %s with {%q: %q, ...}", ep.Path, field, payload),
			fmt.Sprintf("GET %s<created-id>", ep.Readback.Path),
			"Observe payload reflected without HTML entity encoding",
		},
		Recommendation: "Encode user-controlled strings on output (e.g., escape HTML in rendered fields) or sanitise stored input with a vetted library.",
		Evidence: map[string]any{
			"payload":       payload,
			"field":         field,
			"created-id":    r.CreatedID,
			"create-status": r.Create.Status,
			"read-status":   r.Read.Status,
			"body-excerpt":  BodyExcerpt(r.Read.Body),
		},
	}
}

// ---------------------------------------------------------------------------
// Reflected XSS

func reflectedURL(target string, ep ReflectedEndpoint, payload string) string {
	if ep.Style == "query" {
		return BuildQueryURL(target+ep.Path, ep.Param, payload)
	}
	return BuildPathURL(target+ep.Path, payload)
}

func runReflectedXSS(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	var out []*finding.Finding
	for _, ep := range ReflectedEndpoints {
		for _, payload := range XSSPayloads {
			resp := rc.HTTP.Do(ctx, httpclient.Request{
				Method:    ep.Method,
				URL:       reflectedURL(rc.Cfg.Target, ep, payload),
				Jar:       rc.SessionJar,
				TimeoutMs: requestTimeoutMs,
			})
			if !PayloadReflected(resp.Body, payload) {
				continue
			}
			out = appendValid(out, reflectedXSSFinding(ep, payload, resp))
		}
	}
	return out
}

func reflectedXSSFinding(ep ReflectedEndpoint, payload string, resp httpclient.Response) finding.Finding {
	return finding.Finding{
		Category: finding.CategoryInput,
		Endpoint: ep.Path,
		Title:    fmt.Sprintf("Reflected XSS in %s via %s", ep.Path, ep.Param),
		Severity: severity.Medium,
		Description: fmt.Sprintf("Payload %q supplied via the %s %s parameter was returned "+
			"un-encoded in the response body of %s.",
			payload, ep.Param, ep.Style, ep.Path),
		Repro: []string{
			fmt.Sprintf("curl '%s' with %s=%s", ep.Path, ep.Param, payload),
			"Inspect response body; payload appears verbatim",
		},
		Recommendation: "Encode user-controlled values in error and search responses; never reflect raw input into HTML or JSON-embedded HTML.",
		Evidence: map[string]any{
			"payload":      payload,
			"param":        ep.Param,
			"status":       resp.Status,
			"body-excerpt": BodyExcerpt(resp.Body),
		},
	}
}

// ---------------------------------------------------------------------------
// SQL injection

func runSQLi(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	var out []*finding.Finding
	for _, ep := range ReflectedEndpoints {
		out = append(out, runSQLiForEndpoint(ctx, rc, ep)...)
	}
	return out
}

func runSQLiForEndpoint(ctx context.Context, rc probes.RunContext, ep ReflectedEndpoint) []*finding.Finding {
	var out []*finding.Finding

	// Error + timing payloads.
	for _, payload := range SQLiPayloads {
		timeout := requestTimeoutMs
		if strings.Contains(payload, "pg_sleep") {
			timeout = sqlTimingTimeoutMs
		}
		resp := rc.HTTP.Do(ctx, httpclient.Request{
			Method:    ep.Method,
			URL:       reflectedURL(rc.Cfg.Target, ep, payload),
			Jar:       rc.SessionJar,
			TimeoutMs: timeout,
		})
		if SQLErrorDetected(resp.Body) {
			out = appendValid(out, sqliErrorFinding(ep, payload, resp))
		}
		if strings.Contains(payload, "pg_sleep") && TimingAnomaly(resp.DurationMs) {
			out = appendValid(out, sqliTimingFinding(ep, payload, resp))
		}
	}

	// Boolean-based pair.
	truthy := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    ep.Method,
		URL:       reflectedURL(rc.Cfg.Target, ep, SQLiBooleanPair.Truthy),
		Jar:       rc.SessionJar,
		TimeoutMs: requestTimeoutMs,
	})
	falsy := rc.HTTP.Do(ctx, httpclient.Request{
		Method:    ep.Method,
		URL:       reflectedURL(rc.Cfg.Target, ep, SQLiBooleanPair.Falsy),
		Jar:       rc.SessionJar,
		TimeoutMs: requestTimeoutMs,
	})
	diff := abs(len(truthy.Body) - len(falsy.Body))
	if truthy.Status == 200 && falsy.Status == 200 && diff > 16 {
		out = appendValid(out, sqliBooleanFinding(ep, truthy, falsy))
	}

	return out
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func sqliErrorFinding(ep ReflectedEndpoint, payload string, resp httpclient.Response) finding.Finding {
	return finding.Finding{
		Category: finding.CategoryInput,
		Endpoint: ep.Path,
		Title:    fmt.Sprintf("SQLi (error-based) in %s via %s", ep.Path, ep.Param),
		Severity: severity.High,
		Description: fmt.Sprintf("Payload %q produced a database-error fingerprint in the response body, "+
			"indicating raw concatenation into SQL.", payload),
		Repro: []string{
			fmt.Sprintf("Send %s %s with %s=%s", ep.Method, ep.Path, ep.Param, payload),
			"Observe SQL error / timing anomaly in response",
		},
		Recommendation: "Use parameterised queries everywhere; never interpolate user input into SQL. Add input validation (numeric/UUID coercion) at the route boundary and strip database error messages from public responses.",
		Evidence: map[string]any{
			"payload":      payload,
			"param":        ep.Param,
			"status":       resp.Status,
			"duration-ms":  resp.DurationMs,
			"body-excerpt": BodyExcerpt(resp.Body),
			"detection":    "error-based",
		},
	}
}

func sqliTimingFinding(ep ReflectedEndpoint, payload string, resp httpclient.Response) finding.Finding {
	return finding.Finding{
		Category: finding.CategoryInput,
		Endpoint: ep.Path,
		Title:    fmt.Sprintf("SQLi (timing-based) in %s via %s", ep.Path, ep.Param),
		Severity: severity.High,
		Description: fmt.Sprintf("Payload %q produced a response time of %d ms (> %d ms), "+
			"matching the injected pg_sleep delay.",
			payload, resp.DurationMs, sqlTimingThresholdMs),
		Repro: []string{
			fmt.Sprintf("Send %s %s with %s=%s", ep.Method, ep.Path, ep.Param, payload),
			"Observe response duration exceeds the timing threshold",
		},
		Recommendation: "Use parameterised queries everywhere; never interpolate user input into SQL.",
		Evidence: map[string]any{
			"payload":      payload,
			"param":        ep.Param,
			"status":       resp.Status,
			"duration-ms":  resp.DurationMs,
			"body-excerpt": BodyExcerpt(resp.Body),
			"detection":    "timing",
		},
	}
}

func sqliBooleanFinding(ep ReflectedEndpoint, truthy, falsy httpclient.Response) finding.Finding {
	return finding.Finding{
		Category: finding.CategoryInput,
		Endpoint: ep.Path,
		Title:    fmt.Sprintf("SQLi (boolean-based) in %s via %s", ep.Path, ep.Param),
		Severity: severity.High,
		Description: fmt.Sprintf("Sending '%s' and '%s' produced materially different response bodies "+
			"(sizes %d vs %d bytes, both HTTP 200), indicating the predicate is evaluated server-side.",
			SQLiBooleanPair.Truthy, SQLiBooleanPair.Falsy,
			len(truthy.Body), len(falsy.Body)),
		Repro: []string{
			fmt.Sprintf("Send %s %s with %s=%s", ep.Method, ep.Path, ep.Param, SQLiBooleanPair.Truthy),
			fmt.Sprintf("Send %s %s with %s=%s", ep.Method, ep.Path, ep.Param, SQLiBooleanPair.Falsy),
			"Diff response bodies",
		},
		Recommendation: "Use parameterised queries everywhere; never interpolate user input into SQL.",
		Evidence: map[string]any{
			"truthy-payload": SQLiBooleanPair.Truthy,
			"falsy-payload":  SQLiBooleanPair.Falsy,
			"truthy-size":    len(truthy.Body),
			"falsy-size":     len(falsy.Body),
			"truthy-excerpt": BodyExcerpt(truthy.Body),
			"falsy-excerpt":  BodyExcerpt(falsy.Body),
		},
	}
}

// ---------------------------------------------------------------------------
// Length validation

func runLength(ctx context.Context, rc probes.RunContext) []*finding.Finding {
	var out []*finding.Finding
	for _, ep := range WritableEndpoints {
		for _, field := range ep.Fields {
			for _, size := range LengthSizes {
				body := SubstitutePayload(PlacePayload(ep, field), BuildString(size)).(map[string]any)
				result := exerciseWrite(ctx, rc, ep, body)
				if ServerError(result.Create.Status) {
					out = appendValid(out, length500Finding(ep, field, size, result.Create))
					continue
				}
				if size >= length1MB && result.Create.Status >= 200 && result.Create.Status < 300 {
					out = appendValid(out, lengthAcceptedFinding(ep, field, size, result.Create))
				}
			}
		}
	}
	return out
}

func length500Finding(ep WritableEndpoint, field string, size int, resp httpclient.Response) finding.Finding {
	stackLeaked := StackTracePresent(resp.Body)
	desc := fmt.Sprintf("Posting a %d-byte string in the %s field returned HTTP %d", size, field, resp.Status)
	if stackLeaked {
		desc += " with an unredacted stack trace in the body"
	}
	desc += ". Length validation should reject oversize input with 413 or 400, not surface a 5xx."
	return finding.Finding{
		Category:    finding.CategoryInput,
		Endpoint:    ep.Path,
		Title:       fmt.Sprintf("Server 500 on %d-byte %s at %s", size, field, ep.Path),
		Severity:    severity.Medium,
		Description: desc,
		Repro: []string{
			fmt.Sprintf("POST %s with %s=<%d-byte string>", ep.Path, field, size),
			"Observe HTTP 500 (and optionally a stack trace) in the response",
		},
		Recommendation: "Enforce explicit length limits in the Zod schema (e.g., title.max(500)) and add an Express body-size limit; reject with 400 or 413 before the controller runs.",
		Evidence: map[string]any{
			"size":                 size,
			"field":                field,
			"status":               resp.Status,
			"stack-trace-leaked?":  stackLeaked,
			"body-excerpt":         BodyExcerpt(resp.Body),
		},
	}
}

func lengthAcceptedFinding(ep WritableEndpoint, field string, size int, resp httpclient.Response) finding.Finding {
	return finding.Finding{
		Category: finding.CategoryInput,
		Endpoint: ep.Path,
		Title:    fmt.Sprintf("Endpoint accepts %d-byte %s without rejection", size, field),
		Severity: severity.Low,
		Description: fmt.Sprintf("POST to %s with a %d-byte %s returned HTTP %d. "+
			"Accepting unbounded user input as a single field is a data-integrity concern "+
			"and amplifies later DoS surfaces.", ep.Path, size, field, resp.Status),
		Repro: []string{
			fmt.Sprintf("POST %s with %s=<%d-byte string>", ep.Path, field, size),
			"Observe a 2xx response",
		},
		Recommendation: "Cap each user-controlled field at a documented maximum (e.g., title 500 chars) and reject anything larger with HTTP 400.",
		Evidence: map[string]any{
			"size":         size,
			"field":        field,
			"status":       resp.Status,
			"body-excerpt": BodyExcerpt(resp.Body),
		},
	}
}

// ---------------------------------------------------------------------------
// Helpers

func appendValid(out []*finding.Finding, f finding.Finding) []*finding.Finding {
	v, err := finding.New(f)
	if err != nil {
		return out
	}
	return append(out, v)
}

