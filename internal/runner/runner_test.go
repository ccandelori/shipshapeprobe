package runner

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/logging"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/severity"
)

type fakeProbe struct {
	cat finding.Category
	out []*finding.Finding
	err error
}

func (p fakeProbe) Category() finding.Category { return p.cat }
func (p fakeProbe) Run(_ context.Context, _ probes.RunContext) ([]*finding.Finding, error) {
	return p.out, p.err
}

func mkFinding(t *testing.T, in finding.Finding) *finding.Finding {
	t.Helper()
	f, err := finding.New(in)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRunHeadlessAggregates(t *testing.T) {
	dir := t.TempDir()
	authF := mkFinding(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "auth issue", Severity: severity.High, Description: "d",
	})
	depsF := mkFinding(t, finding.Finding{
		Category: finding.CategoryDeps, Title: "dep cve", Severity: severity.Critical, Description: "d",
	})

	stdout := &bytes.Buffer{}
	res, err := RunHeadless(context.Background(), HeadlessOptions{
		Cfg: config.Config{Out: dir},
		Probes: []probes.Probe{
			fakeProbe{cat: finding.CategoryAuth, out: []*finding.Finding{authF}},
			fakeProbe{cat: finding.CategoryDeps, out: []*finding.Finding{depsF}},
		},
		Stdout: stdout,
	})
	if err != nil {
		t.Fatalf("RunHeadless: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Errorf("len(Findings) = %d; want 2", len(res.Findings))
	}
	if res.MaxSeverity != severity.Critical {
		t.Errorf("MaxSeverity = %q; want critical", res.MaxSeverity)
	}
	if res.ExitCode != 4 {
		t.Errorf("ExitCode = %d; want 4", res.ExitCode)
	}
	if res.JSONPath == "" || res.MDPath == "" {
		t.Errorf("expected report paths; got %+v", res)
	}

	s := stdout.String()
	if !strings.Contains(s, "[HIGH] [auth] auth issue") {
		t.Errorf("missing high/auth line: %s", s)
	}
	if !strings.Contains(s, "[CRITICAL] [deps] dep cve") {
		t.Errorf("missing critical/deps line: %s", s)
	}
	if !strings.Contains(s, "exit-code=4") {
		t.Errorf("missing exit-code summary: %s", s)
	}
}

func TestRunHeadlessEmpty(t *testing.T) {
	dir := t.TempDir()
	res, err := RunHeadless(context.Background(), HeadlessOptions{
		Cfg:    config.Config{Out: dir},
		Probes: nil,
		Stdout: &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("RunHeadless: %v", err)
	}
	if res.ExitCode != 0 {
		t.Errorf("ExitCode = %d; want 0", res.ExitCode)
	}
	if res.MaxSeverity != severity.None {
		t.Errorf("MaxSeverity = %q; want None", res.MaxSeverity)
	}
}

func TestRunHeadlessSurvivesProbeError(t *testing.T) {
	dir := t.TempDir()
	good := mkFinding(t, finding.Finding{
		Category: finding.CategoryAuth, Title: "x", Severity: severity.Medium, Description: "d",
	})
	logBuf := &bytes.Buffer{}
	logger := logging.New(logging.Options{Format: logging.FormatText, Writer: logBuf})
	res, err := RunHeadless(context.Background(), HeadlessOptions{
		Cfg: config.Config{Out: dir},
		Probes: []probes.Probe{
			fakeProbe{cat: finding.CategoryAuth, out: []*finding.Finding{good}},
			fakeProbe{cat: finding.CategoryDeps, err: testErr("boom")},
		},
		Stdout: &bytes.Buffer{},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("RunHeadless: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Errorf("expected 1 finding from surviving probe; got %d", len(res.Findings))
	}
	if !strings.Contains(logBuf.String(), "boom") {
		t.Errorf("log should mention probe error; got: %q", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "probe.errored") {
		t.Errorf("log should use structured event name; got: %q", logBuf.String())
	}
}

func TestRunHeadlessSkipReports(t *testing.T) {
	res, err := RunHeadless(context.Background(), HeadlessOptions{
		Cfg:         config.Config{Out: "/tmp/should-not-be-written"},
		Probes:      nil,
		Stdout:      &bytes.Buffer{},
		SkipReports: true,
	})
	if err != nil {
		t.Fatalf("RunHeadless: %v", err)
	}
	if res.JSONPath != "" || res.MDPath != "" {
		t.Errorf("expected no report paths; got %+v", res)
	}
}

type testErr string

func (e testErr) Error() string { return string(e) }
