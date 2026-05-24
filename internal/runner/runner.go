// Package runner orchestrates a probe run. RunHeadless is the CI / no-
// TTY entry point: it bootstraps any shared session needed by probes,
// runs probes in parallel, streams findings to stdout as they arrive,
// and writes findings.json + findings.md.
//
// Bootstrap is currently a stub — when the auth + websocket probes
// land, the runner will call into them here before fanning out.
package runner

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/logging"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/probes/auth"
	"shipshapesec/internal/report"
	"shipshapesec/internal/severity"
)

// Result is what every run returns regardless of mode.
type Result struct {
	Findings    []*finding.Finding
	MaxSeverity severity.Level
	ExitCode    int
	JSONPath    string
	MDPath      string
}

// HeadlessOptions tunes RunHeadless. Stdout/Stderr default to
// os.Stdout/os.Stderr; tests inject buffers.
type HeadlessOptions struct {
	Cfg    config.Config
	Probes []probes.Probe
	HTTP   httpclient.Doer

	Stdout io.Writer
	Stderr io.Writer

	// Logger is the structured logger used for bootstrap chatter,
	// probe-error notifications, and progress events. Nil = discard
	// (useful for tests that don't want log noise on stderr).
	Logger *slog.Logger

	// SkipReports disables writing findings.{json,md}. Tests use this
	// to avoid scattering temp files when they only care about the
	// Result envelope.
	SkipReports bool
}

// RunHeadless runs probes against cfg with no TUI. Each probe runs in
// its own goroutine; findings stream to opts.Stdout in
// "[SEV] [category] title" lines as soon as a probe resolves. When
// all probes are done the reports are written (unless SkipReports is
// set) and a summary line lands on stdout.
func RunHeadless(ctx context.Context, opts HeadlessOptions) (Result, error) {
	stdout := opts.Stdout
	if stdout == nil {
		stdout = &nullWriter{}
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = &nullWriter{}
	}
	logger := opts.Logger
	if logger == nil {
		logger = logging.Discard()
	}
	httpDoer := opts.HTTP
	if httpDoer == nil {
		httpDoer = httpclient.New()
	}

	rc := probes.RunContext{
		Cfg:  opts.Cfg,
		HTTP: httpDoer,
	}
	if opts.Cfg.Target != "" {
		if !auth.AdminLoginProvided(opts.Cfg) {
			logger.Warn("bootstrap.using_default_creds",
				"email", auth.DefaultAdminCreds.Email,
				"hint", "pass --login email:password to scan as a specific account")
		}
		logger.Debug("bootstrap.admin.start", "target", opts.Cfg.Target)
		admin := auth.BootstrapAdmin(ctx, httpDoer, opts.Cfg)
		if admin.Err != nil {
			logger.Warn("bootstrap.admin.failed",
				"reason", admin.Err.Error(),
				"target", opts.Cfg.Target)
		} else {
			rc.SessionJar = admin.Jar
			rc.SessionCookie = admin.CookieHeader
			rc.CSRFToken = admin.CSRFToken
			logger.Debug("bootstrap.admin.ok")
		}
		logger.Debug("bootstrap.non_admin.start")
		non := auth.BootstrapNonAdmin(ctx, httpDoer, opts.Cfg)
		if non.Err != nil {
			logger.Warn("bootstrap.non_admin.failed",
				"reason", non.Err.Error())
		} else {
			rc.NonAdminJar = non.Jar
			rc.NonAdminCookie = non.CookieHeader
			logger.Debug("bootstrap.non_admin.ok")
		}
	}

	type batch struct {
		category finding.Category
		findings []*finding.Finding
		err      error
	}
	results := make(chan batch, len(opts.Probes))
	var wg sync.WaitGroup
	for _, p := range opts.Probes {
		wg.Add(1)
		go func(p probes.Probe) {
			defer wg.Done()
			fs, err := p.Run(ctx, rc)
			results <- batch{category: p.Category(), findings: fs, err: err}
		}(p)
	}
	go func() { wg.Wait(); close(results) }()

	aggregate := make([]*finding.Finding, 0, 64)
	for b := range results {
		if b.err != nil {
			logger.Warn("probe.errored",
				"probe", string(b.category),
				"err", b.err.Error())
		}
		logger.Debug("probe.done",
			"probe", string(b.category),
			"findings", len(b.findings))
		for _, f := range b.findings {
			_, _ = fmt.Fprintln(stdout, formatStreamLine(b.category, f))
			aggregate = append(aggregate, f)
		}
	}

	max := severity.Max(report.SeverityLevels(aggregate))
	result := Result{
		Findings:    aggregate,
		MaxSeverity: max,
		ExitCode:    severity.ExitCode(max),
	}

	if !opts.SkipReports {
		jsonPath, err := report.WriteJSON(opts.Cfg.Out, aggregate)
		if err != nil {
			return result, fmt.Errorf("write json report: %w", err)
		}
		result.JSONPath = jsonPath
		mdPath, err := report.WriteMarkdown(opts.Cfg.Out, aggregate)
		if err != nil {
			return result, fmt.Errorf("write markdown report: %w", err)
		}
		result.MDPath = mdPath

		_, _ = fmt.Fprintln(stdout)
		_, _ = fmt.Fprintf(stdout, "%d findings written to:\n", len(aggregate))
		_, _ = fmt.Fprintf(stdout, "  %s\n", jsonPath)
		_, _ = fmt.Fprintf(stdout, "  %s\n", mdPath)
		maxLabel := "none"
		if max != severity.None {
			maxLabel = string(max)
		}
		_, _ = fmt.Fprintf(stdout, "exit-code=%d max-severity=%s\n", result.ExitCode, maxLabel)
	}

	return result, nil
}

func formatStreamLine(cat finding.Category, f *finding.Finding) string {
	sev := strings.ToUpper(string(f.Severity))
	if sev == "" {
		sev = "?"
	}
	title := f.Title
	if title == "" {
		title = "(untitled)"
	}
	return fmt.Sprintf("[%s] [%s] %s", sev, cat, title)
}

type nullWriter struct{}

func (nullWriter) Write(p []byte) (int, error) { return len(p), nil }
