package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/format"
	"shipshapesec/internal/historystore"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/logging"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/report"
	"shipshapesec/internal/runner"
	"shipshapesec/internal/suppress"
	"shipshapesec/internal/tui"
)

// scan flags. Most mirror the previous CLI; --no-suppress is new.
var (
	scanFlagTarget        string
	scanFlagWS            string
	scanFlagShipDir       string
	scanFlagOut           string
	scanFlagOnly          string
	scanFlagLogin         string
	scanFlagNonAdminLogin string
	scanFlagHeadless      bool
	scanFlagTUI           bool // forced from the `tui` subcommand
	scanFlagNoSuppress    bool
	scanFlagTimeout       time.Duration
	scanFlagMaxConcurrent int
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run probes against the target and persist the result",
	Long: `Run every selected probe against the target, write
findings.json + findings.md into --out, persist the full record under
--history-dir, and exit with a code matching the worst non-suppressed
severity (0 = clean, 1 = info/low, 2 = medium, 3 = high, 4 = critical).

When stdout is a terminal and --headless is not set, the Bubble Tea
TUI launches; otherwise findings stream to stdout in --format.`,
	RunE: runScan,
}

var tuiCmd = &cobra.Command{
	Use:   "tui",
	Short: "Launch the TUI explicitly (same flags as scan)",
	RunE: func(cmd *cobra.Command, args []string) error {
		scanFlagTUI = true
		return runScan(cmd, args)
	},
}

func init() {
	addScanFlags(scanCmd)
	addScanFlags(tuiCmd)
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(tuiCmd)
}

func addScanFlags(cmd *cobra.Command) {
	p := cmd.Flags()
	p.StringVar(&scanFlagTarget, "target", "", "HTTP base URL of the target")
	p.StringVar(&scanFlagWS, "ws", "", "WebSocket base URL of the target")
	p.StringVar(&scanFlagShipDir, "ship-dir", "", "path to the Ship repo for deps probe")
	p.StringVar(&scanFlagOut, "out", "", "report output directory")
	p.StringVar(&scanFlagOnly, "only", "",
		"comma-separated probe categories (auth, websocket, input, deps, static-review)")
	p.StringVar(&scanFlagLogin, "login", "", "admin login as email:password")
	p.StringVar(&scanFlagNonAdminLogin, "non-admin-login", "",
		"non-admin login as email:password (drives privesc probe)")
	p.BoolVar(&scanFlagHeadless, "headless", false,
		"skip the TUI; stream findings to stdout (auto-on when stdout is not a TTY)")
	p.BoolVar(&scanFlagNoSuppress, "no-suppress", false,
		"ignore the suppression baseline for this run")
	p.DurationVar(&scanFlagTimeout, "timeout", 10*time.Minute,
		"global timeout for the whole scan (0 disables)")
	p.IntVar(&scanFlagMaxConcurrent, "max-concurrent", 8,
		"max parallel HTTP calls across all probes (0 disables the cap)")
}

func runScan(cmd *cobra.Command, args []string) error {
	cfg, err := buildScanConfig()
	if err != nil {
		return err
	}
	if bad := config.UnknownCategories(cfg); len(bad) > 0 {
		names := make([]string, len(bad))
		for i, c := range bad {
			names[i] = string(c)
		}
		return fmt.Errorf("unknown --only categories: %s", strings.Join(names, ", "))
	}

	ctx, stop := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if scanFlagTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, scanFlagTimeout)
		defer cancel()
	}

	// Choose TUI vs headless. --headless overrides; explicit `tui`
	// subcommand also overrides. Otherwise: TTY → TUI.
	tuiMode := scanFlagTUI || (!scanFlagHeadless && isatty.IsTerminal(os.Stdout.Fd()))

	// Build the structured logger. --verbose is shorthand for debug
	// level. TUI mode silences slog (bubbletea owns the screen).
	logLevel := flagLogLevel
	if flagVerbose && logLevel == "info" {
		logLevel = "debug"
	}
	logger, err := logging.FromFlags(flagLogFormat, logLevel)
	if err != nil {
		return err
	}
	if tuiMode {
		logger = logging.Discard()
	}
	logging.SetDefault(logger)

	if !flagQuiet && !tuiMode {
		logger.Info("scan.start",
			"target", cfg.Target,
			"ws", cfg.WS,
			"out", cfg.Out,
			"ship_dir", cfg.ShipDir,
			"probes", scanFlagOnly,
		)
	} else if !flagQuiet && tuiMode {
		fmt.Printf("shipshapesec: target=%s  ws=%s  out=%s  ship-dir=%s\n",
			cfg.Target, cfg.WS, cfg.Out, cfg.ShipDir)
	}

	doer := httpclient.New()
	if scanFlagMaxConcurrent > 0 {
		doer.SetMaxConcurrent(scanFlagMaxConcurrent)
	}
	startedAt := time.Now()

	// When --format is set, the formatted output owns stdout. Silence
	// the runner's streaming lines so the output is parse-clean.
	runnerStdout := io.Writer(os.Stdout)
	if flagFormat != "" {
		runnerStdout = io.Discard
	}

	var findings []*finding.Finding
	if tuiMode {
		res, err := tui.Run(ctx, cfg, doer)
		if err != nil {
			return fmt.Errorf("tui failed: %w", err)
		}
		findings = res.Findings
	} else {
		// SkipReports: scan writes findings.{json,md} after
		// suppression has been applied, so the on-disk reports
		// reflect the suppressed state.
		res, err := runner.RunHeadless(ctx, runner.HeadlessOptions{
			Cfg:         cfg,
			Probes:      probes.Select(cfg),
			HTTP:        doer,
			Stdout:      runnerStdout,
			Stderr:      os.Stderr,
			Logger:      logger,
			SkipReports: true,
		})
		if err != nil {
			return fmt.Errorf("probe run failed: %w", err)
		}
		findings = res.Findings
	}

	// Apply suppression baseline (unless --no-suppress). Load returns an
	// empty baseline (no error) when the file is absent; a real error
	// means the file exists but is unreadable/malformed, which must fail
	// loudly rather than silently scanning with suppression disabled.
	if !scanFlagNoSuppress {
		base, err := suppress.Load(flagBaseline)
		if err != nil {
			return fmt.Errorf("load suppression baseline %s: %w", flagBaseline, err)
		}
		if base != nil {
			n := suppress.Apply(base, findings)
			if n > 0 {
				logger.Info("baseline.applied", "suppressed", n)
			}
		}
	}

	// Write findings.{json,md} now that suppression has been applied so
	// the on-disk reports reflect the suppressed state. Done for both
	// modes: headless skipped the runner's write, and the TUI's own
	// eager write happened before suppression, so overwrite it here.
	if _, err := report.WriteJSON(cfg.Out, findings); err != nil {
		return fmt.Errorf("write json report: %w", err)
	}
	if _, err := report.WriteMarkdown(cfg.Out, findings); err != nil {
		return fmt.Errorf("write markdown report: %w", err)
	}

	// Persist to history.
	store, err := historystore.New(flagHistoryDir)
	if err != nil {
		return fmt.Errorf("open history store: %w", err)
	}
	persisted, err := store.Save(historystore.Record{
		Meta: historystore.Meta{
			Config:     cfg,
			DurationMs: time.Since(startedAt).Milliseconds(),
			Version:    version,
		},
		Findings: findings,
	})
	if err != nil {
		return fmt.Errorf("persist history: %w", err)
	}
	logger.Info("scan.complete",
		"id", persisted.Meta.ID,
		"short", persisted.Short(),
		"findings", persisted.Meta.Summary.Total,
		"max_severity", string(persisted.Meta.Summary.MaxSeverity),
		"exit_code", persisted.Meta.Summary.ExitCode,
		"duration_ms", persisted.Meta.DurationMs,
	)

	// Optional stdout render in the requested format. JSON / SARIF /
	// JSONL go to stdout when the user explicitly asked; otherwise
	// stay quiet (the runner / TUI already produced their output).
	if flagFormat != "" {
		f, err := format.Parse(flagFormat)
		if err != nil {
			return err
		}
		if err := format.Write(os.Stdout, findings, f, format.Options{
			Color:       colorEnabled(),
			ToolVersion: version,
		}); err != nil {
			return fmt.Errorf("render %s: %w", f, err)
		}
	}

	// Exit code is computed from the persisted Summary, which respects
	// suppression already.
	os.Exit(persisted.Meta.Summary.ExitCode)
	return nil
}

// buildScanConfig layers default → dotfile → CLI flags.
func buildScanConfig() (config.Config, error) {
	base := config.Default()
	if loaded, ok, err := config.LoadDotfile(config.DotfilePath()); err != nil {
		fmt.Fprintln(os.Stderr, "shipshapesec:", err)
	} else if ok {
		base = config.Merge(base, loaded)
	}

	// Build an explicit overlay from flags so empty flags don't
	// clobber defaults / dotfile values.
	overlay := config.Config{
		Target:        scanFlagTarget,
		WS:            scanFlagWS,
		ShipDir:       scanFlagShipDir,
		Out:           scanFlagOut,
		Login:         scanFlagLogin,
		NonAdminLogin: scanFlagNonAdminLogin,
		Headless:      scanFlagHeadless,
	}
	if scanFlagOnly != "" {
		var only []finding.Category
		for _, p := range strings.Split(scanFlagOnly, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			only = append(only, finding.Category(p))
		}
		overlay.Only = only
	}
	merged := config.Merge(base, overlay)
	if merged.Target == "" {
		return merged, errors.New("--target is required")
	}
	return merged, nil
}
