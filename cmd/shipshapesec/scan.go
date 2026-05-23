package main

import (
	"context"
	"errors"
	"fmt"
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
	"shipshapesec/internal/probes"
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

	// Choose TUI vs headless. --headless overrides; explicit `tui`
	// subcommand also overrides. Otherwise: TTY → TUI.
	tuiMode := scanFlagTUI || (!scanFlagHeadless && isatty.IsTerminal(os.Stdout.Fd()))

	if !flagQuiet {
		fmt.Printf("shipshapesec: target=%s  ws=%s  out=%s  ship-dir=%s\n",
			cfg.Target, cfg.WS, cfg.Out, cfg.ShipDir)
	}

	doer := httpclient.New()
	startedAt := time.Now()

	var findings []*finding.Finding
	if tuiMode {
		res, err := tui.Run(ctx, cfg, doer)
		if err != nil {
			return fmt.Errorf("tui failed: %w", err)
		}
		findings = res.Findings
	} else {
		res, err := runner.RunHeadless(ctx, runner.HeadlessOptions{
			Cfg:    cfg,
			Probes: probes.Select(cfg),
			HTTP:   doer,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		})
		if err != nil {
			return fmt.Errorf("probe run failed: %w", err)
		}
		findings = res.Findings
	}

	// Apply suppression baseline (unless --no-suppress).
	if !scanFlagNoSuppress {
		base, err := suppress.Load(flagBaseline)
		if err != nil {
			fmt.Fprintln(os.Stderr, "shipshapesec: failed to load baseline:", err)
		} else if base != nil {
			n := suppress.Apply(base, findings)
			if !flagQuiet && n > 0 {
				fmt.Fprintf(os.Stderr, "shipshapesec: %d findings suppressed by baseline\n", n)
			}
		}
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
	if !flagQuiet {
		fmt.Fprintf(os.Stderr, "shipshapesec: saved run %s (%s)\n",
			persisted.Meta.ID, persisted.Short())
	}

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
