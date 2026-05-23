// Command shipshapesec is an active security probe for the Ship web
// app. It probes auth, websocket, input, deps, and static-review
// attack surfaces, classifies findings by severity, and writes a JSON
// + Markdown report. Runs as a TUI when stdout is a terminal, or in
// --headless mode for CI / scripted use.
//
// Build: `make build` → ./shipshapesec
// Run:   ./shipshapesec --target http://localhost:3000 ...
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"shipshapesec/internal/config"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/runner"
	"shipshapesec/internal/tui"

	// Each probe registers itself in its init() block; the blank
	// imports below are what makes them discoverable to the runner.
	_ "shipshapesec/internal/probes/auth"
	_ "shipshapesec/internal/probes/deps"
	_ "shipshapesec/internal/probes/input"
	_ "shipshapesec/internal/probes/static"
	_ "shipshapesec/internal/probes/ws"
)

const helpText = `shipshapesec - security probe TUI for Ship

Usage: shipshapesec [options]

Options:
  --target URL             HTTP base URL of the target (default: http://localhost:3000)
  --ws URL                 WebSocket base URL of the target (default: ws://localhost:3000)
  --headless               Skip the TUI; stream findings to stdout
  --only LIST              Comma-separated probe categories to run
                           (auth, websocket, input, deps, static-review)
  --out DIR                Report output directory (default: ./reports)
  --ship-dir PATH          Path to Ship repo for npm audit (default: ../ship)
  --login CREDS            Bootstrap admin login as email:password
  --non-admin-login CREDS  Bootstrap non-admin login as email:password
  --help, -h               Show this help
`

func main() {
	base := config.Default()
	if loaded, ok, err := config.LoadDotfile(config.DotfilePath()); err != nil {
		fmt.Fprintln(os.Stderr, "shipshapesec:", err)
	} else if ok {
		base = config.Merge(base, loaded)
	}

	cfg, err := config.ParseArgs(os.Args[1:], base)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		fmt.Fprintln(os.Stderr)
		fmt.Fprint(os.Stderr, helpText)
		os.Exit(2)
	}
	if cfg.Help {
		fmt.Print(helpText)
		os.Exit(0)
	}
	if bad := config.UnknownCategories(cfg); len(bad) > 0 {
		fmt.Fprint(os.Stderr, "error: unknown --only categories:")
		for _, c := range bad {
			fmt.Fprint(os.Stderr, " ", c)
		}
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "valid:")
		for _, c := range probes.KnownCategories() {
			fmt.Fprintln(os.Stderr, "  ", c)
		}
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fmt.Printf("shipshapesec: target=%s  ws=%s  out=%s  ship-dir=%s\n",
		cfg.Target, cfg.WS, cfg.Out, cfg.ShipDir)

	if cfg.Headless || !isTTY() {
		dispatchHeadless(ctx, cfg)
		return
	}
	dispatchTUI(ctx, cfg)
}

func dispatchTUI(ctx context.Context, cfg config.Config) {
	result, err := tui.Run(ctx, cfg, httpclient.New())
	if err != nil {
		fmt.Fprintln(os.Stderr, "shipshapesec: tui failed:", err)
		os.Exit(1)
	}
	os.Exit(result.ExitCode)
}

func dispatchHeadless(ctx context.Context, cfg config.Config) {
	result, err := runner.RunHeadless(ctx, runner.HeadlessOptions{
		Cfg:    cfg,
		Probes: probes.Select(cfg),
		HTTP:   httpclient.New(),
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "shipshapesec: probe run failed:", err)
		os.Exit(1)
	}
	os.Exit(result.ExitCode)
}

// isTTY reports whether stdout is attached to a terminal. Used to pick
// the TUI vs headless path when --headless isn't explicit.
func isTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
