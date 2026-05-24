package main

import (
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"os"
)

// Global flags. All subcommands inherit these via PersistentFlags so
// any output goes through the same dial.
var (
	flagFormat     string
	flagQuiet      bool
	flagNoColor    bool
	flagHistoryDir string
	flagBaseline   string
	flagVerbose    bool
	flagLogFormat  string
	flagLogLevel   string
)

const (
	defaultHistoryDir = ".shipshapesec/history"
	defaultBaseline   = ".shipshapesec/baseline.json"
)

var rootCmd = &cobra.Command{
	Use:   "shipshapesec",
	Short: "Active security probe + audit tool for the Ship app",
	Long: `shipshapesec actively probes Ship for security issues across five
attack surfaces — auth & session, WebSocket, input sanitization,
dependency vulnerabilities, and static review (CORS / CSP / secrets /
rate limiting / verbose errors).

Every run is persisted to .shipshapesec/history/, so you can diff over
time, suppress accepted findings, and emit machine-readable output
for downstream consumers (CI gates, dashboards, SARIF uploaders).

Run "shipshapesec scan" to start. Try "shipshapesec diff latest~1
latest" after two runs to see what's changed.`,
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	p := rootCmd.PersistentFlags()
	p.StringVar(&flagFormat, "format", "",
		"output format: json, jsonl, sarif, text, markdown (default per subcommand)")
	p.BoolVar(&flagQuiet, "quiet", false,
		"suppress non-essential progress output")
	p.BoolVar(&flagNoColor, "no-color", false,
		"disable ANSI styling (auto-disabled when stdout isn't a TTY)")
	p.StringVar(&flagHistoryDir, "history-dir", defaultHistoryDir,
		"directory holding past run records")
	p.StringVar(&flagBaseline, "baseline", defaultBaseline,
		"path to the suppression baseline file")
	p.BoolVar(&flagVerbose, "verbose", false,
		"verbose diagnostic logging to stderr (shorthand for --log-level debug)")
	p.StringVar(&flagLogFormat, "log-format", "text",
		"log line format: text or json")
	p.StringVar(&flagLogLevel, "log-level", "info",
		"log level: debug, info, warn, error")
}

// colorEnabled reports whether terminal styling should be on.
// --no-color always wins; otherwise we check if stdout is a TTY.
func colorEnabled() bool {
	if flagNoColor {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	return isatty.IsTerminal(os.Stdout.Fd())
}
