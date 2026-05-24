// Package logging builds and installs the slog.Logger the CLI uses.
// Two formats: text (default, human-readable) and json (one log line
// per record, friendly to log shippers).
//
// Convention: structured logs go to stderr; primary CLI output
// (findings stream, summary lines) stays on stdout. That way users
// can redirect each independently — e.g.
//
//	shipshapesec scan ... 2> shipshapesec.log
//
// captures the run log without touching the findings stream.
package logging

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// Format identifies the on-disk shape of log lines.
type Format string

const (
	FormatText Format = "text"
	FormatJSON Format = "json"
)

// ParseFormat normalises a user-supplied string.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "text":
		return FormatText, nil
	case "json":
		return FormatJSON, nil
	default:
		return "", fmt.Errorf("unknown log format %q (want text or json)", s)
	}
}

// ParseLevel normalises a user-supplied string.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("unknown log level %q (want debug|info|warn|error)", s)
	}
}

// Options controls New.
type Options struct {
	Format Format     // FormatText or FormatJSON
	Level  slog.Level // slog.LevelInfo by default
	Writer io.Writer  // os.Stderr by default
	// AddSource attaches the source file + line of each log call.
	// Off by default; useful for debug builds.
	AddSource bool
}

// New returns a *slog.Logger configured per opts.
func New(opts Options) *slog.Logger {
	w := opts.Writer
	if w == nil {
		w = os.Stderr
	}
	handlerOpts := &slog.HandlerOptions{
		Level:     opts.Level,
		AddSource: opts.AddSource,
	}
	switch opts.Format {
	case FormatJSON:
		return slog.New(slog.NewJSONHandler(w, handlerOpts))
	default:
		return slog.New(slog.NewTextHandler(w, handlerOpts))
	}
}

// SetDefault installs `logger` as both slog.Default and the global
// log package's default. Call once at program start.
func SetDefault(logger *slog.Logger) {
	slog.SetDefault(logger)
}

// Discard returns a logger that writes nowhere — useful for TUI
// mode where stdout is taken over by bubbletea and slog noise
// would corrupt the rendering.
func Discard() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))
}

// FromFlags is a small helper for the CLI that turns the
// --log-format / --log-level flags into a configured logger. Returns
// the first parse error if any.
func FromFlags(formatStr, levelStr string) (*slog.Logger, error) {
	format, err := ParseFormat(formatStr)
	if err != nil {
		return nil, err
	}
	level, err := ParseLevel(levelStr)
	if err != nil {
		return nil, err
	}
	return New(Options{Format: format, Level: level}), nil
}

// ErrInvalid is exposed for tests / callers that want errors.Is
// matching against the parse errors above.
var ErrInvalid = errors.New("invalid logging configuration")
