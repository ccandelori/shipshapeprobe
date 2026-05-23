// Package format renders findings and diff results in multiple
// machine-readable + human-readable formats. The CLI's --format flag
// drives every subcommand through this package so all outputs stay
// consistent.
//
// Formats:
//   json     – the full report envelope (matches report.BuildJSON).
//   jsonl    – one finding per line, no envelope. Friendly to jq /
//              log shippers that prefer NDJSON.
//   sarif    – SARIF 2.1.0; the de-facto standard for security
//              tooling. Consumed by GitHub Code Scanning, GitLab,
//              Sonar, etc.
//   text     – aligned ASCII table for terminals. Coloured via
//              lipgloss when the writer is a TTY (the caller signals
//              this through Options.Color).
//   markdown – the canonical audit-deliverable report (matches
//              report.BuildMarkdown).
package format

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"shipshapesec/internal/finding"
)

// Format identifies one output rendering.
type Format string

const (
	JSON     Format = "json"
	JSONL    Format = "jsonl"
	SARIF    Format = "sarif"
	Text     Format = "text"
	Markdown Format = "markdown"
)

// All returns every supported format, in stable order. Used by CLI
// help text and by `format list` style introspection.
func All() []Format {
	return []Format{JSON, JSONL, SARIF, Text, Markdown}
}

// Parse converts a user-supplied string into a Format, normalising
// case and a few common aliases.
func Parse(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "json":
		return JSON, nil
	case "jsonl", "ndjson":
		return JSONL, nil
	case "sarif":
		return SARIF, nil
	case "text", "table", "tty":
		return Text, nil
	case "markdown", "md":
		return Markdown, nil
	case "":
		return "", errors.New("format is empty")
	default:
		return "", fmt.Errorf("unknown format %q (want one of: %s)",
			s, strings.Join(formatNames(), ", "))
	}
}

func formatNames() []string {
	names := make([]string, len(All()))
	for i, f := range All() {
		names[i] = string(f)
	}
	return names
}

// Options tweaks how findings render. Zero values mean "use defaults".
type Options struct {
	// Color enables ANSI styling in the text formatter. Other
	// formats ignore this.
	Color bool
	// ToolVersion stamps the SARIF run with a version string.
	ToolVersion string
	// IncludeSuppressed controls whether suppressed findings appear
	// in the output. JSON/Markdown always include them (with a
	// `suppressed: true` flag) so machine consumers can decide;
	// text/jsonl/sarif default to hiding suppressed unless this is
	// true.
	IncludeSuppressed bool
}

// Write renders findings into w using format f.
func Write(w io.Writer, findings []*finding.Finding, f Format, opts Options) error {
	switch f {
	case JSON:
		return writeJSON(w, findings)
	case JSONL:
		return writeJSONL(w, filterSuppressed(findings, opts.IncludeSuppressed))
	case SARIF:
		return writeSARIF(w, filterSuppressed(findings, opts.IncludeSuppressed), opts.ToolVersion)
	case Text:
		return writeText(w, filterSuppressed(findings, opts.IncludeSuppressed), opts.Color)
	case Markdown:
		return writeMarkdown(w, findings)
	default:
		return fmt.Errorf("unknown format %q", f)
	}
}

func filterSuppressed(in []*finding.Finding, include bool) []*finding.Finding {
	if include {
		return in
	}
	out := make([]*finding.Finding, 0, len(in))
	for _, f := range in {
		if !f.Suppressed {
			out = append(out, f)
		}
	}
	return out
}
