package format

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/diff"
	"shipshapesec/internal/finding"
)

// DiffPayload is what JSON / JSONL emit for a diff. Stable shape so
// downstream consumers (CI scripts, dashboards) can rely on the
// envelope.
type DiffPayload struct {
	From       string             `json:"from"`
	To         string             `json:"to"`
	New        []*finding.Finding `json:"new"`
	Fixed      []*finding.Finding `json:"fixed"`
	Persistent []*finding.Finding `json:"persistent"`
	Counts     map[string]int     `json:"counts"`
}

// WriteDiff renders a diff.Result in format f. `from` and `to` are
// the (history-store) identifiers being compared, included in JSON
// output and as labels in text output.
func WriteDiff(w io.Writer, r diff.Result, from, to string, f Format, opts Options) error {
	payload := DiffPayload{
		From:       from,
		To:         to,
		New:        r.New,
		Fixed:      r.Fixed,
		Persistent: r.Persistent,
		Counts: map[string]int{
			"new":        len(r.New),
			"fixed":      len(r.Fixed),
			"persistent": len(r.Persistent),
		},
	}
	switch f {
	case JSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	case JSONL:
		return writeDiffJSONL(w, r)
	case SARIF:
		// SARIF "diff" isn't a thing in the spec — the convention is
		// to emit the New (regression) findings as a fresh SARIF run.
		// Consumers that want fixed/persistent should use the JSON
		// format.
		return writeSARIF(w, r.New, opts.ToolVersion)
	case Text:
		return writeDiffText(w, payload, opts.Color)
	case Markdown:
		return writeDiffMarkdown(w, payload)
	default:
		return fmt.Errorf("unknown format %q", f)
	}
}

type diffJSONLEntry struct {
	Event   string             `json:"event"` // "new" | "fixed" | "persistent"
	Finding *finding.Finding   `json:"finding"`
}

func writeDiffJSONL(w io.Writer, r diff.Result) error {
	enc := json.NewEncoder(w)
	for _, f := range r.New {
		if err := enc.Encode(diffJSONLEntry{Event: "new", Finding: f}); err != nil {
			return err
		}
	}
	for _, f := range r.Fixed {
		if err := enc.Encode(diffJSONLEntry{Event: "fixed", Finding: f}); err != nil {
			return err
		}
	}
	for _, f := range r.Persistent {
		if err := enc.Encode(diffJSONLEntry{Event: "persistent", Finding: f}); err != nil {
			return err
		}
	}
	return nil
}

func writeDiffText(w io.Writer, p DiffPayload, color bool) error {
	bold := func(s string) string {
		if color {
			return lipgloss.NewStyle().Bold(true).Render(s)
		}
		return s
	}
	dim := func(s string) string { return dimText(s, color) }

	_, _ = fmt.Fprintln(w, bold(fmt.Sprintf("diff %s → %s", p.From, p.To)))
	_, _ = fmt.Fprintln(w, dim(fmt.Sprintf(
		"  new=%d  fixed=%d  persistent=%d",
		p.Counts["new"], p.Counts["fixed"], p.Counts["persistent"])))
	_, _ = fmt.Fprintln(w)

	renderSection := func(label string, findings []*finding.Finding, accent lipgloss.Color) {
		if len(findings) == 0 {
			return
		}
		hdr := fmt.Sprintf("%s (%d)", label, len(findings))
		if color {
			hdr = lipgloss.NewStyle().Bold(true).Foreground(accent).Render(hdr)
		}
		_, _ = fmt.Fprintln(w, hdr)
		for _, f := range findings {
			_, _ = fmt.Fprintln(w, "  "+formatRow(f, 9, 16, 80, color))
		}
		_, _ = fmt.Fprintln(w)
	}
	renderSection("NEW", p.New, "#F38BA8")
	renderSection("FIXED", p.Fixed, "#A6E3A1")
	renderSection("PERSISTENT", p.Persistent, "#F9E2AF")
	return nil
}

func writeDiffMarkdown(w io.Writer, p DiffPayload) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# shipshapesec diff: `%s` → `%s`\n\n", p.From, p.To)
	fmt.Fprintf(&b, "| Bucket | Count |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| New (regressions) | %d |\n", p.Counts["new"])
	fmt.Fprintf(&b, "| Fixed (resolutions) | %d |\n", p.Counts["fixed"])
	fmt.Fprintf(&b, "| Persistent | %d |\n\n", p.Counts["persistent"])
	mdSection := func(label string, findings []*finding.Finding) {
		if len(findings) == 0 {
			return
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", label, len(findings))
		for _, f := range findings {
			endpoint := ""
			if f.Endpoint != "" {
				endpoint = " `" + f.Endpoint + "`"
			}
			fmt.Fprintf(&b, "- **%s** %s — %s%s\n",
				strings.ToUpper(string(f.Severity)),
				string(f.Category),
				f.Title,
				endpoint)
		}
		b.WriteString("\n")
	}
	mdSection("New (regressions)", p.New)
	mdSection("Fixed (resolutions)", p.Fixed)
	mdSection("Persistent", p.Persistent)
	_, err := w.Write([]byte(b.String()))
	return err
}
