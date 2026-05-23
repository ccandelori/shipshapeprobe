package format

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// writeText emits an aligned table for terminals. When color is true
// (caller decides — usually based on isatty), severity column gets
// lipgloss colouring. Otherwise plain ASCII.
//
// Layout:
//
//	SEVERITY  CATEGORY        TITLE
//	─────────────────────────────────────────────────────────────
//	CRITICAL  deps            Vulnerable dependency: protobufjs
//	HIGH      auth            Unauthenticated GET /api/admin/users…
//	...
func writeText(w io.Writer, findings []*finding.Finding, color bool) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "(no findings)")
		return err
	}
	// Column widths.
	const sevW = 9 // "CRITICAL " (longest + 1)
	catW := minColWidth(findings, "CATEGORY", func(f *finding.Finding) string {
		return string(f.Category)
	}, 16)
	titleW := 80
	// Header.
	_, _ = fmt.Fprintln(w, header(sevW, catW, titleW, color))
	_, _ = fmt.Fprintln(w, divider(sevW+catW+titleW+4, color))

	for _, f := range findings {
		_, _ = fmt.Fprintln(w, formatRow(f, sevW, catW, titleW, color))
	}

	// Trailing summary line.
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, summaryLine(findings, color))
	return nil
}

func header(sevW, catW, titleW int, color bool) string {
	row := padRight("SEVERITY", sevW) +
		padRight("CATEGORY", catW) +
		padRight("TITLE", titleW)
	if color {
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#CDD6F4")).Render(row)
	}
	return row
}

func divider(width int, color bool) string {
	bar := strings.Repeat("─", width)
	if color {
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#45475A")).Render(bar)
	}
	return bar
}

func formatRow(f *finding.Finding, sevW, catW, titleW int, color bool) string {
	sevText := padRight(strings.ToUpper(string(f.Severity)), sevW)
	if color {
		sevText = colorize(f.Severity, sevText)
	}
	catText := padRight(string(f.Category), catW)
	title := truncate(f.Title, titleW)
	if f.Suppressed {
		title = title + dimText(" (suppressed)", color)
	}
	return sevText + catText + title
}

func colorize(l severity.Level, s string) string {
	var c lipgloss.Color
	switch l {
	case severity.Critical:
		c = "#F38BA8"
	case severity.High:
		c = "#FAB387"
	case severity.Medium:
		c = "#F9E2AF"
	case severity.Low:
		c = "#89B4FA"
	case severity.Info:
		c = "#94E2D5"
	default:
		c = "#CDD6F4"
	}
	return lipgloss.NewStyle().Foreground(c).Bold(true).Render(s)
}

func dimText(s string, color bool) string {
	if !color {
		return s
	}
	return lipgloss.NewStyle().Foreground(lipgloss.Color("#6C7086")).Render(s)
}

func summaryLine(findings []*finding.Finding, color bool) string {
	counts := map[severity.Level]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	parts := []string{}
	for _, l := range []severity.Level{
		severity.Critical, severity.High, severity.Medium, severity.Low, severity.Info,
	} {
		if counts[l] == 0 {
			continue
		}
		label := fmt.Sprintf("%s: %d", strings.ToUpper(string(l)), counts[l])
		if color {
			label = colorize(l, label)
		}
		parts = append(parts, label)
	}
	total := fmt.Sprintf("%d total", len(findings))
	if color {
		total = lipgloss.NewStyle().Bold(true).Render(total)
	}
	return total + "  " + strings.Join(parts, "  ")
}

func minColWidth(findings []*finding.Finding, header string, val func(*finding.Finding) string, minimum int) int {
	w := utf8.RuneCountInString(header) + 2
	for _, f := range findings {
		if n := utf8.RuneCountInString(val(f)) + 2; n > w {
			w = n
		}
	}
	if w < minimum {
		w = minimum
	}
	return w
}

func padRight(s string, w int) string {
	n := utf8.RuneCountInString(s)
	if n >= w {
		return s
	}
	return s + strings.Repeat(" ", w-n)
}

func truncate(s string, w int) string {
	n := utf8.RuneCountInString(s)
	if n <= w {
		return s
	}
	rs := []rune(s)
	return string(rs[:w-1]) + "…"
}
