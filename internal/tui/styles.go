package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/severity"
)

// Palette is Catppuccin Mocha. We pick a small, deliberate subset and
// reuse colours through named styles below — keeps the views from
// drifting apart visually.
var palette = struct {
	Base     lipgloss.Color
	Mantle   lipgloss.Color
	Crust    lipgloss.Color
	Surface0 lipgloss.Color
	Surface1 lipgloss.Color
	Surface2 lipgloss.Color
	Overlay0 lipgloss.Color
	Overlay1 lipgloss.Color
	Subtext0 lipgloss.Color
	Subtext1 lipgloss.Color
	Text     lipgloss.Color
	Red      lipgloss.Color
	Maroon   lipgloss.Color
	Peach    lipgloss.Color
	Yellow   lipgloss.Color
	Green    lipgloss.Color
	Teal     lipgloss.Color
	Sky      lipgloss.Color
	Sapphire lipgloss.Color
	Blue     lipgloss.Color
	Lavender lipgloss.Color
	Mauve    lipgloss.Color
	Pink     lipgloss.Color
}{
	Base:     lipgloss.Color("#1e1e2e"),
	Mantle:   lipgloss.Color("#181825"),
	Crust:    lipgloss.Color("#11111b"),
	Surface0: lipgloss.Color("#313244"),
	Surface1: lipgloss.Color("#45475a"),
	Surface2: lipgloss.Color("#585b70"),
	Overlay0: lipgloss.Color("#6c7086"),
	Overlay1: lipgloss.Color("#7f849c"),
	Subtext0: lipgloss.Color("#a6adc8"),
	Subtext1: lipgloss.Color("#bac2de"),
	Text:     lipgloss.Color("#cdd6f4"),
	Red:      lipgloss.Color("#f38ba8"),
	Maroon:   lipgloss.Color("#eba0ac"),
	Peach:    lipgloss.Color("#fab387"),
	Yellow:   lipgloss.Color("#f9e2af"),
	Green:    lipgloss.Color("#a6e3a1"),
	Teal:     lipgloss.Color("#94e2d5"),
	Sky:      lipgloss.Color("#89dceb"),
	Sapphire: lipgloss.Color("#74c7ec"),
	Blue:     lipgloss.Color("#89b4fa"),
	Lavender: lipgloss.Color("#b4befe"),
	Mauve:    lipgloss.Color("#cba6f7"),
	Pink:     lipgloss.Color("#f5c2e7"),
}

// Reusable styles. Naming convention: each style describes its role,
// not its colour, so we can re-skin without touching consumers.
var (
	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(palette.Crust).
			Background(palette.Lavender).
			Padding(0, 1)

	subtitleStyle = lipgloss.NewStyle().Foreground(palette.Subtext0).Italic(true)

	headerLabelStyle = lipgloss.NewStyle().Bold(true).Foreground(palette.Mauve)
	sectionLabel     = lipgloss.NewStyle().Bold(true).Foreground(palette.Lavender)
	helpStyle        = lipgloss.NewStyle().Foreground(palette.Overlay1)
	subtleStyle      = lipgloss.NewStyle().Foreground(palette.Subtext0)
	textStyle        = lipgloss.NewStyle().Foreground(palette.Text)

	focusedStyle = lipgloss.NewStyle().Foreground(palette.Lavender).Bold(true)

	borderStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(palette.Surface1).
			Padding(0, 1)

	focusedBorderStyle = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(palette.Mauve).
				Padding(0, 1)

	inputFocusedBorderStyle = lipgloss.NewStyle().
				Border(lipgloss.NormalBorder()).
				BorderForeground(palette.Lavender).
				Padding(0, 1)
)

// Per-severity badge styles (filled pills). The dark-on-bright pairing
// makes the badge pop against the surrounding row.
var severityBadgeStyle = map[severity.Level]lipgloss.Style{
	severity.Critical: pillStyle(palette.Red, palette.Crust).Bold(true),
	severity.High:     pillStyle(palette.Peach, palette.Crust).Bold(true),
	severity.Medium:   pillStyle(palette.Yellow, palette.Crust).Bold(true),
	severity.Low:      pillStyle(palette.Sapphire, palette.Crust).Bold(true),
	severity.Info:     pillStyle(palette.Overlay0, palette.Text).Bold(true),
}

func pillStyle(bg, fg lipgloss.Color) lipgloss.Style {
	return lipgloss.NewStyle().Background(bg).Foreground(fg).Padding(0, 1)
}

// severityBadge renders ` CRITICAL ` / ` HIGH `… padded to a consistent
// 8-char interior so the title column lines up across rows.
func severityBadge(l severity.Level) string {
	label := strings.ToUpper(string(l))
	if label == "" {
		label = "—"
	}
	const inner = 8 // "CRITICAL"
	if len(label) < inner {
		label = strings.Repeat(" ", inner-len(label)) + label
	}
	st, ok := severityBadgeStyle[l]
	if !ok {
		st = pillStyle(palette.Overlay0, palette.Text)
	}
	return st.Render(label)
}

// chip renders a small dim badge with a label/value pair, e.g.
// ` severity: all `. Used for the filter line in the browser header.
func chip(label, value string) string {
	return lipgloss.NewStyle().
		Background(palette.Surface0).
		Foreground(palette.Subtext0).
		Padding(0, 1).
		Render(label + ": " + value)
}

// keyHint renders `[k] action` — bright key + dim action label. Used
// to assemble the footer help line.
func keyHint(key, action string) string {
	k := lipgloss.NewStyle().Foreground(palette.Mauve).Bold(true).Render("[" + key + "]")
	a := lipgloss.NewStyle().Foreground(palette.Subtext0).Render(action)
	return k + " " + a
}

// keyHints concatenates several keyHint pairs with a dot separator.
func keyHints(pairs ...[2]string) string {
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, keyHint(p[0], p[1]))
	}
	return strings.Join(parts, lipgloss.NewStyle().Foreground(palette.Surface2).Render(" · "))
}

// selectionStyle is the full-row highlight for the currently-selected
// list entry. Left-edge accent bar is rendered separately so it
// reads as a focus indicator rather than just inverted text.
var selectionStyle = lipgloss.NewStyle().
	Background(palette.Surface1).
	Foreground(palette.Text).
	Bold(true)

var selectionBarStyle = lipgloss.NewStyle().
	Foreground(palette.Mauve).
	Background(palette.Surface1)

// critRowBg is a dark red-plum surface used to wash an entire critical
// finding row so the worst findings dominate the list at a glance. It's
// distinct from Surface1 (the selection background) and dark enough that
// bright text and the red severity pill both read on top of it.
var critRowBg = lipgloss.Color("#45293a")

// severityTitleStyle drives how much visual weight a non-critical,
// non-selected list row carries. High stays bold and warm; medium reads
// normally; low and info recede so the eye lands on what matters.
// Critical rows are handled separately (full-row wash), not here.
func severityTitleStyle(l severity.Level) lipgloss.Style {
	switch l {
	case severity.High:
		return lipgloss.NewStyle().Foreground(palette.Peach).Bold(true)
	case severity.Medium:
		return lipgloss.NewStyle().Foreground(palette.Subtext1)
	case severity.Low:
		return lipgloss.NewStyle().Foreground(palette.Subtext0)
	case severity.Info:
		return lipgloss.NewStyle().Foreground(palette.Overlay0)
	default:
		return lipgloss.NewStyle().Foreground(palette.Subtext0)
	}
}
