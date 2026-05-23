package tui

import (
	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/severity"
)

var (
	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#FFFFFF")).
			Background(lipgloss.Color("#5F87FF")).
			Padding(0, 1)

	headerStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#5F87FF"))

	helpStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#6C7086"))

	focusedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#5F87FF"))
	blurredStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#6C7086"))

	borderStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#444444")).
			Padding(0, 1)

	focusedBorderStyle = borderStyle.
				BorderForeground(lipgloss.Color("#5F87FF"))

	severityStyle = map[severity.Level]lipgloss.Style{
		severity.Critical: lipgloss.NewStyle().Foreground(lipgloss.Color("#FF5F5F")).Bold(true),
		severity.High:     lipgloss.NewStyle().Foreground(lipgloss.Color("#FF8787")),
		severity.Medium:   lipgloss.NewStyle().Foreground(lipgloss.Color("#FFD787")),
		severity.Low:     lipgloss.NewStyle().Foreground(lipgloss.Color("#87AFFF")),
		severity.Info:     lipgloss.NewStyle().Foreground(lipgloss.Color("#87AFAF")),
	}

	successStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#5FFF87"))
	errorStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF5F5F"))
)

func sevText(l severity.Level) string {
	label := "?"
	if l != severity.None {
		label = string(l)
	}
	st, ok := severityStyle[l]
	if !ok {
		return "[" + label + "]"
	}
	return st.Render("[" + label + "]")
}
