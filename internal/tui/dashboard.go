package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/probes/auth"
)

// dashboardModel shows live probe progress. The runner fans out probes
// via tea.Cmds; each completion sends a probeDoneMsg back.
type dashboardModel struct {
	cfg       config.Config
	httpDoer  httpclient.Doer
	probes    []probes.Probe
	state     map[finding.Category]string // pending, running, done, error, skipped
	count     map[finding.Category]int
	errs      map[finding.Category]string // reason, set when state == "error"
	findings  []*finding.Finding
	startedAt time.Time
	tickN     int
}

func newDashboard(cfg config.Config, doer httpclient.Doer, ps []probes.Probe) *dashboardModel {
	state := map[finding.Category]string{}
	for _, p := range ps {
		state[p.Category()] = "pending"
	}
	return &dashboardModel{
		cfg:       cfg,
		httpDoer:  doer,
		probes:    ps,
		state:     state,
		count:     map[finding.Category]int{},
		errs:      map[finding.Category]string{},
		startedAt: time.Now(),
	}
}

type bootstrapDoneMsg struct {
	Admin auth.Session
	Non   auth.Session
}

type probeDoneMsg struct {
	Category finding.Category
	Findings []*finding.Finding
	Err      error
}

type allProbesDoneMsg struct {
	Findings []*finding.Finding
}

type tickMsg time.Time

func bootstrapCmd(cfg config.Config, doer httpclient.Doer) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		admin := auth.BootstrapAdmin(ctx, doer, cfg)
		non := auth.BootstrapNonAdmin(ctx, doer, cfg)
		return bootstrapDoneMsg{Admin: admin, Non: non}
	}
}

func probeRunCmd(p probes.Probe, rc probes.RunContext) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		fs, err := p.Run(ctx, rc)
		return probeDoneMsg{Category: p.Category(), Findings: fs, Err: err}
	}
}

// 100ms gives a smooth Braille spinner without flooding the program.
func tickCmd() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m *dashboardModel) Init() tea.Cmd {
	return tea.Batch(bootstrapCmd(m.cfg, m.httpDoer), tickCmd())
}

func (m *dashboardModel) Update(msg tea.Msg) (*dashboardModel, tea.Cmd) {
	switch msg := msg.(type) {
	case bootstrapDoneMsg:
		rc := probes.RunContext{
			Cfg:  m.cfg,
			HTTP: m.httpDoer,
		}
		if msg.Admin.Err == nil {
			rc.SessionJar = msg.Admin.Jar
			rc.SessionCookie = msg.Admin.CookieHeader
			rc.CSRFToken = msg.Admin.CSRFToken
		}
		if msg.Non.Err == nil {
			rc.NonAdminJar = msg.Non.Jar
			rc.NonAdminCookie = msg.Non.CookieHeader
		}
		var cmds []tea.Cmd
		for _, p := range m.probes {
			m.state[p.Category()] = "running"
			cmds = append(cmds, probeRunCmd(p, rc))
		}
		return m, tea.Batch(cmds...)
	case probeDoneMsg:
		if msg.Err != nil {
			m.state[msg.Category] = "error"
			m.errs[msg.Category] = msg.Err.Error()
		} else {
			m.state[msg.Category] = "done"
		}
		m.count[msg.Category] = len(msg.Findings)
		m.findings = append(m.findings, msg.Findings...)
		if m.allFinal() {
			fs := m.findings
			return m, func() tea.Msg { return allProbesDoneMsg{Findings: fs} }
		}
		return m, nil
	case tickMsg:
		m.tickN++
		if !m.allFinal() {
			return m, tickCmd()
		}
		return m, nil
	}
	return m, nil
}

func (m *dashboardModel) allFinal() bool {
	for _, p := range m.probes {
		s := m.state[p.Category()]
		if s != "done" && s != "error" && s != "skipped" {
			return false
		}
	}
	return true
}

// brailleSpinner returns one frame of an 8-step Braille spinner.
var brailleFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func (m *dashboardModel) spinner() string {
	return brailleFrames[m.tickN%len(brailleFrames)]
}

// ---------------------------------------------------------------------------
// Rendering

func (m *dashboardModel) View() string {
	var b strings.Builder
	b.WriteString(renderTitleBar("shipshapesec", "running probes against "+m.cfg.Target) + "\n\n")

	b.WriteString(m.renderMeta() + "\n\n")
	b.WriteString(sectionLabel.Render("PROBES") + "\n\n")
	for _, p := range m.probes {
		b.WriteString(m.renderProbeRow(p.Category()) + "\n")
	}

	b.WriteString("\n" + m.renderOverallProgress() + "\n\n")
	b.WriteString(keyHints([2]string{"q", "abort"}))
	return b.String()
}

func (m *dashboardModel) renderMeta() string {
	return lipgloss.JoinHorizontal(lipgloss.Top,
		chip("target", m.cfg.Target),
		"  ",
		chip("ws", m.cfg.WS),
		"  ",
		chip("elapsed", fmtElapsed(time.Since(m.startedAt))),
	)
}

func (m *dashboardModel) renderProbeRow(cat finding.Category) string {
	state := m.state[cat]
	count := m.count[cat]

	var glyph string
	var name string
	switch state {
	case "running":
		glyph = lipgloss.NewStyle().Foreground(accent).Render(m.spinner())
		name = lipgloss.NewStyle().Foreground(palette.Text).Bold(true).Render(string(cat))
	case "done":
		glyph = lipgloss.NewStyle().Foreground(palette.Green).Bold(true).Render("✓")
		name = lipgloss.NewStyle().Foreground(palette.Subtext1).Render(string(cat))
	case "error":
		glyph = lipgloss.NewStyle().Foreground(palette.Red).Bold(true).Render("✗")
		name = lipgloss.NewStyle().Foreground(palette.Red).Render(string(cat))
	case "skipped":
		glyph = lipgloss.NewStyle().Foreground(palette.Overlay1).Render("−")
		name = lipgloss.NewStyle().Foreground(palette.Overlay1).Render(string(cat))
	default: // pending
		glyph = lipgloss.NewStyle().Foreground(palette.Overlay0).Render("·")
		name = lipgloss.NewStyle().Foreground(palette.Overlay1).Render(string(cat))
	}

	tail := ""
	switch state {
	case "running":
		tail = subtleStyle.Render("running…")
	case "error":
		// Surface why the probe failed, not just the ✗.
		reason := m.errs[cat]
		if reason == "" {
			reason = "failed"
		}
		tail = lipgloss.NewStyle().Foreground(palette.Red).
			Render("error: " + truncateRunes(reason, 60))
	case "done", "skipped":
		if count > 0 {
			noun := "findings"
			if count == 1 {
				noun = "finding"
			}
			tail = subtleStyle.Render(fmt.Sprintf("%d %s", count, noun))
		} else if state == "done" {
			tail = subtleStyle.Render("clean")
		}
	}

	namePad := lipgloss.NewStyle().Width(18).Render(name)
	return "  " + glyph + "  " + namePad + tail
}

func (m *dashboardModel) renderOverallProgress() string {
	total := len(m.probes)
	if total == 0 {
		return ""
	}
	done := 0
	for _, p := range m.probes {
		s := m.state[p.Category()]
		if s == "done" || s == "error" || s == "skipped" {
			done++
		}
	}
	barWidth := 32
	filled := barWidth * done / total
	if filled > barWidth {
		filled = barWidth
	}
	bar := lipgloss.NewStyle().Foreground(accent).Render(strings.Repeat("█", filled)) +
		lipgloss.NewStyle().Foreground(palette.Surface1).Render(strings.Repeat("░", barWidth-filled))
	label := subtleStyle.Render(fmt.Sprintf("%d / %d", done, total))
	return "  " + bar + "  " + label
}

func fmtElapsed(d time.Duration) string {
	total := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d", total/60, total%60)
}
