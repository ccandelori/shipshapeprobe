package tui

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"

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
	findings  []*finding.Finding
	startedAt time.Time
	width     int
	height    int
	tickN     int
	mu        sync.Mutex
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
		startedAt: time.Now(),
	}
}

// Bootstrap-then-fan-out messages.

type bootstrapDoneMsg struct {
	Admin auth.Session
	Non   auth.Session
}

type probeStartedMsg struct{ Category finding.Category }

type probeDoneMsg struct {
	Category finding.Category
	Findings []*finding.Finding
	Err      error
}

type allProbesDoneMsg struct {
	Findings []*finding.Finding
}

type tickMsg time.Time

// bootstrapCmd does the shared admin + non-admin login off the tea
// goroutine and posts a bootstrapDoneMsg when done.
func bootstrapCmd(cfg config.Config, doer httpclient.Doer) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		admin := auth.BootstrapAdmin(ctx, doer, cfg)
		non := auth.BootstrapNonAdmin(ctx, doer, cfg)
		return bootstrapDoneMsg{Admin: admin, Non: non}
	}
}

// probeRunCmd runs one probe to completion and returns a probeDoneMsg.
func probeRunCmd(p probes.Probe, rc probes.RunContext) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		fs, err := p.Run(ctx, rc)
		return probeDoneMsg{Category: p.Category(), Findings: fs, Err: err}
	}
}

func tickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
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
		// Mark every probe as running and fan out.
		var cmds []tea.Cmd
		for _, p := range m.probes {
			m.state[p.Category()] = "running"
			cmds = append(cmds, probeRunCmd(p, rc))
		}
		return m, tea.Batch(cmds...)
	case probeDoneMsg:
		if msg.Err != nil {
			m.state[msg.Category] = "error"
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

var stateGlyph = map[string]string{
	"pending": "[ ]",
	"running": "[*]",
	"done":    "[v]",
	"error":   "[x]",
	"skipped": "[-]",
}

func (m *dashboardModel) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render(" shipshapesec ") + "   " +
		headerStyle.Render("running probes · q to abort") + "\n\n")
	b.WriteString(fmt.Sprintf("Target: %s    WS: %s    Elapsed: %s\n\n",
		m.cfg.Target, m.cfg.WS, fmtElapsed(time.Since(m.startedAt))))
	for _, p := range m.probes {
		cat := p.Category()
		s := m.state[cat]
		g := stateGlyph[s]
		count := m.count[cat]
		countPart := ""
		if count > 0 {
			noun := "findings"
			if count == 1 {
				noun = "finding"
			}
			countPart = fmt.Sprintf("   %d %s", count, noun)
		}
		row := fmt.Sprintf("  %s %s%s", g, padRight(string(cat), 16), countPart)
		switch s {
		case "running":
			row = focusedStyle.Render(row)
		case "done":
			row = successStyle.Render(row)
		case "error":
			row = errorStyle.Render(row)
		}
		b.WriteString(row + "\n")
	}
	b.WriteString("\n" + helpStyle.Render("Live updates · transitions to findings browser when all probes settle."))
	return b.String()
}

func fmtElapsed(d time.Duration) string {
	total := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d", total/60, total%60)
}

func padRight(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}
