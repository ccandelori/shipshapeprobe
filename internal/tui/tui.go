// Package tui is the Bubble Tea implementation of the picker →
// dashboard → browser session loop. Run is the public entry the CLI
// calls when stdout is a TTY.
package tui

import (
	"context"
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/httpclient"
	"shipshapesec/internal/probes"
	"shipshapesec/internal/report"
	"shipshapesec/internal/severity"
)

type phase int

const (
	phasePicker phase = iota
	phaseRunning
	phaseBrowser
)

// Model is the top-level Bubble Tea model. It dispatches across phase
// sub-models (picker / dashboard / browser) and re-renders the entire
// frame from current state on every Update — the Elm-architecture
// guarantee that we don't get blessed-style phantom cells.
type Model struct {
	cfg    config.Config
	httpDo httpclient.Doer
	phase  phase

	picker    *pickerModel
	dashboard *dashboardModel
	browser   *browserModel

	findings []*finding.Finding
	// retained holds the findings from probes NOT being re-run, set when
	// the user reruns a single probe so the merge in allProbesDoneMsg can
	// fold the fresh result back in without losing the rest. nil for a
	// full scan or rerun-all.
	retained []*finding.Finding
	width    int
	height   int

	// quit is set when the user picked Quit (either at the picker or
	// from the browser); the program exits via tea.Quit.
	quit bool

	// Last result, surfaced to the caller after the program exits.
	lastFindings []*finding.Finding
	lastMaxSev   severity.Level
	lastExitCode int
}

// Result is what Run returns once the user exits the TUI.
type Result struct {
	Findings    []*finding.Finding
	MaxSeverity severity.Level
	ExitCode    int
}

// Run owns the bubbletea program lifecycle. Returns the result for the
// last completed run; an empty Result with ExitCode 0 when the user
// quits at the picker without running anything.
func Run(_ context.Context, cfg config.Config, doer httpclient.Doer) (Result, error) {
	if doer == nil {
		doer = httpclient.New()
	}
	m := newModel(cfg, doer)
	prog := tea.NewProgram(m, tea.WithAltScreen())
	out, err := prog.Run()
	if err != nil {
		return Result{}, err
	}
	final := out.(Model)
	return Result{
		Findings:    final.lastFindings,
		MaxSeverity: final.lastMaxSev,
		ExitCode:    final.lastExitCode,
	}, nil
}

func newModel(cfg config.Config, doer httpclient.Doer) Model {
	return Model{
		cfg:    cfg,
		httpDo: doer,
		phase:  phasePicker,
		picker: newPicker(cfg),
	}
}

func (m Model) Init() tea.Cmd {
	return m.picker.Init()
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		if m.browser != nil {
			var cmd tea.Cmd
			m.browser, cmd = m.browser.Update(msg)
			return m, cmd
		}
		return m, nil

	case pickerSubmitMsg:
		// Persist dotfile (best effort).
		_ = config.SaveDotfile(config.DotfilePath(), msg.Config)
		m.cfg = msg.Config
		m.dashboard = newDashboard(m.cfg, m.httpDo, probes.Select(m.cfg))
		m.phase = phaseRunning
		return m, m.dashboard.Init()

	case pickerQuitMsg:
		m.quit = true
		return m, tea.Quit

	case allProbesDoneMsg:
		// Fold the fresh result into any retained findings (set when a
		// single probe was re-run) so the other probes' findings survive.
		merged := msg.Findings
		if len(m.retained) > 0 {
			merged = append(append([]*finding.Finding{}, m.retained...), msg.Findings...)
		}
		m.retained = nil
		_, _ = report.WriteJSON(m.cfg.Out, merged)
		_, _ = report.WriteMarkdown(m.cfg.Out, merged)
		m.findings = merged
		m.lastFindings = merged
		m.lastMaxSev = severity.Max(severityLevels(merged))
		m.lastExitCode = severity.ExitCode(m.lastMaxSev)
		m.browser = newBrowser(merged)
		m.phase = phaseBrowser
		// Trigger initial layout by replaying the cached window size.
		if m.width > 0 {
			var cmd tea.Cmd
			m.browser, cmd = m.browser.Update(tea.WindowSizeMsg{Width: m.width, Height: m.height})
			return m, cmd
		}
		return m, nil

	case browserActionMsg:
		switch msg.Action {
		case "quit":
			return m, tea.Quit
		case "back-to-picker":
			m.picker = newPicker(m.cfg)
			m.browser = nil
			m.phase = phasePicker
			return m, m.picker.Init()
		case "rerun-all":
			m.retained = nil // fresh full run; nothing to fold back in
			m.dashboard = newDashboard(m.cfg, m.httpDo, probes.Select(m.cfg))
			m.browser = nil
			m.phase = phaseRunning
			return m, m.dashboard.Init()
		case "rerun-probe":
			// Rerun just the probe whose category matches msg.Category;
			// hold the other categories' findings to merge back in when
			// the re-run completes.
			cfgWithOnly := m.cfg
			cfgWithOnly.Only = []finding.Category{msg.Category}
			retained := []*finding.Finding{}
			for _, f := range m.findings {
				if f.Category != msg.Category {
					retained = append(retained, f)
				}
			}
			m.retained = retained
			m.dashboard = newDashboard(cfgWithOnly, m.httpDo, probes.Select(cfgWithOnly))
			m.browser = nil
			m.phase = phaseRunning
			return m, m.dashboard.Init()
		}
		return m, nil
	}

	// Forward to active sub-model.
	switch m.phase {
	case phasePicker:
		var cmd tea.Cmd
		m.picker, cmd = m.picker.Update(msg)
		return m, cmd
	case phaseRunning:
		var cmd tea.Cmd
		m.dashboard, cmd = m.dashboard.Update(msg)
		return m, cmd
	case phaseBrowser:
		var cmd tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m Model) View() string {
	switch m.phase {
	case phasePicker:
		return m.picker.View()
	case phaseRunning:
		return m.dashboard.View()
	case phaseBrowser:
		return m.browser.View()
	}
	return ""
}

func severityLevels(fs []*finding.Finding) []severity.Level {
	out := make([]severity.Level, len(fs))
	for i, f := range fs {
		out[i] = f.Severity
	}
	return out
}

// silence: fmt only used inside subviews, but kept to allow future
// debug logging without re-adding the import.
var _ = fmt.Sprint
