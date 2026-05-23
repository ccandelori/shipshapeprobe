package tui

import (
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
)

// pickerModel is the pre-run config form. Fields layout vertically;
// tab/shift-tab moves focus; space toggles checkboxes; Enter on the
// Start button submits, Esc/q quits.
type pickerModel struct {
	cfg       config.Config
	inputs    []textinput.Model
	probesSel []bool
	probeCats []finding.Category

	focusIdx int // 0..len(inputs)-1: input fields, then probes, then [Start], then [Quit]
}

// Field labels — order matches the Clojure picker.
var pickerFieldDefs = []struct {
	key   string
	label string
}{
	{"target", "Target HTTP"},
	{"ws", "Target WS"},
	{"ship-dir", "Ship dir"},
	{"out", "Out dir"},
	{"login", "Admin login (email:password)"},
	{"non-admin-login", "Non-admin login (email:password)"},
}

func newPicker(cfg config.Config) *pickerModel {
	cats := []finding.Category{
		finding.CategoryAuth, finding.CategoryInput,
		finding.CategoryWebsocket, finding.CategoryDeps,
		finding.CategoryStaticReview,
	}
	sel := make([]bool, len(cats))
	wanted := config.CategorySet(cfg)
	for i, c := range cats {
		sel[i] = wanted[c]
	}

	inputs := make([]textinput.Model, len(pickerFieldDefs))
	values := pickerFieldValues(cfg)
	for i, d := range pickerFieldDefs {
		ti := textinput.New()
		ti.Prompt = ""
		ti.CharLimit = 256
		ti.Width = 40
		ti.SetValue(values[d.key])
		if i == 0 {
			ti.Focus()
		}
		inputs[i] = ti
	}
	return &pickerModel{
		cfg:       cfg,
		inputs:    inputs,
		probesSel: sel,
		probeCats: cats,
		focusIdx:  0,
	}
}

func pickerFieldValues(cfg config.Config) map[string]string {
	return map[string]string{
		"target":          cfg.Target,
		"ws":              cfg.WS,
		"ship-dir":        cfg.ShipDir,
		"out":             cfg.Out,
		"login":           cfg.Login,
		"non-admin-login": cfg.NonAdminLogin,
	}
}

// pickerSubmitMsg fires when the user presses Enter on Start.
type pickerSubmitMsg struct{ Config config.Config }

// pickerQuitMsg fires when the user picks Quit (or hits Esc).
type pickerQuitMsg struct{}

func (m *pickerModel) Init() tea.Cmd { return textinput.Blink }

func (m *pickerModel) Update(msg tea.Msg) (*pickerModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			return m, func() tea.Msg { return pickerQuitMsg{} }
		case "tab", "down":
			m.advance(1)
			return m, nil
		case "shift+tab", "up":
			m.advance(-1)
			return m, nil
		case " ":
			if m.onCheckbox() {
				idx := m.focusIdx - len(m.inputs)
				m.probesSel[idx] = !m.probesSel[idx]
				return m, nil
			}
		case "enter":
			if m.onStart() {
				return m, func() tea.Msg { return pickerSubmitMsg{Config: m.build()} }
			}
			if m.onQuit() {
				return m, func() tea.Msg { return pickerQuitMsg{} }
			}
			// Pressing Enter on an input advances to the next field.
			m.advance(1)
			return m, nil
		}
	}
	// Forward to focused input (only when on an input field).
	if m.focusIdx < len(m.inputs) {
		var cmd tea.Cmd
		m.inputs[m.focusIdx], cmd = m.inputs[m.focusIdx].Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *pickerModel) advance(delta int) {
	total := len(m.inputs) + len(m.probeCats) + 2 // +Start, +Quit
	m.focusIdx = (m.focusIdx + delta + total) % total
	for i := range m.inputs {
		if i == m.focusIdx {
			m.inputs[i].Focus()
		} else {
			m.inputs[i].Blur()
		}
	}
}

func (m *pickerModel) onCheckbox() bool {
	off := len(m.inputs)
	return m.focusIdx >= off && m.focusIdx < off+len(m.probeCats)
}

func (m *pickerModel) onStart() bool {
	return m.focusIdx == len(m.inputs)+len(m.probeCats)
}

func (m *pickerModel) onQuit() bool {
	return m.focusIdx == len(m.inputs)+len(m.probeCats)+1
}

// build folds the input values + probe selection back into a Config.
// Blank inputs leave the existing cfg value alone.
func (m *pickerModel) build() config.Config {
	c := m.cfg
	set := func(target *string, v string) {
		if strings.TrimSpace(v) != "" {
			*target = v
		}
	}
	for i, d := range pickerFieldDefs {
		switch d.key {
		case "target":
			set(&c.Target, m.inputs[i].Value())
		case "ws":
			set(&c.WS, m.inputs[i].Value())
		case "ship-dir":
			set(&c.ShipDir, m.inputs[i].Value())
		case "out":
			set(&c.Out, m.inputs[i].Value())
		case "login":
			set(&c.Login, m.inputs[i].Value())
		case "non-admin-login":
			set(&c.NonAdminLogin, m.inputs[i].Value())
		}
	}
	var only []finding.Category
	for i, c := range m.probeCats {
		if m.probesSel[i] {
			only = append(only, c)
		}
	}
	c.Only = only
	return c
}

func (m *pickerModel) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render(" shipshapesec ") +
		"   " + headerStyle.Render("configure run · tab moves · space toggles · Enter to start, Esc quits") +
		"\n\n")

	for i, d := range pickerFieldDefs {
		label := d.label + ":"
		labelStyled := lipgloss.NewStyle().Width(34).Render(label)
		input := m.inputs[i].View()
		if i == m.focusIdx {
			input = focusedStyle.Render(input)
		}
		b.WriteString(labelStyled + " " + input + "\n")
	}

	b.WriteString("\n")
	b.WriteString(headerStyle.Render("Probes:") + "\n")
	off := len(m.inputs)
	for i, cat := range m.probeCats {
		mark := "[ ]"
		if m.probesSel[i] {
			mark = "[x]"
		}
		line := "  " + mark + " " + string(cat)
		if off+i == m.focusIdx {
			line = focusedStyle.Render(line)
		}
		b.WriteString(line + "\n")
	}

	b.WriteString("\n")
	startLabel := "  Start  "
	quitLabel := "  Quit  "
	if m.onStart() {
		startLabel = focusedStyle.Render("[ Start ]")
	} else {
		startLabel = blurredStyle.Render("[ Start ]")
	}
	if m.onQuit() {
		quitLabel = focusedStyle.Render("[ Quit ]")
	} else {
		quitLabel = blurredStyle.Render("[ Quit ]")
	}
	b.WriteString("  " + startLabel + "    " + quitLabel + "\n")
	b.WriteString("\n" + helpStyle.Render("Defaults pre-filled from CLI flags + ~/.shipshapesec.json. Credentials are NOT persisted."))
	return b.String()
}
