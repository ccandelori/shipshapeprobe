package tui

import (
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/config"
	"shipshapesec/internal/finding"
	"shipshapesec/internal/probes/auth"
)

// pickerModel is the pre-run config form. Fields layout vertically;
// tab/shift-tab moves focus; space toggles checkboxes; Enter on the
// Start button submits, Esc/q quits.
type pickerModel struct {
	cfg       config.Config
	inputs    []textinput.Model
	probesSel []bool
	probeCats []finding.Category

	focusIdx int // inputs first, then probes, then [Start], then [Quit]
}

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
		ti.Width = 44
		ti.PromptStyle = focusedStyle
		ti.TextStyle = textStyle
		ti.PlaceholderStyle = subtleStyle
		ti.Cursor.Style = lipgloss.NewStyle().Foreground(accent)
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

type pickerSubmitMsg struct{ Config config.Config }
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
				if errs := m.fieldErrors(); len(errs) > 0 {
					m.focusFirstInvalid(errs)
					return m, nil
				}
				return m, func() tea.Msg { return pickerSubmitMsg{Config: m.build()} }
			}
			if m.onQuit() {
				return m, func() tea.Msg { return pickerQuitMsg{} }
			}
			m.advance(1)
			return m, nil
		}
	}
	if m.focusIdx < len(m.inputs) {
		var cmd tea.Cmd
		m.inputs[m.focusIdx], cmd = m.inputs[m.focusIdx].Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *pickerModel) advance(delta int) {
	total := len(m.inputs) + len(m.probeCats) + 2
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

// fieldErrors returns per-field validation messages keyed by field key.
// Empty map means the config is launchable. Target is required; the two
// login fields, when filled, must parse as email:password.
func (m *pickerModel) fieldErrors() map[string]string {
	errs := map[string]string{}
	vals := map[string]string{}
	for i, d := range pickerFieldDefs {
		vals[d.key] = m.inputs[i].Value()
	}
	target := strings.TrimSpace(vals["target"])
	if target == "" {
		target = strings.TrimSpace(m.cfg.Target)
	}
	if target == "" {
		errs["target"] = "required"
	}
	for _, k := range []string{"login", "non-admin-login"} {
		if v := strings.TrimSpace(vals[k]); v != "" {
			if _, ok := auth.ParseLoginFlag(v); !ok {
				errs[k] = "want email:password"
			}
		}
	}
	return errs
}

// focusFirstInvalid moves focus to the first field with a validation
// error so the user lands on what they need to fix.
func (m *pickerModel) focusFirstInvalid(errs map[string]string) {
	for i, d := range pickerFieldDefs {
		if _, bad := errs[d.key]; bad {
			m.focusIdx = i
			for j := range m.inputs {
				if j == i {
					m.inputs[j].Focus()
				} else {
					m.inputs[j].Blur()
				}
			}
			return
		}
	}
}

func (m *pickerModel) onQuit() bool {
	return m.focusIdx == len(m.inputs)+len(m.probeCats)+1
}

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

// ---------------------------------------------------------------------------
// Rendering

func (m *pickerModel) View() string {
	var b strings.Builder
	b.WriteString(renderTitleBar("shipshapesec", "configure the run before launching") + "\n\n")

	errs := m.fieldErrors()

	// Text fields
	for i, d := range pickerFieldDefs {
		b.WriteString(m.renderField(i, d.label, errs[d.key]) + "\n")
	}

	b.WriteString("\n")
	b.WriteString(sectionLabel.Render("PROBES") + " " + subtleStyle.Render("(space toggles)") + "\n\n")
	off := len(m.inputs)
	for i, cat := range m.probeCats {
		b.WriteString(m.renderProbeRow(off+i, i, cat) + "\n")
	}

	b.WriteString("\n")
	b.WriteString(m.renderButtons(len(errs) > 0) + "\n\n")

	if len(errs) > 0 {
		b.WriteString(lipgloss.NewStyle().Foreground(palette.Red).
			Render("Fix the highlighted field(s) to start.") + "\n")
	} else {
		b.WriteString(helpStyle.Render(
			"Defaults pre-filled from CLI flags + ~/.shipshapesec.json · "+
				"credentials are not persisted") + "\n")
	}
	b.WriteString("\n" + keyHints(
		[2]string{"tab", "move"},
		[2]string{"space", "toggle"},
		[2]string{"enter", "activate"},
		[2]string{"esc", "quit"},
	))
	return b.String()
}

func (m *pickerModel) renderField(idx int, label, errMsg string) string {
	focused := idx == m.focusIdx
	invalid := errMsg != ""
	bar := " "
	if focused {
		barColor := accent
		if invalid {
			barColor = palette.Red
		}
		bar = lipgloss.NewStyle().Foreground(barColor).Render("▎")
	}
	labelText := padToRunes(label, 34)
	switch {
	case invalid:
		labelText = lipgloss.NewStyle().Foreground(palette.Red).Render(labelText)
	case focused:
		labelText = lipgloss.NewStyle().Foreground(accent).Bold(true).Render(labelText)
	default:
		labelText = lipgloss.NewStyle().Foreground(palette.Subtext1).Render(labelText)
	}
	// Render the textinput inline; the left ▎ bar is the focus
	// indicator, no border needed.
	input := m.inputs[idx].View()
	row := bar + " " + labelText + " " + input
	if invalid {
		row += "  " + lipgloss.NewStyle().Foreground(palette.Red).Render("‹ "+errMsg)
	}
	return row
}

// padToRunes returns s right-padded with spaces so its visible width
// is exactly w runes. Truncates with '…' when s is already longer.
func padToRunes(s string, w int) string {
	n := utf8.RuneCountInString(s)
	if n == w {
		return s
	}
	if n > w {
		rs := []rune(s)
		return string(rs[:w-1]) + "…"
	}
	return s + strings.Repeat(" ", w-n)
}

func (m *pickerModel) renderProbeRow(absIdx, _ int, cat finding.Category) string {
	idx := absIdx - len(m.inputs)
	focused := absIdx == m.focusIdx
	checked := m.probesSel[idx]

	box := lipgloss.NewStyle().Foreground(palette.Overlay1).Render("○")
	if checked {
		box = lipgloss.NewStyle().Foreground(palette.Green).Bold(true).Render("●")
	}
	name := lipgloss.NewStyle().Foreground(palette.Subtext1).Render(string(cat))
	if focused {
		name = lipgloss.NewStyle().Foreground(palette.Text).Bold(true).Render(string(cat))
	}
	bar := " "
	if focused {
		bar = lipgloss.NewStyle().Foreground(accent).Render("▎")
	}
	return bar + "   " + box + "  " + name
}

func (m *pickerModel) renderButtons(blocked bool) string {
	startBg := palette.Surface1
	startFg := palette.Subtext0
	switch {
	case blocked:
		// Config is invalid: render Start as plainly disabled.
		startBg = palette.Surface0
		startFg = palette.Overlay0
	case m.onStart():
		startBg = palette.Green
		startFg = palette.Crust
	}
	quitBg := palette.Surface1
	quitFg := palette.Subtext0
	if m.onQuit() {
		quitBg = palette.Red
		quitFg = palette.Crust
	}
	start := lipgloss.NewStyle().
		Background(startBg).Foreground(startFg).
		Bold(true).Padding(0, 3).
		Render("Start")
	quit := lipgloss.NewStyle().
		Background(quitBg).Foreground(quitFg).
		Bold(true).Padding(0, 3).
		Render("Quit")
	return "   " + start + "   " + quit
}

// renderTitleBar is shared by picker / dashboard / browser — the
// pill-style logotype on the left with a subdued tagline on the right.
func renderTitleBar(name, tagline string) string {
	left := titleStyle.Render(" " + name + " ")
	right := subtitleStyle.Render(tagline)
	return left + "  " + right
}
