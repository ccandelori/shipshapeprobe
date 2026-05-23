package tui

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"

	"github.com/atotto/clipboard"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// browserModel is the post-run findings explorer. Filters: severity
// cycle (s), category cycle (c), text search (/). Actions: copy curl
// (y), open in editor (o), rerun probe of current finding (r), rerun
// all (R), back to picker (b), quit (q).
type browserModel struct {
	findings   []*finding.Finding
	filterSev  severity.Level // None = all
	filterCat  finding.Category
	query      string
	visible    []*finding.Finding
	cursor     int
	detailVP   viewport.Model
	searching  bool
	searchIn   textinput.Model
	flashMsg   string
	width      int
	height     int
}

// browserActionMsg is the result the top-level model consumes when the
// user picks a next action.
type browserActionMsg struct {
	Action   string // "quit", "rerun-all", "back-to-picker", "rerun-probe"
	Category finding.Category
}

func newBrowser(findings []*finding.Finding) *browserModel {
	ti := textinput.New()
	ti.Placeholder = "search title/description/endpoint"
	ti.CharLimit = 80
	vp := viewport.New(0, 0)
	b := &browserModel{
		findings: findings,
		searchIn: ti,
		detailVP: vp,
	}
	b.refilter()
	return b
}

func (b *browserModel) Init() tea.Cmd { return nil }

func (b *browserModel) Update(msg tea.Msg) (*browserModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		b.width, b.height = msg.Width, msg.Height
		b.detailVP.Width = msg.Width / 2
		b.detailVP.Height = msg.Height - 8
		b.updateDetail()
		return b, nil
	case tea.KeyMsg:
		if b.searching {
			switch msg.String() {
			case "enter":
				b.query = b.searchIn.Value()
				b.searching = false
				b.refilter()
				return b, nil
			case "esc":
				b.searching = false
				return b, nil
			}
			var cmd tea.Cmd
			b.searchIn, cmd = b.searchIn.Update(msg)
			return b, cmd
		}
		switch msg.String() {
		case "q", "ctrl+c":
			return b, func() tea.Msg { return browserActionMsg{Action: "quit"} }
		case "R":
			return b, func() tea.Msg { return browserActionMsg{Action: "rerun-all"} }
		case "b":
			return b, func() tea.Msg { return browserActionMsg{Action: "back-to-picker"} }
		case "r":
			if f := b.current(); f != nil {
				return b, func() tea.Msg {
					return browserActionMsg{Action: "rerun-probe", Category: f.Category}
				}
			}
		case "y":
			b.handleCopy()
			return b, nil
		case "o":
			b.handleOpen()
			return b, nil
		case "s":
			b.cycleSeverity()
			return b, nil
		case "c":
			b.cycleCategory()
			return b, nil
		case "/":
			b.searching = true
			b.searchIn.SetValue(b.query)
			b.searchIn.Focus()
			return b, textinput.Blink
		case "j", "down":
			b.move(1)
			return b, nil
		case "k", "up":
			b.move(-1)
			return b, nil
		}
	}
	return b, nil
}

func (b *browserModel) move(delta int) {
	if len(b.visible) == 0 {
		return
	}
	b.cursor = (b.cursor + delta + len(b.visible)) % len(b.visible)
	b.updateDetail()
}

var (
	severityCycle = []severity.Level{
		severity.None, severity.Critical, severity.High, severity.Medium,
		severity.Low, severity.Info,
	}
	categoryCycle = []finding.Category{
		"", finding.CategoryAuth, finding.CategoryWebsocket,
		finding.CategoryInput, finding.CategoryDeps, finding.CategoryStaticReview,
	}
)

func (b *browserModel) cycleSeverity() {
	idx := 0
	for i, s := range severityCycle {
		if s == b.filterSev {
			idx = i
			break
		}
	}
	b.filterSev = severityCycle[(idx+1)%len(severityCycle)]
	b.refilter()
}

func (b *browserModel) cycleCategory() {
	idx := 0
	for i, c := range categoryCycle {
		if c == b.filterCat {
			idx = i
			break
		}
	}
	b.filterCat = categoryCycle[(idx+1)%len(categoryCycle)]
	b.refilter()
}

func (b *browserModel) refilter() {
	out := make([]*finding.Finding, 0, len(b.findings))
	q := strings.ToLower(strings.TrimSpace(b.query))
	for _, f := range b.findings {
		if b.filterSev != severity.None && f.Severity != b.filterSev {
			continue
		}
		if b.filterCat != "" && f.Category != b.filterCat {
			continue
		}
		if q != "" {
			hay := strings.ToLower(f.Title + " " + f.Description + " " + f.Endpoint)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, f)
	}
	// Sort by severity descending.
	sort.SliceStable(out, func(i, j int) bool {
		return severity.Rank(out[i].Severity) > severity.Rank(out[j].Severity)
	})
	b.visible = out
	if b.cursor >= len(out) {
		b.cursor = max(0, len(out)-1)
	}
	b.updateDetail()
}

func (b *browserModel) current() *finding.Finding {
	if len(b.visible) == 0 {
		return nil
	}
	return b.visible[b.cursor]
}

func (b *browserModel) updateDetail() {
	f := b.current()
	if f == nil {
		b.detailVP.SetContent("(no finding selected)")
		return
	}
	b.detailVP.SetContent(renderDetail(f))
	b.detailVP.GotoTop()
}

func renderDetail(f *finding.Finding) string {
	var sb strings.Builder
	sb.WriteString(lipgloss.NewStyle().Bold(true).Render(f.Title) + "\n")
	fmt.Fprintf(&sb, "Severity: %s    Category: %s\n", sevText(f.Severity), string(f.Category))
	if f.Endpoint != "" {
		fmt.Fprintf(&sb, "Endpoint: %s\n", f.Endpoint)
	}
	if f.Description != "" {
		fmt.Fprintf(&sb, "\nDescription:\n  %s\n", f.Description)
	}
	if len(f.Repro) > 0 {
		sb.WriteString("\nReproduction:\n")
		for i, step := range f.Repro {
			fmt.Fprintf(&sb, "  %d. %s\n", i+1, step)
		}
	}
	if f.Evidence != nil {
		sb.WriteString("\nEvidence:\n  ")
		switch v := f.Evidence.(type) {
		case string:
			sb.WriteString(v)
		default:
			fmt.Fprintf(&sb, "%v", v)
		}
		sb.WriteString("\n")
	}
	if f.Recommendation != "" {
		fmt.Fprintf(&sb, "\nRecommendation:\n  %s\n", f.Recommendation)
	}
	return sb.String()
}

func (b *browserModel) View() string {
	if b.searching {
		return titleStyle.Render(" search ") + "\n\n" + b.searchIn.View() +
			"\n\n" + helpStyle.Render("Enter to apply · Esc to cancel")
	}

	listWidth := max(20, b.width/2-2)
	detailWidth := max(20, b.width-listWidth-4)
	listHeight := max(5, b.height-7)

	header := headerStyle.Render("Findings browser") +
		fmt.Sprintf("   showing %d/%d   severity=%s   category=%s",
			len(b.visible), len(b.findings), sevFilterText(b.filterSev), catFilterText(b.filterCat))
	if b.query != "" {
		header += fmt.Sprintf("   q=%q", b.query)
	}

	var list strings.Builder
	for i, f := range b.visible {
		row := fmt.Sprintf(" %s %s", sevText(f.Severity), truncate(f.Title, listWidth-12))
		if i == b.cursor {
			row = lipgloss.NewStyle().
				Background(lipgloss.Color("#5F87FF")).
				Foreground(lipgloss.Color("#FFFFFF")).
				Render(row)
		}
		list.WriteString(row + "\n")
	}

	listBox := borderStyle.Width(listWidth).Height(listHeight).Render(list.String())
	detailBox := borderStyle.Width(detailWidth).Height(listHeight).Render(b.detailVP.View())

	main := lipgloss.JoinHorizontal(lipgloss.Top, listBox, detailBox)

	footer := helpStyle.Render(
		"[jk] nav  [s] sev  [c] cat  [/] search  [y] copy curl  [o] open  [r] rerun probe  [R] rerun-all  [b] back  [q] quit")
	if b.flashMsg != "" {
		footer = lipgloss.NewStyle().Background(lipgloss.Color("#444444")).
			Foreground(lipgloss.Color("#FFFFFF")).Render(" " + b.flashMsg + " ") + "  " + footer
	}

	return header + "\n" + main + "\n" + footer
}

func sevFilterText(l severity.Level) string {
	if l == severity.None {
		return "all"
	}
	return string(l)
}

func catFilterText(c finding.Category) string {
	if c == "" {
		return "all"
	}
	return string(c)
}

func truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// ---------------------------------------------------------------------------
// Actions

var reCurl = regexp.MustCompile(`(?i)^\s*curl\b`)

func (b *browserModel) handleCopy() {
	f := b.current()
	if f == nil {
		b.flash("no finding selected")
		return
	}
	curl := ""
	for _, line := range f.Repro {
		if reCurl.MatchString(line) {
			curl = line
			break
		}
	}
	if curl == "" {
		b.flash("no curl line in this finding's repro")
		return
	}
	if err := clipboard.WriteAll(curl); err != nil {
		b.flash("clipboard error: " + err.Error())
		return
	}
	b.flash("copied curl to clipboard")
}

func (b *browserModel) handleOpen() {
	f := b.current()
	if f == nil {
		b.flash("no finding selected")
		return
	}
	ev, ok := f.Evidence.(map[string]any)
	if !ok {
		b.flash("this finding has no source location")
		return
	}
	file, _ := ev["file"].(string)
	lineF, _ := ev["line"].(float64)
	if file == "" || lineF == 0 {
		// finding.New stored numbers as int; try int too.
		if li, ok := ev["line"].(int); ok {
			lineF = float64(li)
		}
		if file == "" || lineF == 0 {
			b.flash("this finding has no source location")
			return
		}
	}
	line := int(lineF)
	ok = spawnEditor(file, line)
	if !ok {
		b.flash("could not launch editor")
		return
	}
	b.flash(fmt.Sprintf("opened %s:%d", file, line))
}

func spawnEditor(file string, line int) bool {
	editor := envOr("EDITOR", envOr("VISUAL", "code"))
	var cmd *exec.Cmd
	switch {
	case strings.Contains(editor, "code"):
		cmd = exec.Command(editor, "-g", fmt.Sprintf("%s:%d", file, line))
	default:
		cmd = exec.Command(editor, fmt.Sprintf("+%d", line), file)
	}
	if err := cmd.Start(); err != nil {
		return false
	}
	go func() { _ = cmd.Wait() }()
	return true
}

func (b *browserModel) flash(msg string) {
	b.flashMsg = msg
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
