package tui

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/atotto/clipboard"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// browserModel is the post-run findings explorer. Filters: severity
// cycle (s), category cycle (c), text search (/). Actions: copy curl
// (y), open in editor (o), rerun probe of current finding (r), rerun
// all (R), back to picker (b), quit (q).
//
// Implementation notes:
//   - selection highlight uses ONE outer style per row (no nested
//     severity tag), otherwise lipgloss won't extend the background
//     after the inner reset codes from the tag.
//   - the visible row window is sliced around the cursor so we never
//     emit more rows than fit in the terminal (lipgloss.Height does
//     not clip taller content; it just sets a minimum).
//   - the detail pane is rendered as a plain text block with
//     lipgloss soft-wrapping; the original viewport-based approach
//     started at 0x0 and didn't pick up its dimensions in time.
type browserModel struct {
	findings     []*finding.Finding
	filterSev    severity.Level // None = all
	filterCat    finding.Category
	query        string
	visible      []*finding.Finding
	cursor       int
	detailScroll int // top line of the detail viewport
	searching    bool
	showHelp     bool
	searchIn     textinput.Model
	flashMsg     string
	width        int
	height       int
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
	b := &browserModel{
		findings: findings,
		searchIn: ti,
	}
	b.refilter()
	return b
}

func (b *browserModel) Init() tea.Cmd { return nil }

func (b *browserModel) Update(msg tea.Msg) (*browserModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		b.width, b.height = msg.Width, msg.Height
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
		// Help overlay swallows input; any of ? / esc / q dismisses it
		// (ctrl+c still quits the program).
		if b.showHelp {
			switch msg.String() {
			case "ctrl+c":
				return b, func() tea.Msg { return browserActionMsg{Action: "quit"} }
			case "/":
				// Dismiss help and open search in one keystroke.
				b.showHelp = false
				b.searching = true
				b.searchIn.SetValue(b.query)
				b.searchIn.Focus()
				return b, textinput.Blink
			case "?", "esc", "q", "enter", " ":
				b.showHelp = false
			}
			return b, nil
		}
		switch msg.String() {
		case "?":
			b.showHelp = true
			return b, nil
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
		case "pgdown", " ":
			b.scrollDetail(b.detailPageStep())
			return b, nil
		case "pgup":
			b.scrollDetail(-b.detailPageStep())
			return b, nil
		case "ctrl+d":
			b.scrollDetail(b.detailPageStep() / 2)
			return b, nil
		case "ctrl+u":
			b.scrollDetail(-b.detailPageStep() / 2)
			return b, nil
		case "g":
			b.detailScroll = 0
			return b, nil
		case "G":
			b.detailScroll = 1 << 30 // clamped down to maxScroll on render
			return b, nil
		}
	}
	return b, nil
}

// detailPageStep returns the line count for a full-page detail scroll.
// Conservative default for narrow / unset terminals so we never end up
// with a 0-step that wedges the user.
func (b *browserModel) detailPageStep() int {
	step := b.height - 8
	if step < 4 {
		step = 4
	}
	return step
}

func (b *browserModel) scrollDetail(delta int) {
	b.detailScroll += delta
	if b.detailScroll < 0 {
		b.detailScroll = 0
	}
	// Upper bound is clamped at render time when we know totalLines.
}

func (b *browserModel) move(delta int) {
	if len(b.visible) == 0 {
		return
	}
	b.cursor = (b.cursor + delta + len(b.visible)) % len(b.visible)
	b.detailScroll = 0 // new finding selected, jump to top of its detail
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
	sort.SliceStable(out, func(i, j int) bool {
		return severity.Rank(out[i].Severity) > severity.Rank(out[j].Severity)
	})
	b.visible = out
	if b.cursor >= len(out) {
		b.cursor = max(0, len(out)-1)
	}
	b.detailScroll = 0
}

func (b *browserModel) current() *finding.Finding {
	if len(b.visible) == 0 {
		return nil
	}
	if b.cursor >= len(b.visible) {
		return b.visible[len(b.visible)-1]
	}
	return b.visible[b.cursor]
}

// ---------------------------------------------------------------------------
// Rendering

func (b *browserModel) View() string {
	if b.searching {
		return titleStyle.Render(" search ") + "\n\n" +
			inputFocusedBorderStyle.Render(b.searchIn.View()) +
			"\n\n" + keyHints(
			[2]string{"enter", "apply"},
			[2]string{"esc", "cancel"},
		)
	}

	width, height := b.width, b.height
	if width < 60 {
		width = 60
	}
	if height < 12 {
		height = 12
	}

	if b.showHelp {
		return b.renderHelp(width)
	}

	listW := width / 2
	if listW < 30 {
		listW = 30
	}
	if listW > width-30 {
		listW = width - 30
	}
	detailW := width - listW - 2

	// header takes 2 lines (title row + chip row) + blank; footer 1
	// line. listH is what's left for the side-by-side boxes.
	listH := height - 6
	if listH < 6 {
		listH = 6
	}

	header := b.renderHeader(width)
	list := b.renderList(listW, listH)
	detail := b.renderDetail(detailW, listH)
	main := lipgloss.JoinHorizontal(lipgloss.Top, list, detail)
	footer := b.renderFooter(width)

	return strings.Join([]string{header, "", main, footer}, "\n")
}

func (b *browserModel) renderHeader(width int) string {
	// The logotype bar takes on the worst severity currently in view, so
	// landing on the results screen reads its temperature instantly.
	worst := severity.Max(severityLevels(b.visible))
	titleBg := accent
	switch worst {
	case severity.Critical:
		titleBg = palette.Red
	case severity.High:
		titleBg = palette.Peach
	}
	left := lipgloss.NewStyle().
		Bold(true).Foreground(palette.Crust).Background(titleBg).Padding(0, 1).
		Render(" shipshapesec ")
	counter := lipgloss.NewStyle().Foreground(palette.Subtext0).Render(
		fmt.Sprintf("%d / %d findings", len(b.visible), len(b.findings)))
	row1 := left + "  " + counter
	if worst == severity.Critical || worst == severity.High {
		marker := lipgloss.NewStyle().Foreground(titleBg).Bold(true).
			Render("▲ " + strings.ToUpper(string(worst)) + " PRESENT")
		row1 += "  " + marker
	}

	chips := []string{
		chip("severity", sevFilterText(b.filterSev)),
		chip("category", catFilterText(b.filterCat)),
	}
	if b.query != "" {
		chips = append(chips, chip("query", b.query))
	}
	row2 := strings.Join(chips, " ")
	_ = width
	return row1 + "\n" + row2
}

func (b *browserModel) renderFooter(width int) string {
	// Only the highest-frequency actions live here; the full keymap is
	// behind ? so the footer stays readable on narrow terminals.
	help := keyHints(
		[2]string{"jk", "nav"},
		[2]string{"/", "search"},
		[2]string{"s", "sev"},
		[2]string{"y", "copy"},
		[2]string{"?", "help"},
		[2]string{"q", "quit"},
	)
	if b.flashMsg != "" {
		flash := lipgloss.NewStyle().
			Background(accent).
			Foreground(palette.Crust).
			Bold(true).
			Padding(0, 1).
			Render(b.flashMsg)
		return lipgloss.JoinHorizontal(lipgloss.Left, flash, "  ", help)
	}
	_ = width
	return help
}

// helpRow renders a left-aligned key column followed by its description.
func helpRow(key, desc string) string {
	k := lipgloss.NewStyle().Foreground(accent).Bold(true).Render(padToRunes(key, 16))
	d := lipgloss.NewStyle().Foreground(palette.Subtext1).Render(desc)
	return "  " + k + d
}

// probeRow renders a probe name + one-line scope for the glossary.
func probeRow(name, scope string) string {
	n := lipgloss.NewStyle().Foreground(palette.Green).Render(padToRunes(name, 16))
	s := lipgloss.NewStyle().Foreground(palette.Subtext0).Render(scope)
	return "  " + n + s
}

// renderHelp is the full-screen keymap + probe glossary shown on ?.
// It documents every binding (including the ones too numerous for the
// footer) and what each probe category actually checks.
func (b *browserModel) renderHelp(width int) string {
	var b2 strings.Builder
	b2.WriteString(renderTitleBar("shipshapesec", "keys & probes") + "\n\n")

	b2.WriteString(sectionLabel.Render("NAVIGATION") + "\n")
	b2.WriteString(helpRow("j / k", "move selection up / down") + "\n")
	b2.WriteString(helpRow("pgdn / pgup", "scroll detail pane (space = page down)") + "\n")
	b2.WriteString(helpRow("ctrl+d / ctrl+u", "half-page scroll detail") + "\n")
	b2.WriteString(helpRow("g / G", "jump detail to top / bottom") + "\n\n")

	b2.WriteString(sectionLabel.Render("FILTER") + "\n")
	b2.WriteString(helpRow("s", "cycle severity filter") + "\n")
	b2.WriteString(helpRow("c", "cycle category filter") + "\n")
	b2.WriteString(helpRow("/", "search title / description / endpoint") + "\n\n")

	b2.WriteString(sectionLabel.Render("ACTIONS") + "\n")
	b2.WriteString(helpRow("y", "copy a curl reproducing the selected finding") + "\n")
	b2.WriteString(helpRow("o", "open the finding's source in $EDITOR") + "\n")
	b2.WriteString(helpRow("r", "re-run the probe for the selected finding") + "\n")
	b2.WriteString(helpRow("R", "re-run all probes") + "\n")
	b2.WriteString(helpRow("b", "back to the config screen") + "\n")
	b2.WriteString(helpRow("q", "quit") + "\n\n")

	b2.WriteString(sectionLabel.Render("PROBES") + "\n")
	b2.WriteString(probeRow("auth", "token entropy, cookie expiry, IDOR, privesc, unauth routes") + "\n")
	b2.WriteString(probeRow("websocket", "frame validation, connection/message bursts, crash fuzzing") + "\n")
	b2.WriteString(probeRow("input", "reflected/stored XSS, SQLi, path traversal (authed)") + "\n")
	b2.WriteString(probeRow("deps", "known-vulnerable dependencies (npm + go advisories)") + "\n")
	b2.WriteString(probeRow("static-review", "CORS, CSP/headers, secret scan, rate-limit, verbose errors") + "\n\n")

	b2.WriteString(keyHints([2]string{"?", "close"}, [2]string{"esc", "close"}))

	box := focusedBorderStyle.Width(min(width-2, 78))
	return box.Render(b2.String())
}

func (b *browserModel) renderList(listW, listH int) string {
	innerW := listW - 4 // border + padding
	innerH := listH - 2 // border
	if innerH < 1 {
		innerH = 1
	}

	startIdx := 0
	if b.cursor >= innerH {
		startIdx = b.cursor - innerH + 1
	}
	endIdx := startIdx + innerH
	if endIdx > len(b.visible) {
		endIdx = len(b.visible)
		if endIdx-innerH > 0 {
			startIdx = endIdx - innerH
		}
	}
	if startIdx < 0 {
		startIdx = 0
	}

	lines := make([]string, 0, innerH)
	for i := startIdx; i < endIdx; i++ {
		lines = append(lines, renderListRow(b.visible[i], innerW, i == b.cursor))
	}
	for len(lines) < innerH {
		lines = append(lines, strings.Repeat(" ", innerW))
	}
	box := focusedBorderStyle
	return box.Width(listW).Height(listH).Render(strings.Join(lines, "\n"))
}

// renderListRow lays out one row as:
//   ▌ [ SEV ] title…                            (selected — left bar + bg)
//     [ SEV ] title                             (unselected — severity badge + dim title)
//
// The badge is a fixed-width pill so titles line up vertically. All
// length math is in runes so multi-byte characters (e.g., '…') don't
// blow up the pad arithmetic.
func renderListRow(f *finding.Finding, width int, selected bool) string {
	badge := severityBadge(f.Severity)
	badgeVisible := severityBadgeWidth() // " ▇ CRIT " — pill outer width
	title := f.Title
	if title == "" {
		title = "(untitled)"
	}
	// Reserve: 2 for bar + space, badge width, 1 space, then title.
	avail := width - 2 - badgeVisible - 1
	if avail < 4 {
		avail = 4
	}
	title = truncateRunes(title, avail)
	titlePadded := padRunes(title, avail)

	crit := f.Severity == severity.Critical

	// Left gutter: an arrow points at the selected row (the highlight
	// carries the rest); an unselected critical keeps a red edge so the
	// row still reads hot.
	bar := "  "
	switch {
	case selected && crit:
		bar = lipgloss.NewStyle().Foreground(accent).Background(critRowBg).Render("► ")
	case selected:
		bar = selectionBarStyle.Render("► ")
	case crit:
		bar = lipgloss.NewStyle().Foreground(palette.Red).Background(critRowBg).Render("▌ ")
	}

	// Body weighting: critical washes the whole row regardless of
	// selection; otherwise selection wins; otherwise severity sets the
	// text weight so lower severities recede.
	var body string
	switch {
	case crit:
		body = badge + lipgloss.NewStyle().
			Background(critRowBg).Foreground(palette.Text).Bold(true).
			Render(" "+titlePadded)
	case selected:
		body = badge + selectionStyle.Render(" "+titlePadded)
	default:
		body = badge + " " + severityTitleStyle(f.Severity).Render(titlePadded)
	}
	return bar + body
}

// truncateRunes returns s clipped to at most w visible runes, ending
// with '…' when truncation happens. Safe for multi-byte input.
func truncateRunes(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= w {
		return s
	}
	rs := []rune(s)
	return string(rs[:w-1]) + "…"
}

// padRunes returns s right-padded with spaces so its visible-rune width
// is exactly w. Truncates if s is already longer (shouldn't happen if
// the caller truncateRunes'd first, but defensive).
func padRunes(s string, w int) string {
	n := utf8.RuneCountInString(s)
	if n >= w {
		return string([]rune(s)[:w])
	}
	return s + strings.Repeat(" ", w-n)
}

func (b *browserModel) renderDetail(detailW, listH int) string {
	innerW := detailW - 4
	innerH := listH - 2
	if innerW < 10 {
		innerW = 10
	}
	if innerH < 1 {
		innerH = 1
	}
	f := b.current()
	var body string
	if f == nil {
		body = helpStyle.Render("(no finding selected)")
	} else {
		body = detailText(f, innerW)
	}
	allLines := strings.Split(body, "\n")
	total := len(allLines)

	maxScroll := total - innerH
	if maxScroll < 0 {
		maxScroll = 0
	}
	if b.detailScroll > maxScroll {
		b.detailScroll = maxScroll
	}
	if b.detailScroll < 0 {
		b.detailScroll = 0
	}

	start := b.detailScroll
	end := start + innerH
	if end > total {
		end = total
	}
	lines := make([]string, 0, innerH)
	lines = append(lines, allLines[start:end]...)
	for len(lines) < innerH {
		lines = append(lines, "")
	}

	// Replace the top / bottom lines with scroll indicators when there
	// is content above / below. Keeps the box height stable.
	if b.detailScroll > 0 && len(lines) > 0 {
		lines[0] = scrollIndicator("▴", b.detailScroll, innerW)
	}
	if end < total && len(lines) > 1 {
		lines[len(lines)-1] = scrollIndicator("▾", total-end, innerW)
	}

	return borderStyle.Width(detailW).Height(listH).Render(strings.Join(lines, "\n"))
}

// scrollIndicator renders a centred "▴ N more above" / "▾ N more
// below" hint, padded to width w so the row matches the rest of the
// pane.
func scrollIndicator(arrow string, n, w int) string {
	noun := "lines"
	if n == 1 {
		noun = "line"
	}
	text := fmt.Sprintf("%s %d more %s", arrow, n, noun)
	textRunes := utf8.RuneCountInString(text)
	pad := (w - textRunes) / 2
	if pad < 0 {
		pad = 0
	}
	right := w - textRunes - pad
	if right < 0 {
		right = 0
	}
	return strings.Repeat(" ", pad) +
		lipgloss.NewStyle().Foreground(palette.Overlay1).Italic(true).Render(text) +
		strings.Repeat(" ", right)
}

// detailText renders a finding into a multi-line block. Width drives
// lipgloss soft-wrap; long lines (descriptions, recommendations, the
// dumped evidence map) get wrapped to fit inside the box.
//
// Layout:
//   <bold title>
//
//   [badge]  category  ·  endpoint
//
//   DESCRIPTION         (mauve, bold)
//     <wrapped text>
//
//   REPRODUCTION
//     1. step
//     2. step
//
//   EVIDENCE
//     <dump>
//
//   RECOMMENDATION
//     <wrapped text>
func detailText(f *finding.Finding, width int) string {
	wrap := lipgloss.NewStyle().Width(width).Foreground(palette.Text)
	wrapDim := lipgloss.NewStyle().Width(width).Foreground(palette.Subtext1)

	var sb strings.Builder
	sb.WriteString(lipgloss.NewStyle().Bold(true).Foreground(palette.Text).
		Width(width).Render(f.Title))
	sb.WriteString("\n\n")

	meta := severityBadge(f.Severity) + "  " +
		subtleStyle.Render(string(f.Category))
	if f.Endpoint != "" {
		meta += subtleStyle.Render("  ·  ") +
			lipgloss.NewStyle().Foreground(palette.Sky).Render(f.Endpoint)
	}
	sb.WriteString(meta + "\n")

	if f.Description != "" {
		sb.WriteString("\n" + headerLabelStyle.Render("DESCRIPTION") + "\n")
		sb.WriteString(wrapDim.Render(f.Description) + "\n")
	}
	if len(f.Repro) > 0 {
		sb.WriteString("\n" + headerLabelStyle.Render("REPRODUCTION") + "\n")
		for i, step := range f.Repro {
			line := lipgloss.NewStyle().Foreground(accent).Render(fmt.Sprintf("%d. ", i+1)) +
				step
			sb.WriteString(wrapDim.Render(line) + "\n")
		}
	}
	if f.Evidence != nil {
		sb.WriteString("\n" + headerLabelStyle.Render("EVIDENCE") + "\n")
		var ev string
		switch v := f.Evidence.(type) {
		case string:
			ev = v
		default:
			ev = fmt.Sprintf("%v", v)
		}
		sb.WriteString(wrap.Render(ev) + "\n")
	}
	if f.Recommendation != "" {
		sb.WriteString("\n" + headerLabelStyle.Render("RECOMMENDATION") + "\n")
		sb.WriteString(wrapDim.Render(f.Recommendation) + "\n")
	}
	return sb.String()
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
	var line int
	switch v := ev["line"].(type) {
	case int:
		line = v
	case float64:
		line = int(v)
	}
	if file == "" || line == 0 {
		b.flash("this finding has no source location")
		return
	}
	if !spawnEditor(file, line) {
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
