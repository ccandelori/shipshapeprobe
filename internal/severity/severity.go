// Package severity is the canonical ordering of finding severity levels.
// Output (JSON, Markdown, CLI exit code) uses these levels everywhere;
// the type exists so probes can't accidentally invent new levels.
package severity

// Level is a finding severity. The empty string represents "no level" —
// returned by Max over an empty / all-invalid slice.
type Level string

const (
	None     Level = ""
	Info     Level = "info"
	Low      Level = "low"
	Medium   Level = "medium"
	High     Level = "high"
	Critical Level = "critical"
)

// All lists the levels in ascending order. Useful for histograms and
// report tables that need every level represented even when its count
// is zero.
var All = []Level{Info, Low, Medium, High, Critical}

var ranks = map[Level]int{
	Info:     0,
	Low:      1,
	Medium:   2,
	High:     3,
	Critical: 4,
}

// IsValid reports whether l is one of the five canonical levels.
func IsValid(l Level) bool {
	_, ok := ranks[l]
	return ok
}

// Rank returns the ordering rank of l (Info=0 … Critical=4). Returns
// -1 for unknown levels so callers don't accidentally treat them as
// higher than Info.
func Rank(l Level) int {
	if r, ok := ranks[l]; ok {
		return r
	}
	return -1
}

// Max returns the highest severity present in levels. Invalid entries
// are ignored. Returns None when no valid level is present.
func Max(levels []Level) Level {
	best := None
	bestRank := -1
	for _, l := range levels {
		if r, ok := ranks[l]; ok && r > bestRank {
			best = l
			bestRank = r
		}
	}
	return best
}

// ExitCode maps a severity to a shell exit code:
// None -> 0, Info/Low -> 1, Medium -> 2, High -> 3, Critical -> 4.
func ExitCode(l Level) int {
	switch l {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low, Info:
		return 1
	default:
		return 0
	}
}
