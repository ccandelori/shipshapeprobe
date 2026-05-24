package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/severity"
)

// JSONReport is the top-level envelope written to findings.json. JSON
// field tags match the existing schema byte-for-byte: kebab-case,
// max-severity emitted as null when no findings are present.
type JSONReport struct {
	GeneratedAt     string              `json:"generated-at"`
	FindingsCount   int                 `json:"findings-count"`
	SeveritySummary SeveritySummary     `json:"severity-summary"`
	MaxSeverity     any                 `json:"max-severity"` // string or nil
	ExitCode        int                 `json:"exit-code"`
	Findings        []*finding.Finding  `json:"findings"`
}

// BuildJSON assembles the report envelope from a slice of findings.
// Pure: no I/O, no clock side effects beyond the timestamp.
func BuildJSON(findings []*finding.Finding) JSONReport {
	if findings == nil {
		findings = []*finding.Finding{}
	}
	// Counts / max / exit reflect active (non-suppressed) findings so the
	// envelope agrees with the process exit code; the Findings array
	// still carries everything, suppressed flag included.
	active := ActiveFindings(findings)
	max := severity.Max(SeverityLevels(active))
	var maxOut any
	if max != severity.None {
		maxOut = string(max)
	}
	return JSONReport{
		GeneratedAt:     time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		FindingsCount:   len(findings),
		SeveritySummary: SummariseSeverities(active),
		MaxSeverity:     maxOut,
		ExitCode:        severity.ExitCode(max),
		Findings:        findings,
	}
}

// WriteJSON writes the report to outDir/findings.json, creating outDir
// when missing. Returns the absolute path of the written file.
func WriteJSON(outDir string, findings []*finding.Finding) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", outDir, err)
	}
	abs, err := filepath.Abs(filepath.Join(outDir, "findings.json"))
	if err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(BuildJSON(findings), "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal report: %w", err)
	}
	if err := os.WriteFile(abs, data, 0o644); err != nil {
		return "", fmt.Errorf("write %s: %w", abs, err)
	}
	return abs, nil
}
