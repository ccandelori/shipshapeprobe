package format

import (
	"encoding/json"
	"fmt"
	"io"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/report"
)

func writeJSON(w io.Writer, findings []*finding.Finding) error {
	envelope := report.BuildJSON(findings)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(envelope); err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	return nil
}

func writeJSONL(w io.Writer, findings []*finding.Finding) error {
	enc := json.NewEncoder(w)
	for _, f := range findings {
		if err := enc.Encode(f); err != nil {
			return fmt.Errorf("encode jsonl: %w", err)
		}
	}
	return nil
}
