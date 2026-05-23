package format

import (
	"fmt"
	"io"

	"shipshapesec/internal/finding"
	"shipshapesec/internal/report"
)

func writeMarkdown(w io.Writer, findings []*finding.Finding) error {
	_, err := fmt.Fprint(w, report.BuildMarkdown(findings))
	return err
}
