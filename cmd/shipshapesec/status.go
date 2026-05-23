package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"shipshapesec/internal/format"
	"shipshapesec/internal/historystore"
	"shipshapesec/internal/severity"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Summary of the latest run (or any ref)",
	Long: `One-line + severity-breakdown summary of the latest run. Useful
for shell prompts, CI step summaries, and quick "where are we" checks.

Pass a ref (latest~N, short id) to summarise a different run.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runStatus,
}

func init() { rootCmd.AddCommand(statusCmd) }

func runStatus(cmd *cobra.Command, args []string) error {
	ref := "latest"
	if len(args) == 1 {
		ref = args[0]
	}
	store, err := historystore.New(flagHistoryDir)
	if err != nil {
		return err
	}
	m, err := store.Resolve(ref)
	if err != nil {
		return err
	}

	switch resolveFormat(format.Text) {
	case format.JSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(m)
	default:
		return renderStatusText(m)
	}
}

func renderStatusText(m historystore.Meta) error {
	short := m.ID
	if i := strings.LastIndex(m.ID, "_"); i >= 0 {
		short = m.ID[i+1:]
	}
	maxLabel := "—"
	if m.Summary.MaxSeverity != "" {
		maxLabel = strings.ToUpper(string(m.Summary.MaxSeverity))
	}
	fmt.Printf("Run:        %s (%s)\n", short, m.ID)
	fmt.Printf("When:       %s\n", m.Timestamp.Local().Format("2006-01-02 15:04:05"))
	fmt.Printf("Target:     %s\n", m.Config.Target)
	fmt.Printf("Duration:   %d ms\n", m.DurationMs)
	fmt.Printf("Findings:   %d\n", m.Summary.Total)
	fmt.Printf("Max:        %s\n", maxLabel)
	fmt.Printf("Exit code:  %d\n", m.Summary.ExitCode)
	fmt.Println()
	fmt.Println("Breakdown:")
	for _, l := range []severity.Level{
		severity.Critical, severity.High, severity.Medium, severity.Low, severity.Info,
	} {
		n := m.Summary.BySeverity[l]
		fmt.Printf("  %-9s %d\n", strings.ToUpper(string(l)), n)
	}
	return nil
}
