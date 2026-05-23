package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"shipshapesec/internal/diff"
	"shipshapesec/internal/format"
	"shipshapesec/internal/historystore"
	"shipshapesec/internal/severity"
)

var diffCmd = &cobra.Command{
	Use:   "diff [<from>] [<to>]",
	Short: "Compare two history runs (new / fixed / persistent)",
	Long: `Compute the diff between two persisted runs. Findings are matched
by Fingerprint (stable across runs).

Refs accept "latest", "latest~N", or a short-ID prefix. With no
arguments, compares latest~1 vs latest. With one argument, compares
that ref vs latest.

Exit code reflects the worst severity among NEW findings (ignoring
suppressed): 0 = no regressions, 1 = info/low, 2 = medium, 3 = high,
4 = critical.`,
	Args: cobra.MaximumNArgs(2),
	RunE: runDiff,
}

func init() { rootCmd.AddCommand(diffCmd) }

func runDiff(cmd *cobra.Command, args []string) error {
	store, err := historystore.New(flagHistoryDir)
	if err != nil {
		return err
	}

	var fromRef, toRef string
	switch len(args) {
	case 0:
		fromRef, toRef = "latest~1", "latest"
	case 1:
		fromRef, toRef = args[0], "latest"
	case 2:
		fromRef, toRef = args[0], args[1]
	}

	fromMeta, err := store.Resolve(fromRef)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", fromRef, err)
	}
	toMeta, err := store.Resolve(toRef)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", toRef, err)
	}
	fromRec, err := store.Get(fromMeta.ID)
	if err != nil {
		return err
	}
	toRec, err := store.Get(toMeta.ID)
	if err != nil {
		return err
	}

	result := diff.Compute(fromRec.Findings, toRec.Findings)

	if err := format.WriteDiff(os.Stdout, result,
		fromMeta.ID, toMeta.ID,
		resolveFormat(format.Text),
		format.Options{
			Color:       colorEnabled(),
			ToolVersion: version,
		}); err != nil {
		return err
	}

	max := result.MaxNewSeverity()
	exit := severity.ExitCode(max)
	if !flagQuiet && exit > 0 {
		fmt.Fprintf(os.Stderr,
			"\nshipshapesec: diff exit %d (max new severity: %s)\n",
			exit, max)
	}
	os.Exit(exit)
	return nil
}
