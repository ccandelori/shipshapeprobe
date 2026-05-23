package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"shipshapesec/internal/format"
	"shipshapesec/internal/historystore"
)

var historyCmd = &cobra.Command{
	Use:   "history",
	Short: "List and inspect past run records",
}

var historyListCmd = &cobra.Command{
	Use:   "list",
	Short: "List past runs (newest first)",
	RunE:  runHistoryList,
}

var historyShowCmd = &cobra.Command{
	Use:   "show <ref>",
	Short: "Show one past run (ref: latest, latest~N, or short id)",
	Args:  cobra.ExactArgs(1),
	RunE:  runHistoryShow,
}

var historyPruneCmd = &cobra.Command{
	Use:   "prune --before <duration|date>",
	Short: "Remove runs older than the given cutoff",
	RunE:  runHistoryPrune,
}

var historyListFlagLimit int
var historyPruneFlagBefore string
var historyPruneFlagDryRun bool

func init() {
	historyListCmd.Flags().IntVar(&historyListFlagLimit, "limit", 50, "max rows to show")
	historyPruneCmd.Flags().StringVar(&historyPruneFlagBefore, "before", "",
		"cutoff: a duration (e.g. 30d, 7d, 24h) or an absolute date (RFC3339)")
	historyPruneCmd.Flags().BoolVar(&historyPruneFlagDryRun, "dry-run", false,
		"print what would be removed without deleting")

	historyCmd.AddCommand(historyListCmd)
	historyCmd.AddCommand(historyShowCmd)
	historyCmd.AddCommand(historyPruneCmd)
	rootCmd.AddCommand(historyCmd)
}

func runHistoryList(cmd *cobra.Command, args []string) error {
	store, err := historystore.New(flagHistoryDir)
	if err != nil {
		return err
	}
	list, err := store.List()
	if err != nil {
		return err
	}
	if historyListFlagLimit > 0 && len(list) > historyListFlagLimit {
		list = list[:historyListFlagLimit]
	}

	switch resolveFormat(format.Text) {
	case format.JSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	case format.JSONL:
		enc := json.NewEncoder(os.Stdout)
		for _, m := range list {
			if err := enc.Encode(m); err != nil {
				return err
			}
		}
		return nil
	default:
		return renderHistoryTable(list)
	}
}

func renderHistoryTable(list []historystore.Meta) error {
	if len(list) == 0 {
		fmt.Println("(no history yet — run `shipshapesec scan` to record one)")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tWHEN\tTARGET\tFINDINGS\tMAX\tEXIT")
	for _, m := range list {
		findings := fmt.Sprintf("%d", m.Summary.Total)
		max := "—"
		if m.Summary.MaxSeverity != "" {
			max = strings.ToUpper(string(m.Summary.MaxSeverity))
		}
		short := m.ID
		if i := strings.LastIndex(m.ID, "_"); i >= 0 {
			short = m.ID[i+1:]
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n",
			short,
			m.Timestamp.Local().Format("2006-01-02 15:04:05"),
			m.Config.Target,
			findings,
			max,
			m.Summary.ExitCode,
		)
	}
	return w.Flush()
}

func runHistoryShow(cmd *cobra.Command, args []string) error {
	store, err := historystore.New(flagHistoryDir)
	if err != nil {
		return err
	}
	meta, err := store.Resolve(args[0])
	if err != nil {
		return err
	}
	rec, err := store.Get(meta.ID)
	if err != nil {
		return err
	}
	f := resolveFormat(format.Text)
	return format.Write(os.Stdout, rec.Findings, f, format.Options{
		Color:             colorEnabled(),
		ToolVersion:       version,
		IncludeSuppressed: true,
	})
}

func runHistoryPrune(cmd *cobra.Command, args []string) error {
	if historyPruneFlagBefore == "" {
		return fmt.Errorf("--before is required")
	}
	cutoff, err := parseCutoff(historyPruneFlagBefore)
	if err != nil {
		return err
	}
	store, err := historystore.New(flagHistoryDir)
	if err != nil {
		return err
	}
	if historyPruneFlagDryRun {
		list, err := store.List()
		if err != nil {
			return err
		}
		n := 0
		for _, m := range list {
			if m.Timestamp.Before(cutoff) {
				fmt.Printf("would remove %s (%s)\n", m.ID,
					m.Timestamp.Local().Format("2006-01-02 15:04:05"))
				n++
			}
		}
		fmt.Printf("%d entries match the cutoff (dry-run)\n", n)
		return nil
	}
	n, err := store.Prune(cutoff)
	if err != nil {
		return err
	}
	fmt.Printf("removed %d history entries before %s\n", n, cutoff.Format(time.RFC3339))
	return nil
}

// parseCutoff accepts either a Go duration ("30d", "7d", "24h") or
// an absolute date (RFC3339 / yyyy-mm-dd). Returns the cutoff time
// in UTC.
func parseCutoff(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	// "30d" → 30 * 24h
	if strings.HasSuffix(s, "d") {
		var days int
		if _, err := fmt.Sscanf(s, "%dd", &days); err != nil {
			return time.Time{}, fmt.Errorf("invalid duration %q: %w", s, err)
		}
		return time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour), nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().UTC().Add(-d), nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("could not parse %q as duration or date", s)
}

// resolveFormat returns the user's --format choice, falling back to
// the subcommand's default when --format is empty.
func resolveFormat(def format.Format) format.Format {
	if flagFormat == "" {
		return def
	}
	f, err := format.Parse(flagFormat)
	if err != nil {
		fmt.Fprintln(os.Stderr, "shipshapesec:", err)
		return def
	}
	return f
}
