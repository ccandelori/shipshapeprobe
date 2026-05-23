package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"shipshapesec/internal/format"
	"shipshapesec/internal/historystore"
	"shipshapesec/internal/suppress"
)

var suppressCmd = &cobra.Command{
	Use:   "suppress",
	Short: "Manage the suppression baseline (accepted findings)",
	Long: `Findings whose fingerprint is in the baseline are flagged
Suppressed in reports and excluded from the runner's exit-code math.

The baseline lives at .shipshapesec/baseline.json by default
(--baseline overrides). Edit by hand or use the subcommands here.`,
}

var suppressListCmd = &cobra.Command{
	Use:   "list",
	Short: "List baseline entries",
	RunE:  runSuppressList,
}

var suppressAddCmd = &cobra.Command{
	Use:   "add <fingerprint>",
	Short: "Add a fingerprint to the baseline",
	Args:  cobra.ExactArgs(1),
	RunE:  runSuppressAdd,
}

var suppressRemoveCmd = &cobra.Command{
	Use:   "remove <fingerprint>",
	Short: "Remove a fingerprint from the baseline",
	Args:  cobra.ExactArgs(1),
	RunE:  runSuppressRemove,
}

var suppressFlagReason string

func init() {
	suppressAddCmd.Flags().StringVar(&suppressFlagReason, "reason", "",
		"reason for suppressing (recorded in the baseline)")

	suppressCmd.AddCommand(suppressListCmd)
	suppressCmd.AddCommand(suppressAddCmd)
	suppressCmd.AddCommand(suppressRemoveCmd)
	rootCmd.AddCommand(suppressCmd)
}

func runSuppressList(cmd *cobra.Command, args []string) error {
	base, err := suppress.Load(flagBaseline)
	if err != nil {
		return err
	}
	switch resolveFormat(format.Text) {
	case format.JSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(base)
	case format.JSONL:
		enc := json.NewEncoder(os.Stdout)
		for _, e := range base.Sorted() {
			if err := enc.Encode(e); err != nil {
				return err
			}
		}
		return nil
	default:
		return renderSuppressTable(base)
	}
}

func renderSuppressTable(b *suppress.Baseline) error {
	if len(b.Entries) == 0 {
		fmt.Println("(baseline is empty — `shipshapesec suppress add <fingerprint>` to add)")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "FINGERPRINT\tADDED\tBY\tREASON\tTITLE")
	for _, e := range b.Sorted() {
		reason := e.Reason
		if reason == "" {
			reason = "—"
		}
		by := e.AddedBy
		if by == "" {
			by = "—"
		}
		title := e.Title
		if title == "" {
			title = "—"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			e.Fingerprint,
			e.AddedAt.Local().Format("2006-01-02 15:04"),
			by,
			reason,
			title)
	}
	return w.Flush()
}

func runSuppressAdd(cmd *cobra.Command, args []string) error {
	fp := strings.TrimSpace(args[0])
	if fp == "" {
		return fmt.Errorf("fingerprint is empty")
	}

	base, err := suppress.Load(flagBaseline)
	if err != nil {
		return err
	}

	entry := suppress.Entry{
		Fingerprint: fp,
		Reason:      suppressFlagReason,
		AddedAt:     time.Now().UTC(),
		AddedBy:     currentUser(),
		Title:       findingTitleForFingerprint(fp),
	}
	added := base.Add(entry)
	if err := base.Save(flagBaseline); err != nil {
		return err
	}
	if added {
		fmt.Printf("added %s to %s\n", fp, flagBaseline)
	} else {
		fmt.Printf("updated %s in %s\n", fp, flagBaseline)
	}
	return nil
}

func runSuppressRemove(cmd *cobra.Command, args []string) error {
	fp := strings.TrimSpace(args[0])
	base, err := suppress.Load(flagBaseline)
	if err != nil {
		return err
	}
	if !base.Remove(fp) {
		return fmt.Errorf("no baseline entry matches %q", fp)
	}
	if err := base.Save(flagBaseline); err != nil {
		return err
	}
	fmt.Printf("removed %s from %s\n", fp, flagBaseline)
	return nil
}

// findingTitleForFingerprint best-effort looks up the most recent
// run with a matching fingerprint and returns its title — purely
// informational so `suppress list` has something readable. Missing
// history isn't an error.
func findingTitleForFingerprint(fp string) string {
	store, err := historystore.New(flagHistoryDir)
	if err != nil {
		return ""
	}
	list, err := store.List()
	if err != nil {
		return ""
	}
	for _, m := range list {
		rec, err := store.Get(m.ID)
		if err != nil {
			continue
		}
		for _, f := range rec.Findings {
			if f.Fingerprint == fp {
				return f.Title
			}
		}
	}
	return ""
}

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}
