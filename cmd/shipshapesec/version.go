package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version info",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("shipshapesec %s (commit %s, built %s)\n", version, commit, date)
	},
}

func init() { rootCmd.AddCommand(versionCmd) }
