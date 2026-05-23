// Command shipshapesec is an active security probe + audit CLI for
// the Ship web app. Runs five probe families (auth, websocket, input,
// deps, static-review), persists every run to .shipshapesec/history/,
// supports a suppression baseline, and emits findings in any of
// json / jsonl / sarif / text / markdown formats.
//
// See `shipshapesec --help` for the subcommand list.
package main

import (
	"fmt"
	"os"

	// Each probe registers itself in its init() block; blank imports
	// here make the runner pick them up.
	_ "shipshapesec/internal/probes/auth"
	_ "shipshapesec/internal/probes/deps"
	_ "shipshapesec/internal/probes/input"
	_ "shipshapesec/internal/probes/static"
	_ "shipshapesec/internal/probes/ws"
)

// version / commit / date are populated by goreleaser via ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "shipshapesec:", err)
		os.Exit(1)
	}
}
