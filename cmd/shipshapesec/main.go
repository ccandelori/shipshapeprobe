// Command shipshapesec is an active security probe for the Ship web app.
// It probes five attack surfaces (auth, websocket, input, deps, static
// review), classifies findings by severity, and emits a JSON + Markdown
// report. Runs as a live TUI by default or in --headless mode for CI.
//
// This entry point will grow as the rewrite lands; for now it just
// compiles so `go build` exits zero.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "shipshapesec: rewrite in progress; entry point is a stub")
	os.Exit(0)
}
