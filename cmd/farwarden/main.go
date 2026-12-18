// Farwarden is a remote device management agent system.
// This is the control-plane CLI entrypoint.
package main

import (
	"fmt"
	"os"

	"github.com/wxm0394/Farwarden/internal/cli"
)

func main() {
	cfg := &cli.Config{
		SocketPath:    "/run/farwarden/guardd.sock",
		InventoryPath: "config/inventory.yaml",
		RunbooksDir:   "config/runbooks",
		SnapshotDir:   "data/snapshots",
		LogLevel:      "info",
	}
	root := cli.NewRootCmd(cfg)
	if err := root.Execute(); err != nil {
		// The root command sets SilenceErrors, so cobra does not print the
		// error itself. Print it to stderr and exit non-zero so failures are
		// visible to operators and scripts.
		//
		// Commands that need a specific exit code (runbook run: ALLOW=0,
		// NEEDS_APPROVAL=3, DENY=4) return a *cli.ExitError; cli.ExitCode
		// extracts the code with errors.As. Any other error exits 1.
		fmt.Fprintln(os.Stderr, "farwarden:", err)
		os.Exit(cli.ExitCode(err))
	}
}
