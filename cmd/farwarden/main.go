// Farwarden is a remote device management agent system.
// This is the control-plane CLI entrypoint.
package main

import (
	"os"

	"github.com/wxm0394/Farwarden/internal/cli"
)

func main() {
	cfg := cli.Config{
		SocketPath:    "/run/farwarden/guardd.sock",
		InventoryPath: "config/inventory.yaml",
		RunbooksDir:   "config/runbooks",
		SnapshotDir:   "data/snapshots",
		LogLevel:      "info",
	}
	root := cli.NewRootCmd(cfg)
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
