// Package cli implements the Farwarden control-plane command-line interface.
// It wires together the inventory, runbooks, executors, approval manager, and
// guardd client into a set of cobra commands.
package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/wxm0394/Farwarden/internal/approval"
	"github.com/wxm0394/Farwarden/internal/executors"
	"github.com/wxm0394/Farwarden/internal/guardclient"
	"github.com/wxm0394/Farwarden/internal/inventory"
	"github.com/wxm0394/Farwarden/internal/runbooks"
)

// Config holds the resolved CLI configuration.
type Config struct {
	SocketPath      string
	AdminSocketPath string
	InventoryPath   string
	RunbooksDir     string
	SnapshotDir     string
	LogLevel        string
}

// NewRootCmd builds the root command with all subcommands.
// The Config is passed by pointer so that persistent flags bind to the
// same struct instance shared by all subcommands.
func NewRootCmd(cfg *Config) *cobra.Command {
	root := &cobra.Command{
		Use:   "farwarden",
		Short: "Farwarden remote device management agent system",
		Long: `Farwarden is a remote device management agent system with a Go control
plane (gateway) and a Rust trusted core (guardd). This CLI is the control-plane
entrypoint for operators.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().StringVar(&cfg.SocketPath, "socket", cfg.SocketPath, "guardd Unix domain socket path")
	root.PersistentFlags().StringVar(&cfg.AdminSocketPath, "admin-socket", cfg.AdminSocketPath, "guardd admin Unix domain socket path")
	root.PersistentFlags().StringVar(&cfg.InventoryPath, "inventory", cfg.InventoryPath, "inventory YAML file")
	root.PersistentFlags().StringVar(&cfg.RunbooksDir, "runbooks", cfg.RunbooksDir, "runbooks directory")
	root.PersistentFlags().StringVar(&cfg.SnapshotDir, "snapshots", cfg.SnapshotDir, "snapshots directory")
	root.PersistentFlags().StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "log level (debug, info, warn, error)")

	root.AddCommand(
		newInventoryCmd(cfg),
		newRunbookCmd(cfg),
		newSnapshotCmd(cfg),
		newAuditCmd(cfg),
		newKillswitchCmd(cfg),
		newGatewayCmd(cfg),
		newPolicyCmd(cfg),
		newApprovalCmd(cfg),
	)

	return root
}

// loadInventory loads and validates the inventory file.
func loadInventory(path string) (*inventory.Inventory, error) {
	if path == "" {
		return nil, fmt.Errorf("inventory path is required (--inventory)")
	}
	return inventory.Load(path)
}

// loadRunbooks loads and validates all runbooks in a directory.
func loadRunbooks(dir string) ([]*runbooks.Runbook, error) {
	if dir == "" {
		return nil, fmt.Errorf("runbooks directory is required (--runbooks)")
	}
	return runbooks.LoadDir(dir)
}

// buildRegistry builds the default executor registry.
func buildRegistry() (*executors.Registry, error) {
	return executors.DefaultRegistry()
}

// connectGuard dials guardd and returns a fail-closed client.
func connectGuard(ctx context.Context, socket string) (*guardclient.Client, error) {
	if socket == "" {
		return nil, fmt.Errorf("guardd socket path is required (--socket)")
	}
	return guardclient.New(ctx, guardclient.Options{Socket: socket})
}

// connectAdminGuard dials the guardd admin socket and returns a fail-closed
// admin client. SetKillswitch is only reachable through this client.
func connectAdminGuard(ctx context.Context, socket string) (*guardclient.AdminClient, error) {
	if socket == "" {
		return nil, fmt.Errorf("guardd admin socket path is required (--admin-socket)")
	}
	return guardclient.NewAdmin(ctx, guardclient.Options{Socket: socket})
}

// ExitCode maps a command error to a process exit code: an *ExitError
// yields its own code, anything else yields 1, and nil yields 0. This is the
// single place main() (and tests) translate errors into exit codes.
func ExitCode(err error) int {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	if err != nil {
		return 1
	}
	return 0
}

// newApprovalManager builds an approval manager with no channels registered.
// Channels are registered by the gateway command.
func newApprovalManager(guard *guardclient.Client) *approval.Manager {
	return approval.NewManager(guard)
}

// logger builds a slog logger from the configured level.
func logger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}
