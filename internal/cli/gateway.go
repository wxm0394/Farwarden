package cli

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
	"github.com/wxm0394/Farwarden/internal/executors"
	"github.com/wxm0394/Farwarden/internal/gateway"
)

// newGatewayCmd builds the gateway subcommand. It runs the MCP server over
// stdio, which is how an MCP client (LLM agent) connects to Farwarden.
func newGatewayCmd(cfg *Config) *cobra.Command {
	return &cobra.Command{
		Use:   "gateway",
		Short: "Run the MCP gateway server over stdio",
		RunE: func(_ *cobra.Command, _ []string) error {
			return runGateway(cfg)
		},
	}
}

// runGateway wires the gateway and serves it over stdio.
func runGateway(cfg *Config) error {
	ctx := context.Background()
	log := logger(cfg.LogLevel)

	inv, err := loadInventory(cfg.InventoryPath)
	if err != nil {
		return err
	}
	rbs, err := loadRunbooks(cfg.RunbooksDir)
	if err != nil {
		return err
	}
	reg, err := buildRegistry()
	if err != nil {
		return err
	}
	guard, err := connectGuard(ctx, cfg.SocketPath)
	if err != nil {
		return err
	}
	defer func() { _ = guard.Close() }()

	am := newApprovalManager(guard)
	// No approval channels are registered in the scaffold. A production
	// deployment would register Slack/PagerDuty/email channels here.
	_ = am

	gw, err := gateway.New(guard, gateway.Options{
		Inventory: inv,
		Runbooks:  rbs,
		Executors: reg,
		Approval:  am,
		SSHRunner: executors.NewSSHRunner(executors.SSHOptions{}),
		Logger:    log,
	})
	if err != nil {
		return err
	}

	log.Info("farwarden gateway starting", "socket", cfg.SocketPath)
	transport := &mcp.StdioTransport{}
	if err := gw.Server().Run(ctx, transport); err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	return nil
}
