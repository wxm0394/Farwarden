package cli

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"github.com/wxm0394/Farwarden/internal/executors"
	"github.com/wxm0394/Farwarden/internal/gateway"
	"github.com/wxm0394/Farwarden/internal/inventory"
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

	// Build the SSH runner when any device in the inventory carries an SSH
	// host public key. The host key callback verifies the target's public
	// key against the inventory entry for the device being executed on.
	// InsecureIgnoreHostKey is never used.
	var sshRunner *executors.SSHRunner
	if hasSSHHostKeys(inv) {
		hkcb := buildHostKeyCallback(inv)
		sshRunner = executors.NewSSHRunner(executors.SSHOptions{
			HostKeyCallback: hkcb,
		})
		log.Info("ssh runner enabled", "devices_with_host_key", countSSHHostKeys(inv))
	}

	gw, err := gateway.New(guard, gateway.Options{
		Inventory:  inv,
		Runbooks:   rbs,
		Executors:  reg,
		Approval:   am,
		SSHRunner:  sshRunner,
		Logger:     log,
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

// hasSSHHostKeys reports whether any device in the inventory carries an
// SSH host public key.
func hasSSHHostKeys(inv *inventory.Inventory) bool {
	if inv == nil {
		return false
	}
	for i := range inv.Devices {
		if inv.Devices[i].SSHPublicKey != "" {
			return true
		}
	}
	return false
}

// countSSHHostKeys returns the number of devices with an SSH host key.
func countSSHHostKeys(inv *inventory.Inventory) int {
	if inv == nil {
		return 0
	}
	n := 0
	for i := range inv.Devices {
		if inv.Devices[i].SSHPublicKey != "" {
			n++
		}
	}
	return n
}

// buildHostKeyCallback returns an ssh.HostKeyCallback that verifies the
// target host's public key against the inventory entry for the device
// being connected to. The callback extracts the hostname from the SSH
// connection address, looks up the device by address, and compares the
// presented host key against the registered key.
//
// If the device address does not match any inventory entry, or the device
// has no SSH host key registered, the connection is rejected (fail-closed).
func buildHostKeyCallback(inv *inventory.Inventory) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		// Find the device whose address matches the hostname we're connecting to.
		// The address in inventory is host:port; hostname from ssh.Dial is host:port too.
		var device *inventory.Device
		for i := range inv.Devices {
			if inv.Devices[i].Address == hostname || strings.SplitN(hostname, ":", 2)[0] == strings.SplitN(inv.Devices[i].Address, ":", 2)[0] {
				device = &inv.Devices[i]
				break
			}
		}
		if device == nil {
			return fmt.Errorf("ssh: no inventory entry for host %s", hostname)
		}
		if device.SSHPublicKey == "" {
			return fmt.Errorf("ssh: device %s has no registered host key", device.ID)
		}
		expectedKey, err := executors.ParseAuthorizedKey(device.SSHPublicKey)
		if err != nil {
			return fmt.Errorf("ssh: parse registered host key for device %s: %w", device.ID, err)
		}
		if !keysEqual(key, expectedKey) {
			return fmt.Errorf("ssh: host key mismatch for device %s", device.ID)
		}
		return nil
	}
}

// keysEqual compares two SSH public keys for equality.
func keysEqual(a, b ssh.PublicKey) bool {
	if a.Type() != b.Type() {
		return false
	}
	return bytes.Equal(a.Marshal(), b.Marshal())
}
