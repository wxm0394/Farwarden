package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	guardv1 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v1"
)

// newKillswitchCmd builds the killswitch subcommand.
func newKillswitchCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "killswitch",
		Short: "Inspect and control the guardd killswitch",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "get",
			Short: "Read the current killswitch state",
			RunE: func(_ *cobra.Command, _ []string) error {
				ctx := context.Background()
				guard, err := connectGuard(ctx, cfg.SocketPath)
				if err != nil {
					return err
				}
				defer func() { _ = guard.Close() }()
				ks, err := guard.GetKillswitch(ctx, &guardv1.GetKillswitchRequest{})
				if err != nil {
					return fmt.Errorf("guardd unreachable: %w", err)
				}
				fmt.Printf("enabled=%t changed_at=%d\n", ks.GetEnabled(), ks.GetChangedAt())
				return nil
			},
		},
		&cobra.Command{
			Use:   "set ENABLED REASON",
			Short: "Set the killswitch state (requires operator approval in production)",
			Args:  cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error {
				ctx := context.Background()
				guard, err := connectGuard(ctx, cfg.SocketPath)
				if err != nil {
					return err
				}
				defer func() { _ = guard.Close() }()
				enabled := args[0] == "true" || args[0] == "1" || args[0] == "on"
				reason := args[1]
				ks, err := guard.SetKillswitch(ctx, &guardv1.SetKillswitchRequest{
					Enabled: enabled,
					Reason:  reason,
				})
				if err != nil {
					return fmt.Errorf("guardd unreachable: %w", err)
				}
				fmt.Printf("killswitch enabled=%t\n", ks.GetEnabled())
				return nil
			},
		},
	)
	return cmd
}
