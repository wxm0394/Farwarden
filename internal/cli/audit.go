package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	guardv1 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v1"
)

// newAuditCmd builds the audit subcommand.
func newAuditCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect the guardd audit chain",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "verify",
			Short: "Verify the integrity of the audit hash chain",
			RunE: func(_ *cobra.Command, _ []string) error {
				ctx := context.Background()
				guard, err := connectGuard(ctx, cfg.SocketPath)
				if err != nil {
					return err
				}
				defer func() { _ = guard.Close() }()
				resp, err := guard.VerifyChain(ctx, &guardv1.VerifyChainRequest{})
				if err != nil {
					return fmt.Errorf("guardd unreachable: %w", err)
				}
				fmt.Printf("valid=%t records=%d first_broken=%d reason=%s\n",
					resp.GetValid(), resp.GetRecordCount(), resp.GetFirstBrokenIndex(), resp.GetReason())
				return nil
			},
		},
	)
	return cmd
}
