package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
)

// newPolicyCmd builds the policy subcommand.
func newPolicyCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Query and inspect policy decisions",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "decide ACTION DEVICE_ID",
			Short: "Evaluate an action against guardd policy for a given device",
			Long: `Evaluate an action against guardd's policy engine.

The action name should be in canonical form (e.g., "runbook:disk_usage").
The device id must match an entry in the guardd inventory file; guardd maps
the device id to its tier internally.

This command connects to guardd and requests a policy decision. It prints
the verdict (ALLOW, NEEDS_APPROVAL, DENY), the authoritative risk level,
and the reason.`,
			Args: cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error {
				return runPolicyDecide(cfg, args[0], args[1])
			},
		},
	)
	return cmd
}

// runPolicyDecide evaluates an action against guardd policy.
func runPolicyDecide(cfg *Config, actionName, deviceID string) error {
	ctx := context.Background()

	guard, err := connectGuard(ctx, cfg.SocketPath)
	if err != nil {
		return err
	}
	defer func() { _ = guard.Close() }()

	actor := &guardv2.Actor{Id: "cli-operator", Name: "CLI Operator"}
	dec, err := guard.Decide(ctx, &guardv2.DecideRequest{
		Actor:    actor,
		Action:   &guardv2.Action{Name: actionName, ParamSummary: ""},
		DeviceId: deviceID,
	})
	if err != nil {
		return fmt.Errorf("guardd unreachable: %w", err)
	}

	d := dec.GetDecision()
	verdict := d.GetVerdict().String()
	risk := d.GetEffectiveRisk().String()
	reason := d.GetReason()

	fmt.Printf("Action:     %s\n", actionName)
	fmt.Printf("DeviceID:   %s\n", deviceID)
	fmt.Printf("Verdict:    %s\n", verdict)
	fmt.Printf("Risk:       %s\n", risk)
	fmt.Printf("Reason:     %s\n", reason)
	if d.GetApprovalId() != "" {
		fmt.Printf("ApprovalID: %s\n", d.GetApprovalId())
	}
	if d.GetRequestHash() != "" {
		fmt.Printf("RequestHash: %s\n", d.GetRequestHash())
	}

	return nil
}
