package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	guardv1 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v1"
)

// newPolicyCmd builds the policy subcommand.
func newPolicyCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Query and inspect policy decisions",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "decide ACTION DEVICE_TIER",
			Short: "Evaluate an action against guardd policy for a given device tier",
			Long: `Evaluate an action against guardd's policy engine.

The action name should be in canonical form (e.g., "runbook:disk_usage").
The device tier must be one of: tier0, tier1, tier2.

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
func runPolicyDecide(cfg *Config, actionName, tierStr string) error {
	ctx := context.Background()

	// Parse device tier.
	var tier guardv1.DeviceTier
	switch tierStr {
	case "tier0":
		tier = guardv1.DeviceTier_DEVICE_TIER_0
	case "tier1":
		tier = guardv1.DeviceTier_DEVICE_TIER_1
	case "tier2":
		tier = guardv1.DeviceTier_DEVICE_TIER_2
	default:
		return fmt.Errorf("invalid device tier %q: must be tier0, tier1, or tier2", tierStr)
	}

	guard, err := connectGuard(ctx, cfg.SocketPath)
	if err != nil {
		return err
	}
	defer func() { _ = guard.Close() }()

	actor := &guardv1.Actor{Id: "cli-operator", Name: "CLI Operator"}
	dec, err := guard.Decide(ctx, &guardv1.DecideRequest{
		Actor:      actor,
		Action:     &guardv1.Action{Name: actionName, ParamSummary: ""},
		DeviceTier: tier,
	})
	if err != nil {
		return fmt.Errorf("guardd unreachable: %w", err)
	}

	d := dec.GetDecision()
	verdict := d.GetVerdict().String()
	risk := d.GetEffectiveRisk().String()
	reason := d.GetReason()

	fmt.Printf("Action:     %s\n", actionName)
	fmt.Printf("Tier:       %s\n", tierStr)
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
