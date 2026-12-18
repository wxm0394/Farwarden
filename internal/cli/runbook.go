package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	guardv1 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v1"
	"github.com/wxm0394/Farwarden/internal/inventory"
	"github.com/wxm0394/Farwarden/internal/runbooks"
)

// newRunbookCmd builds the runbook subcommand.
func newRunbookCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "runbook",
		Short: "Inspect and run runbooks",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all runbooks",
			RunE: func(_ *cobra.Command, _ []string) error {
				rbs, err := loadRunbooks(cfg.RunbooksDir)
				if err != nil {
					return err
				}
				for _, rb := range rbs {
					fmt.Printf("%s\t[%s]\t%s\n", rb.Name, rb.Risk, rb.Description)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "get NAME",
			Short: "Get a runbook by name",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				rbs, err := loadRunbooks(cfg.RunbooksDir)
				if err != nil {
					return err
				}
				rb := runbooks.Find(rbs, args[0])
				if rb == nil {
					return fmt.Errorf("runbook %q not found", args[0])
				}
				out, _ := json.MarshalIndent(rb, "", "  ")
				fmt.Println(string(out))
				return nil
			},
		},
		&cobra.Command{
			Use:   "run DEVICE_ID RUNBOOK",
			Short: "Run a runbook against a device (dry-run, fail-closed)",
			Args:  cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error {
				return runRunbook(cfg, args[0], args[1])
			},
		},
	)
	return cmd
}

// runRunbook authorizes the runbook as a whole against guardd (using the
// canonical "runbook:<name>" action), then executes each step via the dry-run
// executor. Authorization is per-runbook, not per-step: the policy engine
// grades the runbook, not its individual steps. Fail-closed: if guardd is
// unreachable, the runbook is denied.
//
// Exit codes:
//   0 = ALLOW (runbook executed)
//   3 = NEEDS_APPROVAL (runbook requires approval, not executed)
//   4 = DENY (runbook denied)
func runRunbook(cfg *Config, deviceID, rbName string) error {
	ctx := context.Background()

	inv, err := loadInventory(cfg.InventoryPath)
	if err != nil {
		return err
	}
	device := inv.ByID(deviceID)
	if device == nil {
		return fmt.Errorf("device %q not found", deviceID)
	}
	rbs, err := loadRunbooks(cfg.RunbooksDir)
	if err != nil {
		return err
	}
	rb := runbooks.Find(rbs, rbName)
	if rb == nil {
		return fmt.Errorf("runbook %q not found", rbName)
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

	tier := tierToProto(device.Tier)
	actor := &guardv1.Actor{Id: "cli-operator", Name: "CLI Operator"}

	// Authorize the runbook as a whole. The action name is the canonical
	// "runbook:<name>" form that the policy engine grades.
	runbookAction := "runbook:" + rb.Name
	dec, err := guard.Decide(ctx, &guardv1.DecideRequest{
		Actor:      actor,
		Action:     &guardv1.Action{Name: runbookAction, ParamSummary: summarizeParams(nil)},
		DeviceTier: tier,
	})
	if err != nil {
		return fmt.Errorf("runbook %q: guardd unreachable; runbook denied (fail-closed): %w", rb.Name, err)
	}
	verdict := dec.GetDecision().GetVerdict()
	if verdict != guardv1.Decision_VERDICT_ALLOW {
		fmt.Printf("runbook %q on %s (tier=%s): %s (%s)\n", rb.Name, device.ID, device.Tier, verdict, dec.GetDecision().GetReason())
		// Exit with appropriate code based on verdict
		switch verdict {
		case guardv1.Decision_VERDICT_NEEDS_APPROVAL:
			os.Exit(3)
		case guardv1.Decision_VERDICT_DENY:
			os.Exit(4)
		default:
			os.Exit(4)
		}
		return nil // unreachable
	}

	fmt.Printf("runbook %q on %s (tier=%s): ALLOWED\n", rb.Name, device.ID, device.Tier)
	for i, step := range rb.Steps {
		// Execute via the dry-run executor. Steps are not individually
		// re-authorized: the runbook-level decision covers them.
		ex := reg.Lookup(step.Action)
		if ex == nil {
			fmt.Printf("step %d (%s): no executor registered\n", i, step.Action)
			continue
		}
		res, err := ex.Execute(ctx, step.Params)
		if err != nil {
			fmt.Printf("step %d (%s): error: %v\n", i, step.Action, err)
			continue
		}
		fmt.Printf("step %d (%s): %s\n", i, step.Action, res.Summary)
	}
	return nil
}

// tierToProto maps an inventory tier to the proto DeviceTier enum.
func tierToProto(tier inventory.DeviceTier) guardv1.DeviceTier {
	switch tier {
	case inventory.Tier0:
		return guardv1.DeviceTier_DEVICE_TIER_0
	case inventory.Tier1:
		return guardv1.DeviceTier_DEVICE_TIER_1
	case inventory.Tier2:
		return guardv1.DeviceTier_DEVICE_TIER_2
	default:
		return guardv1.DeviceTier_DEVICE_TIER_UNSPECIFIED
	}
}

// summarizeParams produces a stable, non-secret summary of step params.
func summarizeParams(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(params[k])
	}
	return b.String()
}
