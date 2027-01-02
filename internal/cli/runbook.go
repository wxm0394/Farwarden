package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
	"github.com/wxm0394/Farwarden/internal/executors"
	"github.com/wxm0394/Farwarden/internal/runbooks"
)

// ExitError carries a process exit code alongside a human-readable message.
//
// Commands that need a non-zero, non-generic exit code (for example
// runbook run, where ALLOW/NEEDS_APPROVAL/DENY map to 0/3/4) return this
// instead of calling os.Exit themselves. Calling os.Exit inside a command
// makes the code untestable: the test binary dies instead of reporting a
// failure. main() extracts the code with errors.As and exits.
type ExitError struct {
	Code int
	Msg  string
}

// Error implements error so cobra and errors.As can handle it.
func (e *ExitError) Error() string {
	return e.Msg
}

// runbookGuard is the guardd surface that `runbook run` needs.
type runbookGuard interface {
	executors.SSHGuard
	Decide(ctx context.Context, req *guardv2.DecideRequest) (*guardv2.DecideResponse, error)
	Close() error
}

// runbookGuardDial returns the guardd client for `runbook run`. It is a
// variable so tests can inject a fake that never touches a socket; production
// dials for real via connectGuard.
var runbookGuardDial = func(ctx context.Context, socket string) (runbookGuard, error) {
	return connectGuard(ctx, socket)
}

// newRunbookCmd builds the runbook subcommand.
func newRunbookCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "runbook",
		Short: "Inspect and run runbooks",
	}

	// runCmd is the "run" subcommand with optional --target flag.
	var targetFlag string
	runCmd := &cobra.Command{
		Use:   "run DEVICE_ID RUNBOOK",
		Short: "Run a runbook against a device (fail-closed)",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			return runRunbook(cfg, args[0], args[1], targetFlag)
		},
	}
	runCmd.Flags().StringVarP(&targetFlag, "target", "t", "", "Optional target parameter (mount point, service name, or log path) to override runbook default")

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
		runCmd,
	)
	return cmd
}

// runRunbook authorizes the runbook as a whole against guardd (using the
// canonical "runbook:<name>" action), then executes via SSH or dry-run. Authorization is per-runbook, not per-step: the policy engine
// grades the runbook, not its individual steps. Fail-closed: if guardd is
// unreachable, the runbook is denied.
//
// Exit codes:
//
//	0 = ALLOW (runbook executed)
//	3 = NEEDS_APPROVAL (runbook requires approval, not executed)
//	4 = DENY (runbook denied)
func runRunbook(cfg *Config, deviceID, rbName string, target ...string) error {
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
	guard, err := runbookGuardDial(ctx, cfg.SocketPath)
	if err != nil {
		return err
	}
	defer func() { _ = guard.Close() }()

	actor := &guardv2.Actor{Id: "cli-operator", Name: "CLI Operator"}

	// Authorize the runbook as a whole. The action name is the canonical
	// "runbook:<name>" form that the policy engine grades. guardd maps the
	// device id to its tier internally.
	runbookAction := "runbook:" + rb.Name
	dec, err := guard.Decide(ctx, &guardv2.DecideRequest{
		Actor:    actor,
		Action:   &guardv2.Action{Name: runbookAction, ParamSummary: summarizeParams(nil)},
		DeviceId: deviceID,
	})
	if err != nil {
		return fmt.Errorf("runbook %q: guardd unreachable; runbook denied (fail-closed): %w", rb.Name, err)
	}
	verdict := dec.GetDecision().GetVerdict()
	if verdict != guardv2.Decision_VERDICT_ALLOW {
		fmt.Printf("runbook %q on %s (tier=%s): %s (%s)\n", rb.Name, device.ID, device.Tier, verdict, dec.GetDecision().GetReason())
		// For NEEDS_APPROVAL, surface the approval id and request hash so an
		// operator can compute a credential with `farwarden approval sign`.
		if verdict == guardv2.Decision_VERDICT_NEEDS_APPROVAL {
			fmt.Printf("approval_id=%s request_hash=%s\n", dec.GetDecision().GetApprovalId(), dec.GetDecision().GetRequestHash())
		}
		// Report the verdict as an ExitError so main() can exit with the
		// right code. Never os.Exit here: that would kill the test binary.
		return exitCodeForVerdict(verdict)
	}

	fmt.Printf("runbook %q on %s (tier=%s): ALLOWED\n", rb.Name, device.ID, device.Tier)
	if device.SSHPublicKey != "" && executors.SSHRunbook(rb.Name) {
		runner := executors.NewSSHRunner(executors.SSHOptions{})
		res, err := runner.ExecuteSSHRunbook(ctx, guard, rb, device, target...)
		if err != nil {
			return err
		}
		fmt.Printf("%s\n", res.Details["output"])
		if !res.OK {
			return fmt.Errorf("ssh: %s", res.Summary)
		}
		return nil
	}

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

// exitCodeForVerdict maps a guardd verdict to the process exit code used by
// `farwarden runbook run`. Any verdict other than ALLOW is a failure from
// the operator's point of view, so unknown verdicts fall back to DENY (4)
// rather than silently reporting success.
func exitCodeForVerdict(verdict guardv2.Decision_Verdict) *ExitError {
	switch verdict {
	case guardv2.Decision_VERDICT_ALLOW:
		return nil // ALLOW is not an error: exit 0
	case guardv2.Decision_VERDICT_NEEDS_APPROVAL:
		return &ExitError{Code: 3, Msg: verdict.String()}
	case guardv2.Decision_VERDICT_DENY:
		return &ExitError{Code: 4, Msg: verdict.String()}
	default:
		return &ExitError{Code: 4, Msg: verdict.String()}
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
