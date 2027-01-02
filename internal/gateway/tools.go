package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
	"github.com/wxm0394/Farwarden/internal/executors"
	"github.com/wxm0394/Farwarden/internal/runbooks"
)

// inventoryListTool lists all devices in the inventory.
func inventoryListTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        "inventory_list",
		Description: "List all devices in the Farwarden inventory.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}
}

// handleInventoryList implements inventory_list.
func (g *Gateway) handleInventoryList(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var b strings.Builder
	for i := range g.inv.Devices {
		d := &g.inv.Devices[i]
		fmt.Fprintf(&b, "- %s (%s) tier=%s addr=%s\n", d.ID, d.Name, d.Tier, d.Address)
	}
	if b.Len() == 0 {
		return toolResult("(no devices)"), nil
	}
	return toolResult(b.String()), nil
}

// inventoryGetTool returns a single device by ID.
func inventoryGetTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        "inventory_get",
		Description: "Get a single device from the Farwarden inventory by ID.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"id"},
			"properties": map[string]any{
				"id": map[string]any{"type": "string", "description": "Device ID"},
			},
		},
	}
}

// handleInventoryGet implements inventory_get.
func (g *Gateway) handleInventoryGet(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args, err := argsMap(req)
	if err != nil {
		return toolError(err.Error()), nil
	}
	id, err := argString(args, "id")
	if err != nil {
		return toolError(err.Error()), nil
	}
	d := g.inv.ByID(id)
	if d == nil {
		return toolError(fmt.Sprintf("device %q not found", id)), nil
	}
	out, _ := json.MarshalIndent(d, "", "  ")
	return toolResult(string(out)), nil
}

// runbookListTool lists all available runbooks.
func runbookListTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        "runbook_list",
		Description: "List all available runbooks and their risk levels.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}
}

// handleRunbookList implements runbook_list.
func (g *Gateway) handleRunbookList(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var b strings.Builder
	for _, rb := range g.runbooks {
		fmt.Fprintf(&b, "- %s [%s] %s\n", rb.Name, rb.Risk, rb.Description)
	}
	if b.Len() == 0 {
		return toolResult("(no runbooks)"), nil
	}
	return toolResult(b.String()), nil
}

// runbookGetTool returns a single runbook by name.
func runbookGetTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        "runbook_get",
		Description: "Get a single runbook and its steps by name.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"name"},
			"properties": map[string]any{
				"name": map[string]any{"type": "string", "description": "Runbook name"},
			},
		},
	}
}

// handleRunbookGet implements runbook_get.
func (g *Gateway) handleRunbookGet(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args, err := argsMap(req)
	if err != nil {
		return toolError(err.Error()), nil
	}
	name, err := argString(args, "name")
	if err != nil {
		return toolError(err.Error()), nil
	}
	rb := runbooks.Find(g.runbooks, name)
	if rb == nil {
		return toolError(fmt.Sprintf("runbook %q not found", name)), nil
	}
	out, _ := json.MarshalIndent(rb, "", "  ")
	return toolResult(string(out)), nil
}

// runbookRunTool runs a runbook against a device.
func runbookRunTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        "runbook_run",
		Description: "Run a runbook against a device. The runbook is authorized as a whole by guardd, then executed over SSH for supported runbooks on keyed devices, or in dry-run mode. Optional 'target' parameter overrides the runbook's default parameter (e.g., service name for service_status, path for disk_usage/tail_logs) and is validated against the device's whitelist.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"device_id", "runbook"},
			"properties": map[string]any{
				"device_id": map[string]any{"type": "string", "description": "Device ID"},
				"runbook":   map[string]any{"type": "string", "description": "Runbook name"},
				"target":    map[string]any{"type": "string", "description": "Optional target parameter (service name, mount point, or log path) to override the runbook's default. Validated against the device's whitelist."},
			},
		},
	}
}

// handleRunbookRun implements runbook_run. It authorizes the runbook as a
// whole against guardd (using the canonical "runbook:<name>" action), then
// executes via SSH or the dry-run executor. Authorization is per-runbook,
// not per-step: the policy engine grades the runbook, not its individual
// steps. Fail-closed: if guardd is unreachable, the runbook is denied.
func (g *Gateway) handleRunbookRun(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args, err := argsMap(req)
	if err != nil {
		return toolError(err.Error()), nil
	}
	deviceID, err := argString(args, "device_id")
	if err != nil {
		return toolError(err.Error()), nil
	}
	rbName, err := argString(args, "runbook")
	if err != nil {
		return toolError(err.Error()), nil
	}
	// Optional target parameter (service name, mount point, or log path)
	target, _ := argString(args, "target")

	device := g.inv.ByID(deviceID)
	if device == nil {
		return toolError(fmt.Sprintf("device %q not found", deviceID)), nil
	}
	rb := runbooks.Find(g.runbooks, rbName)
	if rb == nil {
		return toolError(fmt.Sprintf("runbook %q not found", rbName)), nil
	}

	actor := &guardv2.Actor{Id: "mcp-agent", Name: "MCP Agent"}

	// Authorize the runbook as a whole. The action name is the canonical
	// "runbook:<name>" form that the policy engine grades. guardd maps the
	// device id to its tier internally.
	runbookAction := "runbook:" + rb.Name
	dec, err := g.guard.Decide(ctx, &guardv2.DecideRequest{
		Actor:    actor,
		Action:   &guardv2.Action{Name: runbookAction, ParamSummary: summarizeParams(nil)},
		DeviceId: deviceID,
	})
	if err != nil {
		//nolint:nilerr // toolError returns a protocol error result, not a Go error
		return toolError(fmt.Sprintf("runbook %q: guardd unreachable; runbook denied (fail-closed)", rb.Name)), nil
	}
	verdict := dec.GetDecision().GetVerdict()
	if verdict != guardv2.Decision_VERDICT_ALLOW {
		return toolResult(fmt.Sprintf("runbook %q on %s (tier=%s): %s (%s)\n", rb.Name, device.ID, device.Tier, verdict, dec.GetDecision().GetReason())), nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "runbook %q on %s (tier=%s): ALLOWED\n", rb.Name, device.ID, device.Tier)

	if device.SSHPublicKey != "" && executors.SSHRunbook(rb.Name) {
		if g.sshRunner == nil {
			return toolError("SSH runner is not configured"), nil
		}
		res, err := g.sshRunner.ExecuteSSHRunbook(ctx, g.guard, rb, device, target)
		if err != nil {
			return toolError(err.Error()), nil
		}
		if !res.OK {
			return toolError(res.Summary + "\n" + res.Details["output"]), nil
		}
		b.WriteString(res.Details["output"])
		return toolResult(b.String()), nil
	}
	for i, step := range rb.Steps {
		// Dry-run execution path.
		ex := g.exec.Lookup(step.Action)
		if ex == nil {
			fmt.Fprintf(&b, "step %d (%s): no executor registered\n", i, step.Action)
			continue
		}
		res, err := ex.Execute(ctx, step.Params)
		if err != nil {
			fmt.Fprintf(&b, "step %d (%s): error: %v\n", i, step.Action, err)
			continue
		}
		fmt.Fprintf(&b, "step %d (%s): %s\n", i, step.Action, res.Summary)
	}
	return toolResult(b.String()), nil
}

// auditVerifyTool verifies the guardd audit chain.
func auditVerifyTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        "audit_verify",
		Description: "Verify the integrity of the guardd audit hash chain.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}
}

// handleAuditVerify implements audit_verify.
func (g *Gateway) handleAuditVerify(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// The gateway's GuardClient interface does not expose VerifyChain; this is
	// a scaffold placeholder that reports the chain is not verifiable through
	// the gateway. A full implementation would call guardd's VerifyChain RPC.
	return toolResult("audit chain verification is not exposed through the gateway in this scaffold; use the guardd CLI directly"), nil
}

// killswitchGetTool reads the killswitch state.
func killswitchGetTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        "killswitch_get",
		Description: "Read the current guardd killswitch state.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}
}

// handleKillswitchGet implements killswitch_get.
func (g *Gateway) handleKillswitchGet(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ks, err := g.guard.GetKillswitch(ctx, &guardv2.GetKillswitchRequest{})
	if err != nil {
		return toolError(fmt.Sprintf("guardd unreachable: %v", err)), nil
	}
	return toolResult(fmt.Sprintf("killswitch enabled=%t changed_at=%d", ks.GetEnabled(), ks.GetChangedAt())), nil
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
	// Sort for determinism.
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
