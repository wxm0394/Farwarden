// Package gateway implements the Farwarden MCP gateway. The gateway is the
// only path between an MCP client (an LLM agent) and the Rust trusted core
// (guardd). It exposes read-only inspection tools and runbook execution tools.
//
// Security invariants enforced here:
//   - The gateway is a forwarder for approvals; it never declares an approval.
//   - Every action is evaluated by guardd before execution (fail-closed).
//   - Runbook steps are executed by dry-run executors; no shell is ever used.
//   - All tool arguments are treated as untrusted data and validated.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	guardv1 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v1"
	"github.com/wxm0394/Farwarden/internal/approval"
	"github.com/wxm0394/Farwarden/internal/executors"
	"github.com/wxm0394/Farwarden/internal/inventory"
	"github.com/wxm0394/Farwarden/internal/runbooks"
)

// Gateway is the MCP server that fronts the guardd trusted core.
type Gateway struct {
	server   *mcp.Server
	guard    GuardClient
	inv      *inventory.Inventory
	runbooks []*runbooks.Runbook
	exec     *executors.Registry
	approval *approval.Manager
	logger   *slog.Logger
}

// GuardClient is the subset of guardclient.Client used by the gateway.
type GuardClient interface {
	Decide(ctx context.Context, req *guardv1.DecideRequest) (*guardv1.DecideResponse, error)
	Append(ctx context.Context, req *guardv1.AppendRequest) (*guardv1.AppendResponse, error)
	GetKillswitch(ctx context.Context, req *guardv1.GetKillswitchRequest) (*guardv1.GetKillswitchResponse, error)
}

// Options configures the gateway.
type Options struct {
	Inventory *inventory.Inventory
	Runbooks  []*runbooks.Runbook
	Executors *executors.Registry
	Approval  *approval.Manager
	Logger    *slog.Logger
}

// New builds a gateway and registers all MCP tools.
func New(guard GuardClient, opts Options) (*Gateway, error) {
	if guard == nil {
		return nil, errors.New("gateway: nil guard client")
	}
	if opts.Inventory == nil {
		return nil, errors.New("gateway: nil inventory")
	}
	if opts.Executors == nil {
		return nil, errors.New("gateway: nil executors")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	g := &Gateway{
		server:   mcp.NewServer(&mcp.Implementation{Name: "farwarden-gateway", Version: "0.1.0"}, nil),
		guard:    guard,
		inv:      opts.Inventory,
		runbooks: opts.Runbooks,
		exec:     opts.Executors,
		approval: opts.Approval,
		logger:   opts.Logger,
	}

	if err := g.registerTools(); err != nil {
		return nil, err
	}
	return g, nil
}

// Server returns the underlying MCP server.
func (g *Gateway) Server() *mcp.Server {
	if g == nil {
		return nil
	}
	return g.server
}

// registerTools registers all MCP tools exposed by the gateway.
func (g *Gateway) registerTools() error {
	tools := []struct {
		tool *mcp.Tool
		hdl  mcp.ToolHandler
	}{
		{inventoryListTool(), g.handleInventoryList},
		{inventoryGetTool(), g.handleInventoryGet},
		{runbookListTool(), g.handleRunbookList},
		{runbookGetTool(), g.handleRunbookGet},
		{runbookRunTool(), g.handleRunbookRun},
		{auditVerifyTool(), g.handleAuditVerify},
		{killswitchGetTool(), g.handleKillswitchGet},
	}
	for _, t := range tools {
		g.server.AddTool(t.tool, t.hdl)
	}
	return nil
}

// toolResult builds a successful text result.
func toolResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
}

// toolError builds an error result (not a protocol error).
func toolError(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
		IsError: true,
	}
}

// argString extracts a string argument from the raw arguments map.
func argString(args map[string]any, key string) (string, error) {
	v, ok := args[key]
	if !ok {
		return "", fmt.Errorf("missing required argument %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("argument %q must be a string", key)
	}
	if strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("argument %q must be non-empty", key)
	}
	return s, nil
}

// argsMap converts the raw arguments into a map[string]any.
func argsMap(req *mcp.CallToolRequest) (map[string]any, error) {
	if req == nil || req.Params == nil {
		return nil, errors.New("gateway: nil request")
	}
	raw := req.Params.Arguments
	if raw == nil {
		return map[string]any{}, nil
	}
	// Arguments is any; marshal/unmarshal to normalize into a map.
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("gateway: marshal arguments: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("gateway: parse arguments: %w", err)
	}
	return m, nil
}

// audit appends an audit record to guardd. Failures are logged but do not
// block the action (the decision itself is authoritative).
func (g *Gateway) audit(ctx context.Context, eventType, payload string) {
	if _, err := g.guard.Append(ctx, &guardv1.AppendRequest{
		EventType: eventType,
		Payload:   payload,
	}); err != nil {
		g.logger.Warn("audit append failed", "event", eventType, "err", err)
	}
}
