// Package guardclient is the Go control-plane client for the Rust trusted core
// (farwarden-guardd). It wraps the generated gRPC stubs and enforces the
// fail-closed invariant: if guardd is unreachable, every call returns an error
// and the caller must deny the action.
//
// guardd is the sole authority for policy decisions, approval verification,
// credential issuance, killswitch state, and audit-chain writes. This client
// never declares an approval itself; it only forwards credentials verbatim.
//
// v2 contract: the gateway socket (GuardService) exposes Decide,
// RequestApproval, Approve, ReportExecution, VerifyChain, IssueCredential and
// GetKillswitch. SetKillswitch lives on a separate AdminService served on a
// second, admin-only socket; it is reached through a dedicated admin client.
package guardclient

import (
	"context"
	"fmt"
	"net"
	"time"

	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Client is a fail-closed gRPC client for the guardd gateway service.
type Client struct {
	conn   *grpc.ClientConn
	guard  guardv2.GuardServiceClient
	socket string
}

// AdminClient is a fail-closed gRPC client for the guardd admin service. It is
// served on a second, admin-only socket restricted to a single admin uid.
type AdminClient struct {
	conn   *grpc.ClientConn
	admin  guardv2.AdminServiceClient
	socket string
}

// Options configures a guardd client.
type Options struct {
	// Socket is the path to the guardd Unix domain socket.
	Socket string
	// DialTimeout bounds how long a single dial attempt may take.
	DialTimeout time.Duration
}

// New dials the guardd gateway Unix domain socket and returns a fail-closed
// client.
func New(_ context.Context, opts Options) (*Client, error) {
	if opts.Socket == "" {
		return nil, fmt.Errorf("guardclient: socket path is required")
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 5 * time.Second
	}

	conn, err := grpc.NewClient(
		"unix://"+opts.Socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			d.Timeout = opts.DialTimeout
			return d.DialContext(ctx, "unix", opts.Socket)
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("guardclient: dial %s: %w", opts.Socket, err)
	}

	return &Client{
		conn:   conn,
		guard:  guardv2.NewGuardServiceClient(conn),
		socket: opts.Socket,
	}, nil
}

// NewAdmin dials the guardd admin Unix domain socket and returns a fail-closed
// admin client. SetKillswitch is only reachable through this client.
func NewAdmin(_ context.Context, opts Options) (*AdminClient, error) {
	if opts.Socket == "" {
		return nil, fmt.Errorf("guardclient: admin socket path is required")
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 5 * time.Second
	}

	conn, err := grpc.NewClient(
		"unix://"+opts.Socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			d.Timeout = opts.DialTimeout
			return d.DialContext(ctx, "unix", opts.Socket)
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("guardclient: dial admin %s: %w", opts.Socket, err)
	}

	return &AdminClient{
		conn:   conn,
		admin:  guardv2.NewAdminServiceClient(conn),
		socket: opts.Socket,
	}, nil
}

// Close releases the underlying connection.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Close releases the underlying admin connection.
func (c *AdminClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Socket returns the configured socket path.
func (c *Client) Socket() string {
	if c == nil {
		return ""
	}
	return c.socket
}

// Socket returns the configured admin socket path.
func (c *AdminClient) Socket() string {
	if c == nil {
		return ""
	}
	return c.socket
}

// Decide evaluates an action against guardd policy. On any transport error the
// caller MUST treat the result as denied (fail-closed).
func (c *Client) Decide(ctx context.Context, req *guardv2.DecideRequest) (*guardv2.DecideResponse, error) {
	return c.guard.Decide(ctx, req)
}

// RequestApproval opens an approval flow for an action that needs approval.
func (c *Client) RequestApproval(ctx context.Context, req *guardv2.RequestApprovalRequest) (*guardv2.RequestApprovalResponse, error) {
	return c.guard.RequestApproval(ctx, req)
}

// Approve forwards an approval credential verbatim to guardd. guardd is the
// only verifier; this client never declares an approval itself.
func (c *Client) Approve(ctx context.Context, req *guardv2.ApproveRequest) (*guardv2.ApproveResponse, error) {
	return c.guard.Approve(ctx, req)
}

// ReportExecution reports an execution phase for a guardd-issued credential.
// Only credential ids guardd actually issued are accepted; guardd decides the
// event type and source.
func (c *Client) ReportExecution(ctx context.Context, req *guardv2.ReportExecutionRequest) (*guardv2.ReportExecutionResponse, error) {
	return c.guard.ReportExecution(ctx, req)
}

// VerifyChain checks the integrity of the entire audit hash chain.
func (c *Client) VerifyChain(ctx context.Context, req *guardv2.VerifyChainRequest) (*guardv2.VerifyChainResponse, error) {
	return c.guard.VerifyChain(ctx, req)
}

// IssueCredential requests a short-lived, scoped credential for an approved action.
func (c *Client) IssueCredential(ctx context.Context, req *guardv2.IssueCredentialRequest) (*guardv2.IssueCredentialResponse, error) {
	return c.guard.IssueCredential(ctx, req)
}

// GetKillswitch reads the current killswitch state from the gateway socket.
func (c *Client) GetKillswitch(ctx context.Context, req *guardv2.GetKillswitchRequest) (*guardv2.GetKillswitchResponse, error) {
	return c.guard.GetKillswitch(ctx, req)
}

// SetKillswitch sets the killswitch state via the admin socket. This is the
// only path that can change the killswitch; the gateway socket cannot.
func (c *AdminClient) SetKillswitch(ctx context.Context, req *guardv2.SetKillswitchRequest) (*guardv2.SetKillswitchResponse, error) {
	return c.admin.SetKillswitch(ctx, req)
}
