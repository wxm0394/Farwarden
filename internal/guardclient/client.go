// Package guardclient is the Go control-plane client for the Rust trusted core
// (farwarden-guardd). It wraps the generated gRPC stubs and enforces the
// fail-closed invariant: if guardd is unreachable, every call returns an error
// and the caller must deny the action.
//
// guardd is the sole authority for policy decisions, approval verification,
// credential issuance, killswitch state, and audit-chain writes. This client
// never declares an approval itself; it only forwards credentials verbatim.
package guardclient

import (
	"context"
	"fmt"
	"net"
	"time"

	guardv1 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Client is a fail-closed gRPC client for the guardd service.
type Client struct {
	conn   *grpc.ClientConn
	guard  guardv1.GuardServiceClient
	socket string
}

// Options configures a guardd client.
type Options struct {
	// Socket is the path to the guardd Unix domain socket.
	Socket string
	// DialTimeout bounds how long a single dial attempt may take.
	DialTimeout time.Duration
}

// New dials the guardd Unix domain socket and returns a fail-closed client.
func New(ctx context.Context, opts Options) (*Client, error) {
	if opts.Socket == "" {
		return nil, fmt.Errorf("guardclient: socket path is required")
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 5 * time.Second
	}

	dialCtx, cancel := context.WithTimeout(ctx, opts.DialTimeout)
	defer cancel()

	conn, err := grpc.DialContext(
		dialCtx,
		"unix://"+opts.Socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", opts.Socket)
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("guardclient: dial %s: %w", opts.Socket, err)
	}

	return &Client{
		conn:   conn,
		guard:  guardv1.NewGuardServiceClient(conn),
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

// Socket returns the configured socket path.
func (c *Client) Socket() string {
	if c == nil {
		return ""
	}
	return c.socket
}

// Decide evaluates an action against guardd policy. On any transport error the
// caller MUST treat the result as denied (fail-closed).
func (c *Client) Decide(ctx context.Context, req *guardv1.DecideRequest) (*guardv1.DecideResponse, error) {
	return c.guard.Decide(ctx, req)
}

// RequestApproval opens an approval flow for an action that needs approval.
func (c *Client) RequestApproval(ctx context.Context, req *guardv1.RequestApprovalRequest) (*guardv1.RequestApprovalResponse, error) {
	return c.guard.RequestApproval(ctx, req)
}

// Approve forwards an approval credential verbatim to guardd. guardd is the
// only verifier; this client never declares an approval itself.
func (c *Client) Approve(ctx context.Context, req *guardv1.ApproveRequest) (*guardv1.ApproveResponse, error) {
	return c.guard.Approve(ctx, req)
}

// Append writes an audit record to the guardd hash chain.
func (c *Client) Append(ctx context.Context, req *guardv1.AppendRequest) (*guardv1.AppendResponse, error) {
	return c.guard.Append(ctx, req)
}

// VerifyChain checks the integrity of the entire audit hash chain.
func (c *Client) VerifyChain(ctx context.Context, req *guardv1.VerifyChainRequest) (*guardv1.VerifyChainResponse, error) {
	return c.guard.VerifyChain(ctx, req)
}

// IssueCredential requests a short-lived, scoped credential for an approved action.
func (c *Client) IssueCredential(ctx context.Context, req *guardv1.IssueCredentialRequest) (*guardv1.IssueCredentialResponse, error) {
	return c.guard.IssueCredential(ctx, req)
}

// GetKillswitch reads the current killswitch state.
func (c *Client) GetKillswitch(ctx context.Context, req *guardv1.GetKillswitchRequest) (*guardv1.GetKillswitchResponse, error) {
	return c.guard.GetKillswitch(ctx, req)
}

// SetKillswitch sets the killswitch state.
func (c *Client) SetKillswitch(ctx context.Context, req *guardv1.SetKillswitchRequest) (*guardv1.SetKillswitchResponse, error) {
	return c.guard.SetKillswitch(ctx, req)
}
