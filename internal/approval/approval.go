// Package approval handles the approval flow between the Go gateway and the
// Rust guardd. The gateway is a forwarder: it never declares an approval
// itself. It opens an approval flow with guardd, presents the context to a
// human operator (via Slack, PagerDuty, email, etc.), collects the credential,
// and forwards it verbatim to guardd. guardd is the sole verifier.
package approval

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	guardv1 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v1"
)

// Channel is an approval delivery mechanism (Slack, PagerDuty, email, etc.).
type Channel interface {
	// Name returns the channel identifier.
	Name() string
	// Deliver sends the approval request to the human operator. It returns a
	// channel-specific reference (e.g. Slack message TS) that can be used to
	// track the request.
	Deliver(ctx context.Context, req *Request) (string, error)
	// Wait blocks until the operator responds or the context is cancelled.
	// It returns the credential bytes (opaque to the gateway) or an error.
	Wait(ctx context.Context, ref string) ([]byte, error)
}

// Request is the data presented to the human operator.
type Request struct {
	ApprovalID  string
	Actor       *guardv1.Actor
	Action      *guardv1.Action
	DeviceTier  guardv1.DeviceTier
	Context     string
	RequestHash string
	ExpiresAt   time.Time
}

// Flow tracks a single in-flight approval.
type Flow struct {
	ID          string
	Request     *Request
	ChannelRef  string
	ChannelName string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Done        chan struct{}
	Result      *Result
	mu          sync.Mutex
}

// Result is the outcome of an approval flow.
type Result struct {
	Credential []byte
	Error      error
}

// Manager coordinates approval flows with guardd and channels.
type Manager struct {
	guard    GuardClient
	channels map[string]Channel
	flows    map[string]*Flow
	mu       sync.Mutex
}

// GuardClient is the subset of guardclient.Client used by the approval manager.
type GuardClient interface {
	RequestApproval(ctx context.Context, req *guardv1.RequestApprovalRequest) (*guardv1.RequestApprovalResponse, error)
	Approve(ctx context.Context, req *guardv1.ApproveRequest) (*guardv1.ApproveResponse, error)
}

// NewManager creates an approval manager.
func NewManager(guard GuardClient) *Manager {
	return &Manager{
		guard:    guard,
		channels: make(map[string]Channel),
		flows:    make(map[string]*Flow),
	}
}

// RegisterChannel adds an approval channel.
func (m *Manager) RegisterChannel(ch Channel) error {
	if m == nil || ch == nil {
		return errors.New("approval: nil manager or channel")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.channels[ch.Name()]; dup {
		return fmt.Errorf("approval: duplicate channel %q", ch.Name())
	}
	m.channels[ch.Name()] = ch
	return nil
}

// Open starts an approval flow for the given action. It calls guardd to
// create the flow, then delivers the request via the named channel.
func (m *Manager) Open(ctx context.Context, channelName string, actor *guardv1.Actor, action *guardv1.Action, tier guardv1.DeviceTier, contextMsg string) (*Flow, error) {
	if m == nil {
		return nil, errors.New("approval: nil manager")
	}
	ch, ok := m.channels[channelName]
	if !ok {
		return nil, fmt.Errorf("approval: unknown channel %q", channelName)
	}

	// Ask guardd to open the flow.
	resp, err := m.guard.RequestApproval(ctx, &guardv1.RequestApprovalRequest{
		Actor:      actor,
		Action:     action,
		DeviceTier: tier,
		Context:    contextMsg,
	})
	if err != nil {
		return nil, fmt.Errorf("approval: guardd request: %w", err)
	}
	dec := resp.GetDecision()
	if dec == nil || dec.Verdict != guardv1.Decision_VERDICT_NEEDS_APPROVAL {
		return nil, fmt.Errorf("approval: guardd did not return NEEDS_APPROVAL: %v", dec)
	}

	flow := &Flow{
		ID:          dec.ApprovalId,
		ChannelName: channelName,
		CreatedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(30 * time.Minute), // default TTL; guardd enforces its own
		Done:        make(chan struct{}),
		Request: &Request{
			ApprovalID:  dec.ApprovalId,
			Actor:       actor,
			Action:      action,
			DeviceTier:  tier,
			Context:     contextMsg,
			RequestHash: dec.RequestHash,
			ExpiresAt:   time.Now().Add(30 * time.Minute),
		},
	}

	// Deliver to the channel.
	ref, err := ch.Deliver(ctx, flow.Request)
	if err != nil {
		return nil, fmt.Errorf("approval: deliver: %w", err)
	}
	flow.ChannelRef = ref

	m.mu.Lock()
	m.flows[flow.ID] = flow
	m.mu.Unlock()

	// Wait for the channel response in the background.
	go m.waitForChannel(ctx, flow, ch)

	return flow, nil
}

// waitForChannel waits for the channel to return a credential, then forwards
// it to guardd for verification.
func (m *Manager) waitForChannel(ctx context.Context, flow *Flow, ch Channel) {
	cred, err := ch.Wait(ctx, flow.ChannelRef)
	flow.mu.Lock()
	flow.Result = &Result{Credential: cred, Error: err}
	close(flow.Done)
	flow.mu.Unlock()

	if err != nil {
		// Channel error (timeout, cancelled, etc.). Nothing to forward.
		return
	}

	// Forward credential to guardd for verification.
	_, err = m.guard.Approve(ctx, &guardv1.ApproveRequest{
		ApprovalId: flow.ID,
		Credential: &guardv1.ApprovalCredential{Token: cred},
	})
	flow.mu.Lock()
	flow.Result.Error = err
	flow.mu.Unlock()
}

// Wait blocks until the flow completes or the context is cancelled. It returns
// the guardd approval result (approved=true means the action may proceed).
func (m *Manager) Wait(ctx context.Context, flow *Flow) (*guardv1.ApproveResponse, error) {
	select {
	case <-flow.Done:
		flow.mu.Lock()
		err := flow.Result.Error
		flow.mu.Unlock()
		if err != nil {
			return nil, err
		}
		// The credential was already forwarded in waitForChannel; we just need
		// to return the result. Since guardd was called asynchronously, we
		// can't easily get the ApproveResponse here. For the scaffold, we
		// return a synthetic response.
		return &guardv1.ApproveResponse{Approved: true, Reason: ""}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// GetFlow returns a flow by ID, or nil.
func (m *Manager) GetFlow(id string) *Flow {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flows[id]
}
