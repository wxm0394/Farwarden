package approval

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	guardv1 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v1"
)

type stubGuard struct {
	reqResp *guardv1.RequestApprovalResponse
	reqErr  error
	appResp *guardv1.ApproveResponse
	appErr  error
	called  atomic.Bool
	nextID  atomic.Int64
}

func (g *stubGuard) RequestApproval(_ context.Context, _ *guardv1.RequestApprovalRequest) (*guardv1.RequestApprovalResponse, error) {
	if g.reqErr != nil {
		return nil, g.reqErr
	}
	if g.reqResp == nil || g.reqResp.Decision == nil {
		return g.reqResp, nil
	}
	id := g.reqResp.Decision.ApprovalId
	if id == "" {
		id = fmt.Sprintf("ap-%d", g.nextID.Add(1))
	}
	return &guardv1.RequestApprovalResponse{
		Decision: &guardv1.Decision{
			Verdict:       g.reqResp.Decision.Verdict,
			Reason:        g.reqResp.Decision.Reason,
			ApprovalId:    id,
			RequestHash:   g.reqResp.Decision.RequestHash,
			EffectiveRisk: g.reqResp.Decision.EffectiveRisk,
		},
	}, nil
}

func (g *stubGuard) Approve(_ context.Context, _ *guardv1.ApproveRequest) (*guardv1.ApproveResponse, error) {
	g.called.Store(true)
	if g.appErr != nil {
		return nil, g.appErr
	}
	return g.appResp, nil
}

type stubChannel struct {
	name string
	cred []byte
	err  error
}

func (c *stubChannel) Name() string { return c.name }
func (c *stubChannel) Deliver(_ context.Context, req *Request) (string, error) {
	return "ref-" + req.ApprovalID, nil
}
func (c *stubChannel) Wait(_ context.Context, _ string) ([]byte, error) {
	if c.err != nil {
		return nil, c.err
	}
	return c.cred, nil
}

func TestWaitReturnsActualGuarddRejection(t *testing.T) {
	g := &stubGuard{
		reqResp: &guardv1.RequestApprovalResponse{
			Decision: &guardv1.Decision{
				Verdict:     guardv1.Decision_VERDICT_NEEDS_APPROVAL,
				ApprovalId:  "ap-1",
				RequestHash: "hash-1",
			},
		},
		appResp: &guardv1.ApproveResponse{
			Approved: false,
			Reason:   "signature verification failed",
		},
	}
	m := NewManager(g)
	if err := m.RegisterChannel(&stubChannel{name: "slack", cred: []byte("forged")}); err != nil {
		t.Fatalf("RegisterChannel: %v", err)
	}

	flow, err := m.Open(
		context.Background(),
		"slack",
		&guardv1.Actor{Id: "agent", Name: "Agent"},
		&guardv1.Action{Name: "runbook:deploy_release"},
		guardv1.DeviceTier_DEVICE_TIER_0,
		"deploy",
	)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	resp, err := m.Wait(context.Background(), flow)
	if err != nil {
		t.Fatalf("Wait returned unexpected error: %v", err)
	}
	if resp.GetApproved() {
		t.Fatal("Wait returned Approved=true when guardd returned Approved=false")
	}
	if resp.GetReason() != "signature verification failed" {
		t.Fatalf("Reason = %q, want signature verification failed", resp.GetReason())
	}
}

func TestWaitReturnsGuarddApproval(t *testing.T) {
	g := &stubGuard{
		reqResp: &guardv1.RequestApprovalResponse{
			Decision: &guardv1.Decision{
				Verdict:     guardv1.Decision_VERDICT_NEEDS_APPROVAL,
				ApprovalId:  "ap-2",
				RequestHash: "hash-2",
			},
		},
		appResp: &guardv1.ApproveResponse{
			Approved: true,
			Reason:   "approved",
		},
	}
	m := NewManager(g)
	if err := m.RegisterChannel(&stubChannel{name: "slack", cred: []byte("valid-mac")}); err != nil {
		t.Fatalf("RegisterChannel: %v", err)
	}

	flow, err := m.Open(
		context.Background(),
		"slack",
		&guardv1.Actor{Id: "agent", Name: "Agent"},
		&guardv1.Action{Name: "runbook:deploy_release"},
		guardv1.DeviceTier_DEVICE_TIER_0,
		"deploy",
	)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	resp, err := m.Wait(context.Background(), flow)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if !resp.GetApproved() {
		t.Fatal("expected Approved=true")
	}
}

func TestWaitFailsClosedOnGuarddErrorAndChannelError(t *testing.T) {
	t.Run("guardd Approve RPC error", func(t *testing.T) {
		g := &stubGuard{
			reqResp: &guardv1.RequestApprovalResponse{
				Decision: &guardv1.Decision{
					Verdict:     guardv1.Decision_VERDICT_NEEDS_APPROVAL,
					ApprovalId:  "ap-3",
					RequestHash: "hash-3",
				},
			},
			appErr: errors.New("guardd unreachable"),
		}
		m := NewManager(g)
		_ = m.RegisterChannel(&stubChannel{name: "slack", cred: []byte("mac")})
		flow, err := m.Open(context.Background(), "slack", nil, nil, guardv1.DeviceTier_DEVICE_TIER_0, "")
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if _, err := m.Wait(context.Background(), flow); err == nil {
			t.Fatal("expected Wait to fail when guardd Approve errors")
		}
	})

	t.Run("channel Wait error does not call guardd Approve", func(t *testing.T) {
		g := &stubGuard{
			reqResp: &guardv1.RequestApprovalResponse{
				Decision: &guardv1.Decision{
					Verdict:     guardv1.Decision_VERDICT_NEEDS_APPROVAL,
					ApprovalId:  "ap-4",
					RequestHash: "hash-4",
				},
			},
		}
		m := NewManager(g)
		_ = m.RegisterChannel(&stubChannel{name: "slack", err: errors.New("operator timed out")})
		flow, err := m.Open(context.Background(), "slack", nil, nil, guardv1.DeviceTier_DEVICE_TIER_0, "")
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if _, err := m.Wait(context.Background(), flow); err == nil {
			t.Fatal("expected Wait to fail when channel Wait errors")
		}
		if g.called.Load() {
			t.Fatal("guardd Approve must not be called when channel Wait fails")
		}
	})
}

func TestManagerConcurrentRegisterAndOpen(t *testing.T) {
	g := &stubGuard{
		reqResp: &guardv1.RequestApprovalResponse{
			Decision: &guardv1.Decision{
				Verdict:     guardv1.Decision_VERDICT_NEEDS_APPROVAL,
				ApprovalId:  "",
				RequestHash: "hash-race",
			},
		},
		appResp: &guardv1.ApproveResponse{Approved: true},
	}
	m := NewManager(g)
	_ = m.RegisterChannel(&stubChannel{name: "primary", cred: []byte("mac")})

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = m.RegisterChannel(&stubChannel{name: fmt.Sprintf("extra-%d", idx), cred: []byte("mac")})
			flow, err := m.Open(context.Background(), "primary", nil, nil, guardv1.DeviceTier_DEVICE_TIER_0, "")
			if err != nil {
				t.Errorf("Open: %v", err)
				return
			}
			resp, err := m.Wait(context.Background(), flow)
			if err != nil || !resp.GetApproved() {
				t.Errorf("Wait: resp=%v err=%v", resp, err)
			}
		}(i)
	}
	wg.Wait()
}
