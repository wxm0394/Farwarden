package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
)

// fakeGuard is an injectable guardd stand-in for exit-code tests. It returns
// the canned decision without touching a socket.
type fakeGuard struct {
	decision *guardv2.Decision
}

func (f *fakeGuard) Decide(_ context.Context, _ *guardv2.DecideRequest) (*guardv2.DecideResponse, error) {
	return &guardv2.DecideResponse{Decision: f.decision}, nil
}
func (f *fakeGuard) IssueCredential(context.Context, *guardv2.IssueCredentialRequest) (*guardv2.IssueCredentialResponse, error) {
	return nil, errors.New("unexpected SSH credential request")
}
func (f *fakeGuard) ReportExecution(context.Context, *guardv2.ReportExecutionRequest) (*guardv2.ReportExecutionResponse, error) {
	return &guardv2.ReportExecutionResponse{}, nil
}
func (f *fakeGuard) Close() error { return nil }

// setupExitCodeTest wires a temp inventory + runbooks dir and injects the fake
// guard client, then returns the config and the runbook name to run.
func setupExitCodeTest(t *testing.T, decision *guardv2.Decision) (*Config, string) {
	t.Helper()
	dir := t.TempDir()
	inv := writeInventory(t, dir)
	rbDir := filepath.Join(dir, "runbooks")
	if err := os.MkdirAll(rbDir, 0o700); err != nil {
		t.Fatalf("mkdir runbooks: %v", err)
	}
	writeRunbook(t, rbDir, "disk_usage", "read_only")

	orig := runbookGuardDial
	runbookGuardDial = func(_ context.Context, _ string) (runbookGuard, error) {
		return &fakeGuard{decision: decision}, nil
	}
	t.Cleanup(func() { runbookGuardDial = orig })

	return &Config{
		SocketPath:    "/nonexistent/guardd.sock",
		InventoryPath: inv,
		RunbooksDir:   rbDir,
	}, "disk_usage"
}

// TestRunRunbookExitCodes verifies the exit codes that `farwarden runbook run`
// reports for each verdict. runRunbook must return an *ExitError carrying the
// code; main() is what actually exits.
func TestRunRunbookExitCodes(t *testing.T) {
	cases := []struct {
		name    string
		verdict guardv2.Decision_Verdict
		reason  string
		want    int
	}{
		{"ALLOW", guardv2.Decision_VERDICT_ALLOW, "allowed", 0},
		{"NEEDS_APPROVAL", guardv2.Decision_VERDICT_NEEDS_APPROVAL, "needs approval", 3},
		{"DENY", guardv2.Decision_VERDICT_DENY, "forbidden", 4},
		{"UNSPECIFIED unknown verdict", guardv2.Decision_VERDICT_UNSPECIFIED, "unknown", 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, rbName := setupExitCodeTest(t, &guardv2.Decision{
				Verdict: tc.verdict,
				Reason:  tc.reason,
			})
			err := runRunbook(cfg, "dev-1", rbName)
			if tc.want == 0 {
				if err != nil {
					t.Fatalf("ALLOW must return nil, got %v", err)
				}
				return
			}
			var ee *ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("verdict %s must return *ExitError, got %T: %v", tc.verdict, err, err)
			}
			if ee.Code != tc.want {
				t.Fatalf("verdict %s: exit code = %d, want %d (msg %q)", tc.verdict, ee.Code, tc.want, ee.Msg)
			}
			if ee.Msg != tc.verdict.String() {
				t.Fatalf("verdict %s: ExitError.Msg = %q, want %q", tc.verdict, ee.Msg, tc.verdict.String())
			}
		})
	}
}

// TestExitErrorMessage verifies the error text is preserved for operators.
func TestExitErrorMessage(t *testing.T) {
	ee := &ExitError{Code: 3, Msg: "NEEDS_APPROVAL"}
	if !errors.Is(ee, ee) {
		t.Fatal("ExitError must satisfy errors.Is")
	}
	if ee.Error() != "NEEDS_APPROVAL" {
		t.Fatalf("Error() = %q, want NEEDS_APPROVAL", ee.Error())
	}
}

// TestMainExitCodeMapping is the main() half of the contract: an ExitError
// yields its code, any other error yields 1.
func TestMainExitCodeMapping(t *testing.T) {
	if code := ExitCode(&ExitError{Code: 3, Msg: "NEEDS_APPROVAL"}); code != 3 {
		t.Fatalf("ExitError{Code:3} mapped to %d, want 3", code)
	}
	if code := ExitCode(&ExitError{Code: 4, Msg: "DENY"}); code != 4 {
		t.Fatalf("ExitError{Code:4} mapped to %d, want 4", code)
	}
	if code := ExitCode(errors.New("boom")); code != 1 {
		t.Fatalf("generic error mapped to %d, want 1", code)
	}
	if code := ExitCode(nil); code != 0 {
		t.Fatalf("nil error mapped to %d, want 0", code)
	}
}
