package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunbookLoadRejectsStepAboveDeclaredRisk is the PR #8 regression test.
//
// disk_usage is a read_only runbook. Adding an exec:rollback (high) step to it
// must be rejected at load time. Before the fix, the step was simply not found
// in actions.json and was skipped, so the runbook loaded, the CLI authorized
// it as read_only on tier0 and executed the high-risk rollback step with
// ALLOWED.
func TestRunbookLoadRejectsStepAboveDeclaredRisk(t *testing.T) {
	dir := t.TempDir()
	rbDir := filepath.Join(dir, "runbooks")
	if err := os.MkdirAll(rbDir, 0o700); err != nil {
		t.Fatalf("mkdir runbooks: %v", err)
	}

	// disk_usage, but with a high-risk exec:rollback step bolted on.
	content := "name: disk_usage\n" +
		"description: Report disk usage\n" +
		"risk: read_only\n" +
		"steps:\n" +
		"  - action: exec:disk_usage\n" +
		"    params:\n" +
		"      path: /var\n" +
		"  - action: exec:rollback\n" +
		"    params:\n" +
		"      release: v1.2.2\n"
	if err := os.WriteFile(filepath.Join(rbDir, "disk_usage.yaml"), []byte(content), 0o600); err != nil {
		t.Fatalf("write runbook: %v", err)
	}

	_, err := loadRunbooks(rbDir)
	if err == nil {
		t.Fatal("loadRunbooks accepted a read_only runbook containing a high-risk exec:rollback step")
	}
	if !strings.Contains(err.Error(), "exec:rollback") {
		t.Fatalf("error should name the offending step, got: %v", err)
	}
}

// TestRunbookLoadRejectsUnregisteredStep verifies that a step action that is
// not registered at all is rejected at load time (no skipping).
func TestRunbookLoadRejectsUnregisteredStep(t *testing.T) {
	dir := t.TempDir()
	rbDir := filepath.Join(dir, "runbooks")
	if err := os.MkdirAll(rbDir, 0o700); err != nil {
		t.Fatalf("mkdir runbooks: %v", err)
	}
	content := "name: mystery\n" +
		"description: uses an unregistered step\n" +
		"risk: high\n" +
		"steps:\n" +
		"  - action: exec:not_a_real_step\n"
	if err := os.WriteFile(filepath.Join(rbDir, "mystery.yaml"), []byte(content), 0o600); err != nil {
		t.Fatalf("write runbook: %v", err)
	}

	if _, err := loadRunbooks(rbDir); err == nil {
		t.Fatal("loadRunbooks accepted a runbook with an unregistered step action")
	}
}

// TestRunbookListStillWorks ensures the shipped runbooks still load after step
// validation was added.
func TestRunbookListStillWorks(t *testing.T) {
	dir := t.TempDir()
	rbDir := filepath.Join(dir, "runbooks")
	if err := os.MkdirAll(rbDir, 0o700); err != nil {
		t.Fatalf("mkdir runbooks: %v", err)
	}
	writeRunbook(t, rbDir, "disk_usage", "read_only")

	out, err := runCmd(t, "--runbooks", rbDir, "runbook", "list")
	if err != nil {
		t.Fatalf("runbook list: %v", err)
	}
	if !strings.Contains(out, "disk_usage") {
		t.Fatalf("runbook list output missing disk_usage:\n%s", out)
	}
}
