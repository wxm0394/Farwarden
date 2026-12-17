package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRunbook writes a minimal valid runbook to dir and returns its path.
func writeRunbook(t *testing.T, dir, name, risk string) string {
	t.Helper()
	content := "name: " + name + "\n" +
		"description: test runbook\n" +
		"risk: " + risk + "\n" +
		"steps:\n" +
		"  - action: exec:disk_usage\n" +
		"    params:\n" +
		"      path: /var\n"
	p := filepath.Join(dir, name+".yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write runbook: %v", err)
	}
	return p
}

// writeInventory writes a minimal inventory file.
func writeInventory(t *testing.T, dir string) string {
	t.Helper()
	content := "devices:\n" +
		"  - id: dev-1\n" +
		"    name: Dev One\n" +
		"    tier: tier2\n" +
		"    address: 192.0.2.1:22\n"
	p := filepath.Join(dir, "inventory.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	return p
}

// runCmd executes a root command with the given args and returns stdout.
// The subcommands print via fmt.Printf to os.Stdout, so we capture that.
func runCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cfg := &Config{}
	root := NewRootCmd(cfg)
	root.SetArgs(args)

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	execErr := root.Execute()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	return buf.String(), execErr
}

// TestGlobalFlagsReachSubcommands verifies that the persistent global flags
// (--socket, --inventory, --runbooks) are actually honored by subcommands.
// Regression: the Config was passed by value, so flags bound to a local copy
// and every subcommand saw empty paths.
func TestGlobalFlagsReachSubcommands(t *testing.T) {
	dir := t.TempDir()
	inv := writeInventory(t, dir)
	rbDir := filepath.Join(dir, "runbooks")
	if err := os.MkdirAll(rbDir, 0o700); err != nil {
		t.Fatalf("mkdir runbooks: %v", err)
	}
	writeRunbook(t, rbDir, "disk_usage", "read_only")

	t.Run("inventory list uses --inventory", func(t *testing.T) {
		out, err := runCmd(t, "--inventory", inv, "inventory", "list")
		if err != nil {
			t.Fatalf("inventory list: %v", err)
		}
		if !strings.Contains(out, "dev-1") {
			t.Fatalf("inventory list did not use --inventory; output:\n%s", out)
		}
	})

	t.Run("runbook list uses --runbooks", func(t *testing.T) {
		out, err := runCmd(t, "--runbooks", rbDir, "runbook", "list")
		if err != nil {
			t.Fatalf("runbook list: %v", err)
		}
		if !strings.Contains(out, "disk_usage") {
			t.Fatalf("runbook list did not use --runbooks; output:\n%s", out)
		}
	})

	t.Run("runbook get uses --runbooks", func(t *testing.T) {
		out, err := runCmd(t, "--runbooks", rbDir, "runbook", "get", "disk_usage")
		if err != nil {
			t.Fatalf("runbook get: %v", err)
		}
		if !strings.Contains(out, "disk_usage") {
			t.Fatalf("runbook get did not use --runbooks; output:\n%s", out)
		}
	})

	t.Run("snapshot capture uses --inventory and --snapshots", func(t *testing.T) {
		snapDir := filepath.Join(dir, "snapshots")
		out, err := runCmd(t, "--inventory", inv, "--snapshots", snapDir, "snapshot", "capture")
		if err != nil {
			t.Fatalf("snapshot capture: %v", err)
		}
		if !strings.Contains(out, "snapshot saved") {
			t.Fatalf("snapshot capture did not use --inventory/--snapshots; output:\n%s", out)
		}
	})
}
