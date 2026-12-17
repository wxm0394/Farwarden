// Package policycontract verifies that the declarative runbooks in
// config/runbooks stay consistent with the single source of truth for action
// risk levels: policy/actions.json (embedded into the Rust trusted core by
// fw-policy). This is a build-time contract test: if a runbook is added or its
// risk changes without updating actions.json (or vice versa), this test fails.
package policycontract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/wxm0394/Farwarden/internal/runbooks"
)

// actionsJSONPath locates policy/actions.json relative to the repository root.
// The test runs with its working directory set to the package directory, so we
// walk up until we find the go.mod that marks the module root.
func actionsJSONPath(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 10; i++ {
		candidate := filepath.Join(dir, "policy", "actions.json")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("could not locate policy/actions.json from working directory")
	return ""
}

// actionEntry mirrors one entry of policy/actions.json.
type actionEntry struct {
	Name        string `json:"name"`
	Risk        string `json:"risk"`
	Description string `json:"description"`
}

// loadActions reads and parses policy/actions.json.
func loadActions(t *testing.T, path string) map[string]actionEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read actions.json: %v", err)
	}
	var entries []actionEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatalf("parse actions.json: %v", err)
	}
	m := make(map[string]actionEntry, len(entries))
	for _, e := range entries {
		m[e.Name] = e
	}
	return m
}

// TestRunbooksMatchActionsJSON asserts that every runbook under
// config/runbooks is registered in actions.json as "runbook:<name>" and that
// the YAML risk equals the actions.json risk. This is the single source of
// truth contract: the YAML risk is display-only and must never diverge from
// the authoritative risk compiled into the trusted core.
func TestRunbooksMatchActionsJSON(t *testing.T) {
	root := moduleRoot(t)
	actions := loadActions(t, actionsJSONPath(t))

	runbooksDir := filepath.Join(root, "config", "runbooks")
	rbs, err := runbooks.LoadDir(runbooksDir)
	if err != nil {
		t.Fatalf("load runbooks: %v", err)
	}
	if len(rbs) == 0 {
		t.Fatal("no runbooks found in config/runbooks")
	}
	for _, rb := range rbs {
		name := "runbook:" + rb.Name
		entry, ok := actions[name]
		if !ok {
			t.Errorf("runbook %q (%s) is not registered in policy/actions.json as %q", rb.Name, runbooksDir, name)
			continue
		}
		if entry.Risk != string(rb.Risk) {
			t.Errorf("runbook %q risk mismatch: yaml=%q actions.json=%q", rb.Name, rb.Risk, entry.Risk)
		}
	}
}

// moduleRoot walks up from the working directory to find the directory
// containing go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 10; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("could not locate module root (go.mod)")
	return ""
}
