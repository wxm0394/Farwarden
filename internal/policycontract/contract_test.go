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
	"strings"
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
// Returns the entries as a slice (preserving order) and a map for lookup.
func loadActions(t *testing.T, path string) ([]actionEntry, map[string]actionEntry) {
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
	return entries, m
}

// TestRunbooksMatchActionsJSON asserts that every runbook under
// config/runbooks is registered in actions.json as "runbook:<name>" and that
// the YAML risk equals the actions.json risk. This is the single source of
// truth contract: the YAML risk is display-only and must never diverge from
// the authoritative risk compiled into the trusted core.
func TestRunbooksMatchActionsJSON(t *testing.T) {
	root := moduleRoot(t)
	entries, actions := loadActions(t, actionsJSONPath(t))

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

	// Verify no duplicate action names in actions.json
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if seen[e.Name] {
			t.Errorf("duplicate action name %q in actions.json", e.Name)
		}
		seen[e.Name] = true
	}
}

// TestActionsJSONValidRiskEnum asserts that every risk value in actions.json
// is one of the valid enum values.
func TestActionsJSONValidRiskEnum(t *testing.T) {
	_, actions := loadActions(t, actionsJSONPath(t))

	validRisks := map[string]bool{
		"read_only": true,
		"low":       true,
		"medium":    true,
		"high":      true,
		// "forbidden" is NOT valid in actions.json — it is hardcoded only
	}

	for name, entry := range actions {
		if !validRisks[entry.Risk] {
			t.Errorf("action %q has invalid risk %q; valid values are: read_only, low, medium, high", name, entry.Risk)
		}
		if entry.Risk == "forbidden" {
			t.Errorf("action %q has risk 'forbidden' in actions.json; FORBIDDEN is hardcoded and cannot be set in configuration", name)
		}
	}
}

// TestActionsJSONNoForbiddenRisk asserts that no action in actions.json has
// risk "forbidden". FORBIDDEN actions are hardcoded in the Rust trusted core
// and cannot be configured.
func TestActionsJSONNoForbiddenRisk(t *testing.T) {
	entries, _ := loadActions(t, actionsJSONPath(t))

	for _, e := range entries {
		if e.Risk == "forbidden" {
			t.Errorf("action %q has risk 'forbidden' in actions.json; FORBIDDEN is hardcoded and cannot be set in configuration", e.Name)
		}
	}
}

// TestRunbookStepRiskSane asserts that for each runbook, the declared runbook
// risk is >= the risk of any individual step action (as registered in
// policy/steps.json). A runbook cannot declare a lower risk than its steps.
//
// Unlike the previous version of this test, an unregistered step action is a
// hard FAILURE, never a skip: a step that is not in the step registry can be
// executed without any graded risk, which is exactly the hole this test
// exists to close.
func TestRunbookStepRiskSane(t *testing.T) {
	root := moduleRoot(t)
	_, actions := loadActions(t, actionsJSONPath(t))
	stepsPath := filepath.Join(root, "policy", "steps.json")
	reg, err := runbooks.LoadStepRegistry(mustRead(t, stepsPath))
	if err != nil {
		t.Fatalf("load step registry: %v", err)
	}

	riskOrder := map[string]int{
		"read_only": 0,
		"low":       1,
		"medium":    2,
		"high":      3,
		"forbidden": 4,
	}

	runbooksDir := filepath.Join(root, "config", "runbooks")
	rbs, err := runbooks.LoadDir(runbooksDir)
	if err != nil {
		t.Fatalf("load runbooks: %v", err)
	}

	for _, rb := range rbs {
		runbookRisk, ok := riskOrder[string(rb.Risk)]
		if !ok {
			t.Errorf("runbook %q has unknown risk %q", rb.Name, rb.Risk)
			continue
		}
		for i, step := range rb.Steps {
			// Step actions live in policy/steps.json, not actions.json.
			// actions.json only grades "runbook:*" authorization actions.
			stepRisk, registered := reg.Risk(step.Action)
			if !registered {
				t.Errorf("runbook %q step %d: action %q is not registered in policy/steps.json", rb.Name, i, step.Action)
				continue
			}
			if _, isAuthAction := actions[step.Action]; isAuthAction {
				t.Errorf("runbook %q step %d: action %q must not be an authorization action in policy/actions.json; authorization is per-runbook", rb.Name, i, step.Action)
			}
			stepRank, ok := riskOrder[string(stepRisk)]
			if !ok {
				t.Errorf("runbook %q step %d: action %q has unknown risk %q", rb.Name, i, step.Action, stepRisk)
				continue
			}
			if stepRank > runbookRisk {
				t.Errorf("runbook %q (risk=%s) step %d action %q (risk=%s) exceeds runbook risk", rb.Name, rb.Risk, i, step.Action, stepRisk)
			}
		}
	}
}

// TestActionsJSONRunbooksReverseDirection asserts the reverse direction of the
// contract: every "runbook:*" entry in policy/actions.json must have a
// corresponding runbook YAML in config/runbooks. An entry without a YAML file
// means the policy engine would authorize a runbook nobody can actually run
// (or, worse, that was deleted from disk without updating the policy).
func TestActionsJSONRunbooksReverseDirection(t *testing.T) {
	root := moduleRoot(t)
	entries, _ := loadActions(t, actionsJSONPath(t))

	runbooksDir := filepath.Join(root, "config", "runbooks")
	rbs, err := runbooks.LoadDir(runbooksDir)
	if err != nil {
		t.Fatalf("load runbooks: %v", err)
	}
	have := make(map[string]bool, len(rbs))
	for _, rb := range rbs {
		have[rb.Name] = true
	}

	for _, e := range entries {
		if !strings.HasPrefix(e.Name, "runbook:") {
			continue
		}
		name := strings.TrimPrefix(e.Name, "runbook:")
		if !have[name] {
			t.Errorf("policy/actions.json entry %q has no corresponding runbook YAML in config/runbooks", e.Name)
		}
	}
}

// mustRead reads a file and fails the test on error.
func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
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
