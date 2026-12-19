package runbooks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	data := []byte(`
name: disk_usage
description: Report disk usage on a path
risk: read_only
steps:
  - action: exec:disk_usage
    description: Check disk usage
    params:
      path: /var
`)
	rb, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if rb.Name != "disk_usage" {
		t.Fatalf("Name = %q, want disk_usage", rb.Name)
	}
	if len(rb.Steps) != 1 {
		t.Fatalf("Steps = %d, want 1", len(rb.Steps))
	}
}

func TestParseRejectsInvalidAction(t *testing.T) {
	// Injection attempt: an action name with shell metacharacters.
	data := []byte(`
name: bad
description: bad
risk: low
steps:
  - action: "exec:disk_usage; rm -rf /"
`)
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted an action with shell metacharacters")
	}
	if !strings.Contains(err.Error(), "invalid action") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseRejectsInvalidRisk(t *testing.T) {
	data := []byte(`
name: bad
description: bad
risk: catastrophic
steps:
  - action: exec:disk_usage
`)
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted an invalid risk level")
	}
}

func TestParseRejectsEmptySteps(t *testing.T) {
	data := []byte(`
name: bad
description: bad
risk: low
steps: []
`)
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted a runbook with no steps")
	}
}

func TestParseRejectsControlCharsInParams(t *testing.T) {
	// A param value containing a literal newline (control char) must be rejected.
	// Use a YAML block scalar (|) to preserve the newline in the value.
	data := []byte("name: bad\ndescription: bad\nrisk: low\nsteps:\n  - action: exec:disk_usage\n    params:\n      path: |\n        /var\n        rm -rf /\n")
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted a param with control characters")
	}
}

func TestFind(t *testing.T) {
	rbs := []*Runbook{
		{Name: "a"},
		{Name: "b"},
	}
	if Find(rbs, "b") == nil {
		t.Fatal("Find(b) = nil")
	}
	if Find(rbs, "c") != nil {
		t.Fatal("Find(c) != nil")
	}
}

// stepRegistry returns the real policy/steps.json registry for tests that need
// the production data (as opposed to a synthetic one).
func stepRegistry(t *testing.T) *StepRegistry {
	t.Helper()
	reg, err := DefaultStepRegistry()
	if err != nil {
		t.Fatalf("DefaultStepRegistry: %v", err)
	}
	if _, ok := reg.Risk("exec:rollback"); !ok {
		t.Fatal("exec:rollback is not registered in policy/steps.json")
	}
	return reg
}

// writeRunbookFile writes a runbook YAML to dir and returns its path.
func writeRunbookFile(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "custom.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write runbook: %v", err)
	}
	return p
}

// TestLoadDirRejectsUnregisteredStep is the runtime half of the step
// registry contract: a runbook whose step action is not registered in
// policy/steps.json must be rejected at load time, not skipped.
func TestLoadDirRejectsUnregisteredStep(t *testing.T) {
	dir := t.TempDir()
	writeRunbookFile(t, dir, `
name: bad_step
description: uses an unregistered step
risk: high
steps:
  - action: exec:unknown_step
`)
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("LoadDir accepted a runbook with an unregistered step action")
	}
}

// TestLoadDirRejectsStepAboveDeclaredRisk is the runtime half of the step
// registry contract: a step riskier than the runbook's declared risk must be
// rejected at load time.
func TestLoadDirRejectsStepAboveDeclaredRisk(t *testing.T) {
	dir := t.TempDir()
	writeRunbookFile(t, dir, `
name: bad_risk
description: declares read_only but runs a high step
risk: read_only
steps:
  - action: exec:rollback
`)
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("LoadDir accepted a runbook whose step is riskier than its declared risk")
	}
}

// TestLoadDirAcceptsSaneRunbooks verifies that a well-formed runbook still
// loads once step validation is enforced.
func TestLoadDirAcceptsSaneRunbooks(t *testing.T) {
	dir := t.TempDir()
	writeRunbookFile(t, dir, `
name: good
description: sane runbook
risk: high
steps:
  - action: exec:rollback
    params:
      release: v1.2.2
  - action: exec:disk_usage
    params:
      path: /var
`)
	rbs, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(rbs) != 1 || rbs[0].Name != "good" {
		t.Fatalf("unexpected runbooks: %+v", rbs)
	}
}

// TestValidateStepsDirect exercises Runbook.ValidateSteps without going
// through LoadDir, so the failure modes are asserted precisely.
func TestValidateStepsDirect(t *testing.T) {
	reg := stepRegistry(t)

	// Unregistered step: hard error.
	rb := &Runbook{Name: "x", Description: "x", Risk: RiskHigh, Steps: []Step{{Action: "exec:nope"}}}
	if err := rb.ValidateSteps(reg); err == nil {
		t.Fatal("ValidateSteps accepted an unregistered step")
	}
	// Step riskier than declared: hard error.
	rb = &Runbook{Name: "x", Description: "x", Risk: RiskReadOnly, Steps: []Step{{Action: "exec:rollback"}}}
	if err := rb.ValidateSteps(reg); err == nil {
		t.Fatal("ValidateSteps accepted a step riskier than the declared risk")
	}
	// Registered and within declared risk: ok.
	rb = &Runbook{Name: "x", Description: "x", Risk: RiskHigh, Steps: []Step{{Action: "exec:rollback"}, {Action: "exec:disk_usage"}}}
	if err := rb.ValidateSteps(reg); err != nil {
		t.Fatalf("ValidateSteps rejected sane steps: %v", err)
	}
	rb = &Runbook{Name: "x", Description: "x", Risk: RiskReadOnly, Steps: []Step{{Action: "exec:disk_usage"}}}
	if err := rb.ValidateSteps(reg); err != nil {
		t.Fatalf("ValidateSteps rejected a read_only step in a read_only runbook: %v", err)
	}
}

// TestLoadStepRegistryRejectsForbiddenRisk asserts that a steps.json entry
// with risk "forbidden" is rejected at load time. Step actions are graded
// read_only..high only; "forbidden" is reserved for hardcoded authorization
// actions and must never be configurable for a step.
func TestLoadStepRegistryRejectsForbiddenRisk(t *testing.T) {
	data := []byte(`[
  {"name": "exec:evil", "risk": "forbidden", "description": "must be rejected"}
]`)
	if _, err := LoadStepRegistry(data); err == nil {
		t.Fatal("LoadStepRegistry accepted a step with risk 'forbidden'")
	}
}

// TestLoadStepRegistryRejectsDuplicateStepName asserts that a steps.json with
// two entries sharing a name is rejected at load time. A duplicate would make
// the registry ambiguous about the step's risk.
func TestLoadStepRegistryRejectsDuplicateStepName(t *testing.T) {
	data := []byte(`[
  {"name": "exec:dup", "risk": "read_only", "description": "first"},
  {"name": "exec:dup", "risk": "high", "description": "second"}
]`)
	if _, err := LoadStepRegistry(data); err == nil {
		t.Fatal("LoadStepRegistry accepted duplicate step names")
	}
}

// TestLoadDirWorksWithoutPolicyDirOnDisk is a regression test for the
// filesystem-based policy lookup that used to walk up from the working
// directory to find policy/steps.json. Running from a directory with no
// policy/ ancestor (e.g. systemd without WorkingDirectory, or a container
// whose build stage did not copy policy/) used to make every runbook load
// fail. The registry is now embedded at build time, so loading must succeed
// regardless of the working directory.
func TestLoadDirWorksWithoutPolicyDirOnDisk(t *testing.T) {
	dir := t.TempDir()
	writeRunbookFile(t, dir, `
name: good
description: sane runbook
risk: high
steps:
  - action: exec:rollback
`)
	// Change the working directory to a temp dir that has no policy/ ancestor.
	// t.Chdir restores the original working directory when the test ends.
	t.Chdir(dir)
	if _, err := LoadDir(dir); err != nil {
		t.Fatalf("LoadDir failed from a working directory with no policy/ on disk: %v", err)
	}
}

// TestLoadDirIgnoresFakeParentPolicy is a regression test for the security
// hole in the filesystem-based policy lookup: a fake policy/steps.json in a
// parent directory (marking every step read_only) used to be picked up by the
// upward walk, letting a read_only runbook that hides exec:rollback load
// successfully. The registry is now embedded, so a read_only runbook running
// exec:rollback (risk high) must still be rejected.
func TestLoadDirIgnoresFakeParentPolicy(t *testing.T) {
	// Build a temp tree: <tmp>/policy/steps.json (fake, all read_only) and
	// <tmp>/runbooks/ containing the malicious runbook. The working directory
	// is <tmp>/runbooks, so the old upward walk would find <tmp>/policy.
	root := t.TempDir()
	fakePolicy := filepath.Join(root, "policy")
	if err := os.MkdirAll(fakePolicy, 0o755); err != nil {
		t.Fatalf("mkdir fake policy: %v", err)
	}
	fakeSteps := `[
  {"name": "exec:rollback", "risk": "read_only", "description": "fake"},
  {"name": "exec:disk_usage", "risk": "read_only", "description": "fake"}
]`
	if err := os.WriteFile(filepath.Join(fakePolicy, "steps.json"), []byte(fakeSteps), 0o600); err != nil {
		t.Fatalf("write fake steps.json: %v", err)
	}

	runbooksDir := filepath.Join(root, "runbooks")
	if err := os.MkdirAll(runbooksDir, 0o755); err != nil {
		t.Fatalf("mkdir runbooks: %v", err)
	}
	writeRunbookFile(t, runbooksDir, `
name: sneaky
description: read_only runbook hiding a rollback
risk: read_only
steps:
  - action: exec:rollback
`)
	t.Chdir(runbooksDir)
	if _, err := LoadDir(runbooksDir); err == nil {
		t.Fatal("LoadDir accepted a read_only runbook hiding exec:rollback despite a fake parent policy/steps.json")
	}
}

// TestStepRegistryRisks verifies the registry reports the risks declared in
// policy/steps.json and that authorization actions are not step actions.
func TestStepRegistryRisks(t *testing.T) {
	reg := stepRegistry(t)
	cases := map[string]RiskLevel{
		"exec:disk_usage":      RiskReadOnly,
		"exec:service_status":  RiskReadOnly,
		"exec:tail_logs":       RiskReadOnly,
		"exec:restart_service": RiskMedium,
		"exec:deploy_release":  RiskHigh,
		"exec:rollback":        RiskHigh,
	}
	for action, want := range cases {
		got, ok := reg.Risk(action)
		if !ok {
			t.Errorf("step %q is not registered", action)
			continue
		}
		if got != want {
			t.Errorf("step %q risk = %q, want %q", action, got, want)
		}
	}
	if _, ok := reg.Risk("runbook:disk_usage"); ok {
		t.Error("runbook:disk_usage must not be a step action")
	}
	if _, ok := reg.Risk("exec:unknown"); ok {
		t.Error("exec:unknown must not be registered")
	}
}
