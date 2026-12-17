package runbooks

import (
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
