package inventory

import (
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	data := []byte(`
devices:
  - id: web-01
    name: Web Server 01
    tier: tier0
    address: 192.0.2.10:22
    labels:
      role: web
`)
	inv, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if inv.Count() != 1 {
		t.Fatalf("Count = %d, want 1", inv.Count())
	}
	d := inv.ByID("web-01")
	if d == nil {
		t.Fatal("ByID(web-01) = nil")
	}
	if d.Tier != Tier0 {
		t.Fatalf("Tier = %q, want tier0", d.Tier)
	}
}

func TestParseRejectsInvalidID(t *testing.T) {
	// Injection attempt: an ID with shell metacharacters must be rejected.
	data := []byte(`
devices:
  - id: "web-01; rm -rf /"
    name: Bad
    tier: tier0
    address: 192.0.2.10:22
`)
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted an ID with shell metacharacters")
	}
	if !strings.Contains(err.Error(), "invalid id") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseRejectsInvalidTier(t *testing.T) {
	data := []byte(`
devices:
  - id: web-01
    name: Web
    tier: tier9
    address: 192.0.2.10:22
`)
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted an invalid tier")
	}
}

func TestParseRejectsDuplicateIDs(t *testing.T) {
	data := []byte(`
devices:
  - id: web-01
    name: A
    tier: tier0
    address: 192.0.2.10:22
  - id: web-01
    name: B
    tier: tier1
    address: 192.0.2.11:22
`)
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted duplicate device IDs")
	}
	if !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseRejectsEmptyAddress(t *testing.T) {
	data := []byte(`
devices:
  - id: web-01
    name: Web
    tier: tier0
    address: ""
`)
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted an empty address")
	}
}

func TestParseRejectsControlCharsInName(t *testing.T) {
	data := []byte("devices:\n  - id: web-01\n    name: \"Web\\nServer\"\n    tier: tier0\n    address: 192.0.2.10:22\n")
	_, err := Parse(data)
	if err == nil {
		t.Fatal("Parse accepted a name with control characters")
	}
}
