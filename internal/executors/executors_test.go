package executors

import (
	"context"
	"testing"
)

func TestDefaultRegistry(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatalf("DefaultRegistry: %v", err)
	}
	names := reg.Names()
	if len(names) != 6 {
		t.Fatalf("Names = %d, want 6", len(names))
	}
	for _, n := range names {
		if reg.Lookup(n) == nil {
			t.Fatalf("Lookup(%q) = nil", n)
		}
	}
}

func TestDiskUsageExecutor(t *testing.T) {
	reg, _ := DefaultRegistry()
	ex := reg.Lookup("exec:disk_usage")
	if ex == nil {
		t.Fatal("exec:disk_usage not registered")
	}
	res, err := ex.Execute(context.Background(), map[string]string{"path": "/var"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.OK {
		t.Fatal("OK = false")
	}
	if !res.DryRun {
		t.Fatal("DryRun = false")
	}
}

func TestServiceStatusExecutor(t *testing.T) {
	reg, _ := DefaultRegistry()
	ex := reg.Lookup("exec:service_status")
	if ex == nil {
		t.Fatal("exec:service_status not registered")
	}
	res, err := ex.Execute(context.Background(), map[string]string{"service": "nginx"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.OK {
		t.Fatal("OK = false")
	}
}

func TestExecutorMissingParam(t *testing.T) {
	reg, _ := DefaultRegistry()
	ex := reg.Lookup("exec:disk_usage")
	if ex == nil {
		t.Fatal("exec:disk_usage not registered")
	}
	_, err := ex.Execute(context.Background(), map[string]string{})
	if err == nil {
		t.Fatal("Execute accepted missing required param")
	}
}

func TestExecutorUnknownAction(t *testing.T) {
	reg, _ := DefaultRegistry()
	if reg.Lookup("exec:unknown") != nil {
		t.Fatal("Lookup returned non-nil for unknown action")
	}
}
