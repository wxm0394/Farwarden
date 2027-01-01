package executors

import (
	"context"
	"fmt"
	"strings"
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

func TestFormatUntrustedTailLogsMarksAndCaps(t *testing.T) {
	// Build 120 lines of log output; only the last MaxTailLogLines must survive.
	var sb strings.Builder
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&sb, "line-%03d\n", i)
	}
	out := formatUntrustedTailLogs(sb.String())

	if !strings.HasPrefix(out, untrustedDataBegin) {
		t.Fatalf("output does not start with untrusted marker:\n%s", out)
	}
	if !strings.HasSuffix(out, untrustedDataEnd) {
		t.Fatalf("output does not end with untrusted marker:\n%s", out)
	}
	// The content between the markers must be capped to MaxTailLogLines lines.
	body := strings.TrimSuffix(strings.TrimPrefix(out, untrustedDataBegin+"\n"), "\n"+untrustedDataEnd)
	lines := strings.Split(body, "\n")
	if len(lines) != MaxTailLogLines {
		t.Fatalf("body has %d lines, want %d", len(lines), MaxTailLogLines)
	}
	// The last line must be the final input line (tail semantics).
	if lines[len(lines)-1] != "line-119" {
		t.Fatalf("last line = %q, want line-119", lines[len(lines)-1])
	}
	// The first surviving line must be line-070 (120-50).
	if lines[0] != "line-070" {
		t.Fatalf("first line = %q, want line-070", lines[0])
	}
}

func TestFormatUntrustedTailLogsShortOutput(t *testing.T) {
	out := formatUntrustedTailLogs("hello\nworld\n")
	if !strings.HasPrefix(out, untrustedDataBegin) {
		t.Fatalf("output does not start with untrusted marker:\n%s", out)
	}
	if !strings.HasSuffix(out, untrustedDataEnd) {
		t.Fatalf("output does not end with untrusted marker:\n%s", out)
	}
	if !strings.Contains(out, "hello\nworld") {
		t.Fatalf("short output content missing:\n%s", out)
	}
}

func TestFormatUntrustedTailLogsEmpty(t *testing.T) {
	out := formatUntrustedTailLogs("")
	if !strings.HasPrefix(out, untrustedDataBegin) {
		t.Fatalf("empty output does not start with untrusted marker:\n%s", out)
	}
	if !strings.HasSuffix(out, untrustedDataEnd) {
		t.Fatalf("empty output does not end with untrusted marker:\n%s", out)
	}
}
