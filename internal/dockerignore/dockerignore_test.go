// Package dockerignore verifies that .dockerignore patterns work correctly
// with Docker's patternmatcher library, ensuring secrets and build artifacts
// are excluded while source files needed for COPY are included.
package dockerignore

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/patternmatcher"
)

// repoRoot returns the repository root directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("git", "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git rev-parse failed: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// loadPatterns reads .dockerignore and returns the pattern list.
func loadPatterns(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".dockerignore"))
	if err != nil {
		t.Fatalf("failed to read .dockerignore: %v", err)
	}
	var patterns []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}
	return patterns
}

// gitTrackedFiles returns all files tracked by git.
func gitTrackedFiles(t *testing.T) []string {
	t.Helper()
	cmd := exec.Command("git", "ls-files")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files failed: %v", err)
	}
	var files []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			files = append(files, line)
		}
	}
	return files
}

// matcher builds a PatternMatcher from .dockerignore.
func matcher(t *testing.T) *patternmatcher.PatternMatcher {
	t.Helper()
	patterns := loadPatterns(t)
	pm, err := patternmatcher.New(patterns)
	if err != nil {
		t.Fatalf("failed to create pattern matcher: %v", err)
	}
	return pm
}

// ignored reports whether path is excluded by .dockerignore.
// MatchesOrParentMatches() returns true when the path IS matched (excluded).
// Uses the non-deprecated API that handles directory patterns correctly.
func ignored(t *testing.T, pm *patternmatcher.PatternMatcher, path string) bool {
	t.Helper()
	matched, err := pm.MatchesOrParentMatches(path)
	if err != nil {
		t.Fatalf("MatchesOrParentMatches(%q) failed: %v", path, err)
	}
	return matched
}

// TestDockerfileCOPYPathsNotIgnored verifies that all git-tracked files
// referenced by COPY in Dockerfile.guardd and Dockerfile.gateway are not
// excluded by .dockerignore.
func TestDockerfileCOPYPathsNotIgnored(t *testing.T) {
	pm := matcher(t)
	tracked := gitTrackedFiles(t)

	// Required paths for Dockerfile.guardd and Dockerfile.gateway COPY commands.
	requiredPaths := []string{
		"Cargo.toml",
		"Cargo.lock",
		"go.mod",
		"go.sum",
		"crates/",
		"policy/",
		"proto/",
		"cmd/",
		"internal/",
		"gen/",
		"deploy/",
		"rust-toolchain.toml",
	}

	for _, file := range tracked {
		for _, req := range requiredPaths {
			if strings.HasPrefix(file, req) {
				if ignored(t, pm, file) {
					t.Errorf("required file %s is excluded by .dockerignore", file)
				}
				break
			}
		}
	}
}

// TestSecretsAreIgnored verifies that secrets at any depth are excluded.
func TestSecretsAreIgnored(t *testing.T) {
	pm := matcher(t)

	secrets := []string{
		".env",
		"deep/nested/.env",
		"crates/fw-guardd/.env",
		"internal/cli/server.pem",
		"deploy/tls/ca.key",
		"config/secrets.local.yaml",
		"internal/audit/data.db",
		"deep/nested/secret.local.yaml",
	}

	for _, path := range secrets {
		if !ignored(t, pm, path) {
			t.Errorf("secret file %s should be excluded by .dockerignore", path)
		}
	}
}

// TestEnvExampleNotIgnored verifies that .env.example is NOT excluded.
func TestEnvExampleNotIgnored(t *testing.T) {
	pm := matcher(t)

	examples := []string{
		".env.example",
		"deep/nested/.env.example",
		"crates/fw-guardd/.env.example",
	}

	for _, path := range examples {
		if ignored(t, pm, path) {
			t.Errorf(".env.example file %s should NOT be excluded by .dockerignore", path)
		}
	}
}

// TestInternalAuditNotIgnored verifies that internal/audit/ source files are
// NOT excluded (only the root /audit/ directory is).
func TestInternalAuditNotIgnored(t *testing.T) {
	pm := matcher(t)

	files := []string{
		"internal/audit/x.go",
		"internal/audit/audit.go",
		"internal/audit/deep/file.go",
	}

	for _, path := range files {
		if ignored(t, pm, path) {
			t.Errorf("internal/audit file %s should NOT be excluded by .dockerignore", path)
		}
	}
}

// TestRootAuditIgnored verifies that the root /audit/ directory IS excluded.
func TestRootAuditIgnored(t *testing.T) {
	pm := matcher(t)

	files := []string{
		"audit/data.db",
		"audit/audit.db",
		"audit/deep/file.db",
	}

	for _, path := range files {
		if !ignored(t, pm, path) {
			t.Errorf("root audit file %s should be excluded by .dockerignore", path)
		}
	}
}

// TestRootGuarddDataIgnored verifies that the root /guardd-data/ directory
// IS excluded.
func TestRootGuarddDataIgnored(t *testing.T) {
	pm := matcher(t)

	files := []string{
		"guardd-data/state.json",
		"guardd-data/approvals.db",
		"guardd-data/deep/file.json",
	}

	for _, path := range files {
		if !ignored(t, pm, path) {
			t.Errorf("root guardd-data file %s should be excluded by .dockerignore", path)
		}
	}
}

// TestTargetIgnoredAtAnyDepth verifies that target/ directories at any depth
// are excluded.
func TestTargetIgnoredAtAnyDepth(t *testing.T) {
	pm := matcher(t)

	files := []string{
		"target/debug/fw-guardd",
		"crates/fw-guardd/target/release/fw-guardd",
		"deep/nested/target/debug/binary",
	}

	for _, path := range files {
		if !ignored(t, pm, path) {
			t.Errorf("target file %s should be excluded by .dockerignore", path)
		}
	}
}
