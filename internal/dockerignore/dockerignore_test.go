// Package dockerignore verifies that .dockerignore patterns work correctly
// with Docker's patternmatcher library, ensuring secrets and build artifacts
// are excluded while source files needed by the Dockerfile COPY directives
// are included.
package dockerignore

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/patternmatcher"
)

// repoRoot returns the repository root directory. Every repo-reading helper
// command sets cmd.Dir to this value so it runs from the repo root regardless
// of the Go test working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", "rev-parse", "--show-toplevel")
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

// gitTrackedFiles returns all files tracked by git, running from the repo
// root. It asserts the repository has a healthy number of tracked files.
func gitTrackedFiles(t *testing.T) []string {
	t.Helper()
	root := repoRoot(t)
	cmd := exec.CommandContext(t.Context(), "git", "ls-files")
	cmd.Dir = root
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
	if len(files) < 50 {
		t.Fatalf("sanity check failed: expected >50 git-tracked files, got %d", len(files))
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
// It is the non-deprecated API that handles directory patterns correctly.
func ignored(t *testing.T, pm *patternmatcher.PatternMatcher, path string) bool {
	t.Helper()
	matched, err := pm.MatchesOrParentMatches(path)
	if err != nil {
		t.Fatalf("MatchesOrParentMatches(%q) failed: %v", path, err)
	}
	return matched
}

// dockerfileCopyPaths parses the source paths of every COPY directive in the
// given Dockerfile (relative to the repo root). COPY --from= lines copy from
// a build stage, not the build context, so they are skipped. The destination
// (last field) is dropped; the remaining fields are the source paths.
func dockerfileCopyPaths(t *testing.T, dockerfile string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), dockerfile))
	if err != nil {
		t.Fatalf("failed to read %s: %v", dockerfile, err)
	}
	var paths []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "COPY ") || strings.HasPrefix(line, "COPY --from=") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "COPY"))
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			continue
		}
		// The last field is the destination; the rest are sources (excluding flags like --chown=...).
		for _, src := range fields[:len(fields)-1] {
			if strings.HasPrefix(src, "--") {
				continue
			}
			src = strings.TrimSuffix(src, "/")
			if src != "" {
				paths = append(paths, src)
			}
		}
	}
	return paths
}

// TestGitTrackedFileCount asserts the repository has a healthy number of
// git-tracked files, so the COPY-path coverage below is meaningful.
func TestGitTrackedFileCount(t *testing.T) {
	files := gitTrackedFiles(t)
	if len(files) < 50 {
		t.Fatalf("expected >50 git-tracked files, got %d", len(files))
	}
}

// TestDockerfileCOPYPathsNotIgnored verifies that every source path referenced
// by a COPY directive in Dockerfile.guardd and Dockerfile.gateway has at least
// one git-tracked file, and that none of those tracked files are excluded by
// .dockerignore. The COPY paths are parsed from the Dockerfiles themselves,
// not maintained by hand.
func TestDockerfileCOPYPathsNotIgnored(t *testing.T) {
	pm := matcher(t)
	tracked := gitTrackedFiles(t)

	copyPaths := append(
		dockerfileCopyPaths(t, "deploy/Dockerfile.guardd"),
		dockerfileCopyPaths(t, "deploy/Dockerfile.gateway")...,
	)
	if len(copyPaths) == 0 {
		t.Fatal("no COPY source paths parsed from Dockerfiles")
	}

	for _, cp := range copyPaths {
		var matched []string
		for _, f := range tracked {
			if f == cp || strings.HasPrefix(f, cp+"/") {
				matched = append(matched, f)
			}
		}
		if len(matched) == 0 {
			t.Errorf("COPY path %q has no git-tracked files", cp)
			continue
		}
		for _, f := range matched {
			if ignored(t, pm, f) {
				t.Errorf("COPY path %q: tracked file %s is excluded by .dockerignore", cp, f)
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
// NOT excluded (only the root audit/ directory is).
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

// TestRootAuditIgnored verifies that the root audit/ directory IS excluded.
func TestRootAuditIgnored(t *testing.T) {
	pm := matcher(t)

	files := []string{
		"audit/x.txt",
		"audit/audit.txt",
		"audit/deep/file.txt",
	}

	for _, path := range files {
		if !ignored(t, pm, path) {
			t.Errorf("root audit file %s should be excluded by .dockerignore", path)
		}
	}
}

// TestRootGuarddDataIgnored verifies that the root guardd-data/ directory
// IS excluded.
func TestRootGuarddDataIgnored(t *testing.T) {
	pm := matcher(t)

	files := []string{
		"guardd-data/x",
		"guardd-data/state.json",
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
