# Farwarden Makefile
# Usage: make <target>
# Main targets: all, proto, build, lint, test, e2e, clean

.PHONY: all proto build lint test e2e clean help

# Default target
all: proto build lint test

# --- Proto generation ---
proto:
	@echo "=== Generating protobuf code ==="
	buf generate

# --- Build ---
build: build-go build-rust

build-go:
	@echo "=== Building Go binaries ==="
	go build -o bin/farwarden ./cmd/farwarden

build-rust:
	@echo "=== Building Rust binaries ==="
	cargo build --workspace --release
	mkdir -p bin
	cp target/release/farwarden-guardd bin/ 2>/dev/null || true

# --- Lint ---
lint: lint-go lint-rust

lint-go:
	@echo "=== Linting Go ==="
	golangci-lint run ./...
	@echo "=== Checking Go vulnerabilities ==="
	govulncheck ./...

lint-rust:
	@echo "=== Linting Rust ==="
	cargo fmt --all -- --check
	cargo clippy --workspace -- -D warnings
	cargo deny check

# --- Test ---
test: test-go test-rust

test-go:
	@echo "=== Testing Go (with race detector) ==="
	go test -race -count=1 ./...

test-rust:
	@echo "=== Testing Rust ==="
	cargo test --workspace

# --- End-to-end smoke test ---
e2e:
	@echo "=== Running e2e smoke test ==="
	./test/e2e/smoke.sh

# --- Clean ---
clean:
	@echo "=== Cleaning ==="
	rm -rf bin/
	rm -rf target/
	rm -rf gen/go/
	go clean -cache -testcache -modcache

# --- Help ---
help:
	@echo "Farwarden Makefile targets:"
	@echo "  all      - Run proto, build, lint, test"
	@echo "  proto    - Generate protobuf code (Go + Rust)"
	@echo "  build    - Build Go and Rust binaries"
	@echo "  lint     - Run all linters (golangci-lint, govulncheck, cargo fmt, clippy, cargo-deny)"
	@echo "  test     - Run all tests (Go with -race, Rust)"
	@echo "  e2e      - Run end-to-end smoke test"
	@echo "  clean    - Remove build artifacts"
	@echo "  help     - Show this help"
