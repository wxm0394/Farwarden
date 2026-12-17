# Contributing to Farwarden

Thanks for your interest in contributing. Farwarden is a security-sensitive project; please read this guide and `SECURITY.md` before opening a PR.

## Development Setup

### Prerequisites

- **Go** 1.23+ (see `go.mod` for the pinned toolchain)
- **Rust** stable (see `rust-toolchain.toml`)
- **buf** — protobuf management
- **protoc-gen-go**, **protoc-gen-go-grpc** — Go protobuf plugins
- **golangci-lint**, **govulncheck** — Go lint & vulnerability scanning
- **cargo-deny** — Rust license & vulnerability checking
- **gitleaks** — secret scanning
- **pre-commit** — git hooks

### Install hooks

```bash
pre-commit install
```

### Build & test

```bash
make all      # proto + build + lint + test
make e2e      # end-to-end smoke test
```

## Coding Standards

### Go

- Format with `gofmt`.
- Lint with `golangci-lint run ./...` (config in `.golangci.yml`).
- Tests must pass with `-race`: `go test -race ./...`.
- Use the official MCP Go SDK (`github.com/modelcontextprotocol/go-sdk/mcp`).
- YAML parsing must use strict mode (reject unknown fields).
- No arbitrary command execution tools (`run_command`, `exec`, etc.) — ever.

### Rust

- Format with `cargo fmt --all`.
- Clippy must pass with `-D warnings`: `cargo clippy --workspace -- -D warnings`.
- Every crate must include `#![forbid(unsafe_code)]`.
- License & vulnerability check: `cargo deny check`.
- Use `protoc-bin-vendored` to avoid depending on system `protoc`.

### Protobuf

- Contracts live in `proto/farwarden/guard/v1/guard.proto`.
- Managed with `buf` (`buf.yaml`, `buf.gen.yaml`).
- Generated Go code is committed to `gen/go/`.
- Rust code is generated in `build.rs`.

## Commit Conventions

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(gateway): add MCP tool registration for runbooks
fix(policy): reject unknown actions
docs(adr): document Go/Rust split trade-offs
test(audit): verify hash chain tamper detection
chore(deps): bump tonic to 0.12
```

## Pull Request Process

1. Fork the repo and create a branch from `main`.
2. Make focused changes; one logical change per PR.
3. Ensure `make all` passes locally.
4. Add tests for new behavior (especially security-relevant paths).
5. Update docs and the "Unimplemented Checklist" TODOs if applicable.
6. Fill out the PR template.
7. A CODEOWNER will review. Security-sensitive changes require explicit approval.

## Security-Sensitive Areas

Changes to the following require extra scrutiny and a threat-model note in the PR description:
- `crates/fw-policy` (risk levels, `FORBIDDEN` list)
- `crates/fw-audit` (hash chain, append-only guarantees)
- `crates/fw-creds` (credential issuance)
- `crates/fw-guardd` (peer UID check, approval state machine, killswitch)
- `internal/gateway` (request pipeline, fail-closed behavior)
- `internal/runbooks` (parameter validation, template rendering)
- `proto/` (IPC contract)

## Public Repository Rules

This is a **public repository**. Never commit:
- Real IP addresses, domains, hostnames, or customer data.
- Real secrets, tokens, keys, or credentials.
- Real audit databases or logs containing sensitive data.

Use placeholders: `192.0.2.x`, `example.com`, `<REDACTED>`.

## License

By contributing, you agree that your contributions are licensed under the Apache-2.0 License (see `LICENSE`). Trademarks are governed separately (see `TRADEMARK.md`).
