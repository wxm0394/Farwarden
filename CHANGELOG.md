# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial project scaffold (pre-alpha, scaffold only).
- Go module `github.com/wxm0394/Farwarden` with CLI (`farwarden`) and MCP gateway skeleton.
- Rust workspace with `fw-policy`, `fw-audit`, `fw-creds`, `fw-guardd` crates.
- gRPC contract `proto/farwarden/guard/v1/guard.proto` managed by `buf`.
- Core principles and architecture documentation (`docs/architecture.md`).
- Threat model (`docs/threat-model.md`).
- Policy and runbook specifications (`docs/policy-spec.md`, `docs/runbook-spec.md`).
- ADRs: `0001-gateway-as-only-path.md`, `0002-go-rust-split.md`.
- Example configs, runbooks, skills, deployment manifests, and e2e smoke test.
- CI workflows for Go and Rust, Dependabot, issue/PR templates, CODEOWNERS.
- Pre-commit hooks (gofmt, cargo fmt, gitleaks).
- Makefile targets: `proto`, `build`, `lint`, `test`, `e2e`, `all`.

### Security

- Hardcoded `FORBIDDEN` action list in `fw-policy` (cannot be overridden by config).
- Hash-chain audit log with `verify` in `fw-audit`.
- Fail-closed gateway behavior when `guardd` is unreachable.
- Peer UID verification (`SO_PEERCRED`) and `0600` socket permissions in `fw-guardd`.
- Killswitch and approval state machine with default-deny on timeout.

### Known Limitations

- All executors are dry-run only; no real SSH/AWS/GitHub/Cloudflare calls.
- Approval credential scheme is a TODO (interfaces and threat notes only).
- No production functionality implemented yet.
