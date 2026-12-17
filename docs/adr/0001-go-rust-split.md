# ADR 0001: Go Control Plane / Rust Trusted Core Split

- **Status**: Accepted
- **Date**: 2026-12-17
- **Deciders**: wxm0394

## Context

Farwarden is a remote device management agent system. It needs to expose an
MCP interface to LLM agents (Go ecosystem) while enforcing strict security
invariants (Rust ecosystem). The question was: should the entire system be
written in one language, or split across two?

## Decision

We split the system into two components:

- **Go control plane (gateway)**: MCP server, inventory, runbooks, executors,
  approval manager, snapshots, CLI. Written in Go using the
  `modelcontextprotocol/go-sdk`.
- **Rust trusted core (guardd)**: Policy engine, audit store, credential
  broker, gRPC server over UDS with SO_PEERCRED. Written in Rust with
  `#![forbid(unsafe_code)]`.

The two communicate via gRPC over a Unix domain socket.

## Consequences

### Positive

- **Security**: The trusted core is written in Rust with `forbid(unsafe_code)`,
  eliminating entire classes of memory-safety bugs. The Go gateway is a
  forwarder and can be compromised without compromising guardd.
- **Ecosystem fit**: Go has the best MCP SDK; Rust has the best systems
  programming story for a trusted core.
- **Isolation**: A compromised gateway cannot approve its own actions; guardd
  is the sole verifier.
- **Performance**: Rust's async runtime (tokio) is well-suited for a
  long-running gRPC server.

### Negative

- **Complexity**: Two languages, two build systems, two dependency trees.
- **IPC overhead**: gRPC over UDS adds serialization overhead (acceptable for
  a control plane).
- **Operational burden**: Operators must build and deploy two binaries.
- **Protobuf contract**: The gRPC contract must be versioned and managed by
  buf.

### Mitigations

- The proto contract is small (8 RPCs) and managed by buf.
- Docker Compose and systemd units simplify deployment.
- The Makefile provides `make all` for a single-command build/test/lint.

## Alternatives Considered

1. **All Go**: Rejected. Go's memory safety is weaker than Rust's; a
   compromised gateway would have full authority.
2. **All Rust**: Rejected. The MCP SDK ecosystem is stronger in Go.
3. **All Python**: Rejected. Not suitable for a trusted core.
4. **Go gateway + Python guardd**: Rejected. Python is not suitable for a
   memory-safe trusted core.
