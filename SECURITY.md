# Security Policy

## Reporting a Vulnerability

Farwarden is a security-sensitive project: it mediates actions between AI agents and production infrastructure. We take vulnerability reports seriously.

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, report privately to:

- **Email:** `security@example.com` *(placeholder — replace with the maintainer's real security contact before public launch)*
- **GitHub Security Advisories:** Use the "Report a vulnerability" button under the repository's **Security** tab.

### What to include

- A clear description of the vulnerability and its impact.
- Steps to reproduce (proof-of-concept, logs, or a minimal test case).
- Affected version / commit hash.
- Any suggested mitigation.

### Our commitment

- We will acknowledge receipt within **3 business days**.
- We will provide an initial assessment within **7 business days**.
- We will coordinate disclosure with you and credit you (unless you prefer anonymity).

### Scope

In scope:
- The Go gateway (`internal/gateway`, `internal/executors`, `internal/runbooks`, `internal/approval`, `internal/guardclient`).
- The Rust trusted core (`crates/fw-policy`, `crates/fw-audit`, `crates/fw-creds`, `crates/fw-guardd`).
- The gRPC contract (`proto/`).
- Configuration parsing and validation.
- The audit hash chain and approval state machine.

Out of scope:
- Vulnerabilities in third-party dependencies (report upstream; we track via `govulncheck` and `cargo-deny`).
- Issues requiring physical access to the host or a compromised root account.
- Social engineering of maintainers.

### Safe harbor

We will not pursue legal action against researchers who:
- Act in good faith.
- Avoid privacy violations, data destruction, and service disruption.
- Report findings promptly and privately.
- Do not exploit a vulnerability beyond what is necessary to demonstrate it.

## Security Design Notes

See `docs/threat-model.md` for the full threat model and `docs/architecture.md` for trust boundaries.

Key invariants:
- `FORBIDDEN` actions are hardcoded in `fw-policy` and cannot be overridden by configuration.
- The gateway fails closed when `guardd` is unreachable.
- The audit log is append-only with a hash chain; tampering is detectable via `verify`.
- Approval decisions are verified by `guardd`, not by the Go gateway.
- Long-lived credentials exist only on the `guardd` side.
