# Farwarden Threat Model

This document describes the security threats Farwarden defends against, the
trust boundaries, and the mitigations in place. It is a living document and
should be updated as the system evolves.

## Trust Boundaries

```
┌─────────────────────────────────────────────────────────────┐
│  Untrusted: MCP Client / LLM Agent                          │
│  - Can send arbitrary tool calls                            │
│  - Can attempt injection, prompt injection, path traversal  │
└──────────────────────────┬──────────────────────────────────┘
                           │ stdio (MCP)
┌──────────────────────────▼──────────────────────────────────┐
│  Semi-trusted: Go Gateway (control plane)                   │
│  - Can be compromised if the agent is malicious             │
│  - Is a forwarder, never a decision-maker                   │
└──────────────────────────┬──────────────────────────────────┘
                           │ gRPC over UDS (SO_PEERCRED)
┌──────────────────────────▼──────────────────────────────────┐
│  Trusted: Rust guardd (trusted core)                        │
│  - Sole authority for policy, approval, credentials,        │
│    killswitch, audit                                        │
│  - #![forbid(unsafe_code)]                                  │
└─────────────────────────────────────────────────────────────┘
```

## Assets

| Asset | Description | Protection |
|-------|-------------|------------|
| Audit chain | Append-only, tamper-evident log of all decisions/approvals/executions | SHA-256 hash chain; guardd is sole writer |
| Killswitch state | Global on/off for non-read-only actions | Persisted to disk; only guardd can change |
| Approval credentials | Opaque tokens that authorize an action | Only guardd verifies; gateway forwards verbatim |
| Short-lived credentials | Scoped to a single approved action | Issued by guardd with TTL cap |
| Device inventory | List of managed devices | Strict validation; no shell interpolation |
| Runbooks | Declarative procedures | Strict validation; no shell commands |

## Threats and Mitigations

### T1: Malicious Agent Attempts Command Injection

**Threat**: An LLM agent sends a tool argument containing shell metacharacters
(e.g., `path: "/var; rm -rf /"`).

**Mitigations**:
- Executors never use a shell; parameters are validated data.
- Inventory and runbook validation reject control characters and invalid IDs.
- Action names are validated against a strict `namespace:verb` regex.
- The FORBIDDEN action list is hardcoded in guardd and cannot be overridden.

### T2: Malicious Agent Attempts Prompt Injection

**Threat**: An agent tries to trick the gateway into bypassing policy or
approval.

**Mitigations**:
- The gateway is a forwarder; it cannot declare an approval.
- Every action is evaluated by guardd (fail-closed).
- The gateway never caches decisions.

### T3: Compromised Gateway

**Threat**: The Go gateway is compromised and tries to approve its own actions.

**Mitigations**:
- guardd is the sole verifier of approval credentials.
- The gateway only forwards credentials verbatim; it cannot forge them.
- SO_PEERCRED ensures only the allowed UID can connect to guardd.

### T4: Unauthorized Process Connects to guardd

**Threat**: A process other than the gateway connects to the guardd socket.

**Mitigations**:
- The socket has mode 0600.
- guardd verifies the peer UID via SO_PEERCRED against the allowed UID.
- The socket lives in a runtime directory owned by the farwarden user.

### T5: Audit Log Tampering

**Threat**: An attacker modifies or deletes audit records.

**Mitigations**:
- The audit log is append-only (SQLite with no update/delete paths).
- Each record is chained to the previous via SHA-256 hash.
- `VerifyChain` detects any broken link.
- Only guardd can write to the audit log.

### T6: Unknown Action Bypasses Policy

**Threat**: An agent invokes an action not in the policy, hoping it is allowed.

**Mitigations**:
- Default-deny: unknown actions are denied.
- The policy engine returns `None` for unknown actions, which `decide` maps to `Deny`.

### T7: FORBIDDEN Action Executed

**Threat**: An agent attempts a forbidden action (e.g., `data:delete`,
`iam:grant`, `audit:disable`).

**Mitigations**:
- The FORBIDDEN list is hardcoded in guardd and cannot be overridden by config.
- `decide` checks FORBIDDEN first and always returns `Deny`.

### T8: Approval Timeout Bypass

**Threat**: An agent waits for an approval to expire and retries, hoping the
approval is still valid.

**Mitigations**:
- Approval flows have a TTL; on timeout they transition to `Rejected`.
- A rejected flow cannot be approved.
- guardd enforces the TTL; the gateway cannot extend it.

### T9: Credential Reuse

**Threat**: A short-lived credential is reused for a different action.

**Mitigations**:
- Credentials are scoped to a single approved action.
- guardd caps the credential TTL.
- The approval is bound to the exact request hash.

### T10: Control-Plane Failure

**Threat**: guardd is unreachable (crash, network, DoS).

**Mitigations**:
- The gateway fails closed: if `Decide` errors, the action is denied.
- The gateway never caches decisions.
- The gateway never falls back to a permissive mode.

## Assumptions

- The host running guardd is trusted and not compromised.
- The approval credential scheme (TODO 0001) is cryptographically sound.
- The operator approving actions is authorized to do so.

## Open Items

- **TODO 0001**: Define the concrete approval credential scheme (signed token,
  challenge-response, or hardware-backed).
- **TODO 0002**: Define the concrete short-lived credential format.
- **TODO 0003**: Add rate limiting and DoS protection on the guardd socket.
- **TODO 0004**: Add audit log rotation and archival.
