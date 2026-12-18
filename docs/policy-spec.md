# Farwarden Policy Specification

This document specifies the policy engine in the Rust trusted core
(`crates/fw-policy`). The policy engine is the sole authority for deciding
whether an action is allowed, requires approval, or is denied.

## Risk Levels

Every action has a risk level. The risk is **re-derived by guardd** from its
own policy; the `declared_risk` in a request is advisory only.

The authoritative mapping of action name → risk level lives in
[`policy/actions.json`](../policy/actions.json), which is embedded into the
Rust trusted core at compile time. The Go control plane reads the same file
(see `internal/policycontract`), so the two halves of the system can never
drift apart. A build-time contract test fails if a runbook is added or its
risk changes without updating this file (or vice versa).

Runbook **step** actions (`exec:*`) are graded by a second, separate registry,
[`policy/steps.json`](../policy/steps.json), embedded and read from the same
file by both halves. Step actions are deliberately absent from
`actions.json`: authorization is per-runbook (`runbook:*`), so a step name
must never be decidable on its own. The step registry exists so a runbook
cannot declare a risk lower than the risk of the steps it contains.

| Risk Level | Meaning | Examples |
|------------|---------|----------|
| `read_only` | No state change; safe to run | `runbook:disk_usage`, `runbook:service_status`, `runbook:tail_logs` |
| `low` | Minor, reversible change | *(reserved; no current runbook)* |
| `medium` | Significant, reversible change | `runbook:restart_service` |
| `high` | Major, potentially irreversible change | `runbook:deploy_release`, `runbook:rollback` |
| `forbidden` | Never allowed, regardless of tier | `data:delete`, `iam:grant`, `audit:disable`, `policy:modify` |

## Device Tiers

| Tier | Meaning | Approval Threshold |
|------|---------|--------------------|
| `tier0` | Production | `medium` and `high` require approval |
| `tier1` | Development / Cloud PCs | `high` requires approval |
| `tier2` | Ephemeral, rebuildable | Nothing requires approval (rebuildable) |

## Decision Logic

The `decide` method evaluates an action in this order:

1. **Empty action name** → `Error` (invalid request).
2. **FORBIDDEN action** → `Deny` (hardcoded list, cannot be overridden).
3. **Unknown action** → `Deny` (default-deny; not in the policy).
4. **Known action**:
   - Compute the authoritative risk from the policy.
   - If the risk is at or above the tier's approval threshold → `NeedsApproval`.
   - Otherwise → `Allow`.

## FORBIDDEN Actions

The following actions are hardcoded in `FORBIDDEN_ACTIONS` and can **never** be
executed by an agent, regardless of device tier or approval:

- `data:delete`
- `iam:grant`
- `agent:rotate_own_credentials`
- `audit:disable`
- `policy:modify`
- `killswitch:disable`
- `credential:issue_unsafe`

This list is compiled into the binary and cannot be overridden by
configuration. This is a deliberate design decision: a compromised config file
cannot weaken the policy.

## Approval

When an action requires approval:

1. The gateway calls `RequestApproval` with the actor, action, device tier, and
   context.
2. guardd opens an approval flow with a TTL (default 30 minutes, capped by
   config).
3. The gateway delivers the request to a human operator via a channel.
4. The operator submits a credential.
5. The gateway forwards the credential verbatim to `Approve`.
6. guardd verifies the credential against the request hash.
7. On success, the flow transitions to `Approved`; on timeout or invalid
   credential, it transitions to `Rejected`.

## Default-Deny

The policy engine is **default-deny**:

- Unknown actions are denied.
- If guardd is unreachable, the gateway denies the action (fail-closed).
- If an approval times out, the flow is rejected.

## Configuration

The `config/policy.example.yaml` file configures the tier-based approval
thresholds and TTLs. It **cannot** modify the FORBIDDEN list. The authoritative
risk for each action is derived by guardd, not from the config.

## Testing

The policy engine is tested with:

- Unit tests for each decision path (forbidden, unknown, read-only, medium).
- Property-based tests (proptest) asserting that no FORBIDDEN action is ever
  allowed.
