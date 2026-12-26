# Farwarden Architecture

Farwarden is a remote device management agent system with a **Go control plane**
(gateway) and a **Rust trusted core** (guardd). The architecture enforces a
strict security boundary: the gateway is a forwarder, never a decision-maker.

## High-Level Diagram

```mermaid
graph TD
    subgraph "Control Plane (Go)"
        CLI[farwarden CLI]
        GW[MCP Gateway]
        INV[Inventory]
        RB[Runbooks]
        EX[Executors]
        AP[Approval Manager]
    end

    subgraph "Trusted Core (Rust)"
        GD[guardd gRPC Server]
        POL[Policy Engine]
        AUD[Audit Store]
        CRE[Credential Broker]
        KS[Killswitch Store]
    end

    subgraph "External"
        MCP[MCP Client / LLM Agent]
        CH[Approval Channels]
    end

    MCP -->|stdio| GW
    CLI -->|gRPC| GD
    GW -->|gRPC over UDS| GD
    GW -->|approval| CH
    CH -->|credential| GW
    GW -->|credential| GD

    GD --> POL
    GD --> AUD
    GD --> CRE
    GD --> KS

    GW --> INV
    GW --> RB
    GW --> EX
    GW --> AP
```

## Component Responsibilities

### Go Control Plane (Gateway)

| Component | Responsibility |
|-----------|----------------|
| `guardclient` | Fail-closed gRPC client for guardd. Every call must succeed or the action is denied. |
| `inventory` | Strict YAML device inventory for gateway (`INVENTORY_PATH`). Validates all fields; no shell interpolation. |
| `runbooks` | Declarative, risk-graded runbooks. Steps reference named actions, never shell commands. |
| `executors` | Dry-run action executors. Never mutate; never use a shell. |
| `approval` | Opens approval flows with guardd, delivers via channels, forwards credentials verbatim. |
| `snapshots` | Point-in-time inventory snapshots for drift detection. |
| `gateway` | MCP server exposing tools: inventory, runbooks, audit, killswitch. |
| `cli` | Operator CLI for inventory, runbooks, snapshots, audit, killswitch, gateway. |

### Rust Trusted Core (guardd)

| Crate | Responsibility |
|-------|----------------|
| `fw-policy` | Policy engine with hardcoded FORBIDDEN list, default-deny for unknown actions, tier-based approval. |
| `fw-audit` | Append-only SQLite audit log with SHA-256 hash chain. Tamper-evident. |
| `fw-creds` | CredentialBroker trait + DummyBroker. Short-lived, scoped credentials. |
| `fw-guardd` | gRPC server over UDS. SO_PEERCRED peer UID verification. Killswitch. Approval state machine. |

## Security Invariants

1. **Deterministic trusted core**: All policy decisions, approval verification, credential issuance, killswitch state, and audit writes happen in guardd. The gateway never decides.

2. **No long-lived credentials**: Credentials are short-lived, scoped to a single approved action, and issued only after guardd verifies an approval.

3. **Gateway is the only path**: The only way to reach guardd is through the gateway (or the CLI, which uses the same guardclient). No direct access.

4. **Risk-graded actions**: Every action has a risk level (read_only, low, medium, high, forbidden). Approval requirements depend on device tier.

5. **Untrusted inputs**: All inputs (inventory, runbooks, tool arguments) are validated strictly. No field is ever interpolated into a shell command.

6. **Control-plane failure isolation**: If guardd is unreachable, the gateway fails closed (denies the action). The gateway never caches decisions.

## Communication

- **gRPC over Unix Domain Socket**: guardd listens on a UDS with mode 0600.
- **SO_PEERCRED**: guardd verifies the peer UID matches the allowed UID (default: the user running the gateway).
- **MCP over stdio**: The gateway speaks MCP to LLM agents over stdio.

## Data Flow: Runbook Execution

```
1. Operator/LLM calls runbook_run(device_id, runbook_name)
2. Gateway loads device from inventory, runbook from runbooks dir
3. For each step:
   a. Gateway calls guardd.Decide(actor, action, device_tier)
   b. guardd evaluates policy:
      - FORBIDDEN? → DENY
      - Unknown action? → DENY (default-deny)
      - Risk vs tier threshold? → ALLOW / NEEDS_APPROVAL / DENY
   c. If NEEDS_APPROVAL:
      - Gateway opens approval flow with guardd
      - Gateway delivers request via channel (Slack, PagerDuty, email)
      - Human operator submits credential
      - Gateway forwards credential to guardd.Approve()
      - guardd verifies credential → APPROVED / REJECTED
   d. If ALLOW or APPROVED:
      - Gateway executes step via dry-run executor
      - Gateway appends audit record to guardd
4. Gateway returns aggregated result
```

## Fail-Closed Behavior

- If `guardd.Decide` returns an error (unreachable, timeout, etc.), the gateway
  treats the action as **denied** and returns an error to the caller.
- The gateway **never** caches a previous decision.
- The gateway **never** declares an approval itself; it only forwards credentials.

## Directory Structure

```
Farwarden/
├── proto/                    # gRPC contract (buf-managed)
│   └── farwarden/guard/v1/guard.proto
├── gen/go/                   # Generated Go protobuf code
├── crates/                   # Rust workspace
│   ├── fw-policy/
│   ├── fw-audit/
│   ├── fw-creds/
│   └── fw-guardd/
├── internal/                 # Go internal packages
│   ├── guardclient/
│   ├── inventory/
│   ├── runbooks/
│   ├── executors/
│   ├── approval/
│   ├── snapshots/
│   ├── gateway/
│   └── cli/
├── cmd/farwarden/            # CLI entrypoint
├── config/                   # Config examples
│   ├── inventory.example.yaml # Gateway inventory example
│   ├── guardd-inventory.example.yaml # Guardd inventory example
│   ├── policy.example.yaml
│   ├── approvals.example.yaml
│   └── runbooks/
├── skills/                   # MCP skills
│   ├── read_only_inspection/
│   └── alert_triage/
├── deploy/                   # Deployment artifacts
│   ├── docker-compose.yml
│   ├── Dockerfile.guardd
│   ├── Dockerfile.gateway
│   ├── systemd/
│   └── hermes-mcp.json
├── docs/                     # Documentation
│   ├── architecture.md
│   ├── threat-model.md
│   ├── policy-spec.md
│   ├── runbook-spec.md
│   └── adr/
└── test/e2e/                 # End-to-end tests
```

---

## Dual Inventory Formats

Farwarden uses two complementary inventory definitions:
1. **Guardd Authoritative Inventory** (`config/guardd-inventory.example.yaml`, read by `farwarden-guardd` via `GUARDD_INVENTORY`):
   - Used for zero-trust tier resolution on the trusted side.
   - Minimal schema: `devices: [{id: string, tier: int (0|1|2)}]`.
   - Strictly enforced permissions: file permissions `mode & !0o640 == 0` (max 0640) and must be owned by EUID.
2. **Gateway Device Inventory** (`config/inventory.example.yaml`, read by `farwarden-gateway` via `INVENTORY_PATH`):
   - Used by control plane for device routing and labeling.
   - Full schema: `devices: [{id, name, tier: "tier0"|"tier1"|"tier2", address, labels}]`.

Use `python scripts/convert_inventory.py convert ...` to convert gateway inventory to guardd inventory, and `farwarden inventory check --guardd-inventory ...` or `python scripts/convert_inventory.py check ...` to validate consistency between the two.
