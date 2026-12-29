# Farwarden

**Remote Device Management Agent System** — an open-source control plane for managing your servers and devices without depending on any single closed-source agent.

> **Status:** `pre-alpha, scaffold only` — This repository contains the project skeleton and interfaces. No production functionality is implemented yet.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph ControlPlane["Control Plane (Go)"]
        CLI["CLI / farwarden"]
        GW["MCP Gateway\ninternal/gateway"]
        EXEC["Executors (dry-run)\ninternal/executors"]
        INV["Inventory\ninternal/inventory"]
        RB["Runbooks\ninternal/runbooks"]
        AP["Approval Channels\ninternal/approval"]
    end

    subgraph TrustedCore["Trusted Core (Rust) — farwarden-guardd"]
        POL["Policy Engine\ncrates/fw-policy"]
        AUD["Audit Log + Hash Chain\ncrates/fw-audit"]
        CREDS["Credential Broker\ncrates/fw-creds"]
        KS["Killswitch\ncrates/fw-guardd"]
        APR["Approval State Machine\ncrates/fw-guardd"]
    end

    CLI --> GW
    GW -->|gRPC over UDS| POL
    GW -->|gRPC over UDS| AUD
    GW -->|gRPC over UDS| CREDS
    GW -->|gRPC over UDS| KS
    GW -->|gRPC over UDS| APR
    GW --> EXEC
    GW --> INV
    GW --> RB
    GW --> AP
    AP -.->|ntfy / Telegram / Slack| Human["Human Operator"]

    style TrustedCore fill:#fff3cd,stroke:#856404
    style ControlPlane fill:#d4edda,stroke:#155724
```

---

## Core Principles (from `docs/architecture.md`)

1. **Deterministic layer** (monitoring, alerting, deployment pipelines) does not depend on AI. Alerts go directly to humans, not through an agent.
2. **Agents hold no long-lived credentials** — only short-lived, scoped credentials issued by the broker.
3. **Single communication channel** — the **Action Gateway** is the only path between agents and devices. No bypasses.
4. **Risk-graded actions**: `READ_ONLY` / `LOW` / `MEDIUM` / `HIGH` / `FORBIDDEN`. High risk requires human approval; `FORBIDDEN` is never executable by an agent.
5. **Untrusted inputs** — logs, user messages, external data are treated as untrusted (prompt injection). Guardrails live in policy, not in the model.
6. **Control-plane failure must not affect data plane** — production services keep running; a human fallback path always exists.

Devices are tiered by criticality:
- **Tier 0** — Production
- **Tier 1** — Development / Cloud PCs
- **Tier 2** — Ephemeral, rebuildable nodes

---

## Language Split (from `docs/adr/0002-go-rust-split.md`)

| Layer | Language | Responsibilities |
|-------|----------|------------------|
| **Gateway / Control Plane** | Go | MCP server, request pipeline, approval channels, executors (SSH/AWS/GitHub/Cloudflare dry-run), inventory, runbook loading/rendering, CLI |
| **Trusted Core (guardd)** | Rust | Policy decisions, hardcoded `FORBIDDEN` list, hash-chain audit, short-lived credential broker, killswitch, approval verification & state machine |

Communication: **gRPC over Unix domain socket** (`proto/farwarden/guard/v1/guard.proto`).  
`guardd` verifies peer UID via `SO_PEERCRED`; socket mode `0600`; audit DB writable only by `guardd` system user.

---

## Quickstart (Scaffold)

```bash
# Prerequisites: Go 1.23+, Rust stable, buf, protoc-gen-go, protoc-gen-go-grpc
make all          # proto + build + lint + test
make proto        # generate protobuf code
make build        # build binaries to ./bin/
make lint         # golangci-lint, govulncheck, cargo fmt, clippy, cargo-deny
make test         # go test -race ./... ; cargo test --workspace
make e2e          # end-to-end smoke test (requires guardd + gateway running)
```

Binaries produced:
- `bin/farwarden` — Go CLI & gateway
- `bin/farwarden-guardd` — Rust trusted core daemon

```bash
# Run guardd (in one terminal). The gateway UID and admin UID must differ;
# --allow-same-admin-uid is a development/e2e-only switch.
sudo -u farwarden-guardd ./bin/farwarden-guardd \
  --socket /run/farwarden/guardd.sock \
  --admin-socket /run/farwarden/guardd-admin.sock \
  --inventory config/guardd-inventory.example.yaml \
  --allowed-uid 1000 \
  --admin-uid 1001 \
  --data-dir /var/lib/farwarden-guardd

# Run gateway (in another terminal, dry-run by default)
./bin/farwarden gateway serve --dry-run

# CLI examples
./bin/farwarden --help
./bin/farwarden inventory validate config/inventory.example.yaml
./bin/farwarden policy check config/policy.example.yaml
./bin/farwarden runbooks list
./bin/farwarden audit verify
./bin/farwarden killswitch on
```

---

## Documentation

| File | Description |
|------|-------------|
| `docs/architecture.md` | System architecture, trust boundaries, module responsibilities |
| `docs/threat-model.md` | Threat model: prompt injection, credential leakage, agent runaway, model provider compromise, gateway compromise, approval forgery, supply chain |
| `docs/policy-spec.md` | Policy format, risk levels, `FORBIDDEN` list |
| `docs/runbook-spec.md` | Runbook schema, parameter validation, command templates |
| `docs/adr/0001-gateway-as-only-path.md` | ADR: Gateway as the only path |
| `docs/adr/0002-go-rust-split.md` | ADR: Go/Rust split rationale and trade-offs |

Each module's docs include an **"Unimplemented Checklist"** with numbered TODOs.

---

## Configuration Examples

All configs in `config/` are `.example.yaml` — copy and edit locally (never commit real secrets).

- `config/inventory.example.yaml` — Gateway device inventory (with name, address, labels, tier strings like `tier0`)
- `config/guardd-inventory.example.yaml` — Guardd authoritative inventory (minimal `id` and integer `tier: 0/1/2`)
- `scripts/convert_inventory.py` — Inventory conversion script between Gateway and Guardd formats (`python scripts/convert_inventory.py check ...`)
- `config/policy.example.yaml` — Policy overrides (advisory; `FORBIDDEN` is hardcoded in guardd)
- `config/approvals.example.yaml` — Approval channel config (ntfy/Telegram/Slack placeholders)

---

## Runbooks (Examples)

`runbooks/` contains sample runbooks:
- **Read-only**: `disk_usage`, `service_status`, `tail_logs`
- **Low**: `restart_service`
- **Medium**: `deploy_release`, `rollback`

Runbooks are YAML with typed parameters, allowlists/regex constraints, and command **templates** (no arbitrary shell passthrough).

---

## Deployment Examples

`deploy/` contains:
- `docker-compose.yml` — Uptime Kuma, Prometheus, Alertmanager, ntfy (placeholder configs, no secrets)
- `systemd/` — Hardened systemd units for `guardd` and `gateway` (different users, `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, etc.)
- `hermes-mcp.json` — Example Hermes MCP integration config

---

## Skills (Agent Capabilities)

`skills/` contains example agent skills:
- `read_only_inspection/` — Read-only patrol
- `alert_triage/` — Alert triage

---

## Security

See `SECURITY.md` for vulnerability reporting (placeholder email).  
See `TRADEMARK.md` for trademark policy (name/logo not licensed under Apache-2.0).

---

## License

Apache-2.0 — see `LICENSE`.

---

## Contributing

See `CONTRIBUTING.md`.
