# Farwarden

**Remote Device Management Agent System** — an open-source control plane for managing your servers and devices without depending on any single closed-source agent.

> **Status:** `pre-alpha` — The project skeleton, interfaces, and the first real execution path (read-only SSH) are implemented. Other executors remain dry-run.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph ControlPlane["Control Plane (Go)"]
        CLI["CLI / farwarden"]
        GW["MCP Gateway\ninternal/gateway"]
        EXEC["Executors\ninternal/executors"]
        SSH["SSH Runner\ninternal/executors/ssh.go"]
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
        SSH_CA["SSH CA\ncrates/fw-guardd/src/ssh_ca.rs"]
    end

    CLI --> GW
    GW -->|gRPC over UDS| POL
    GW -->|gRPC over UDS| AUD
    GW -->|gRPC over UDS| CREDS
    GW -->|gRPC over UDS| KS
    GW -->|gRPC over UDS| APR
    GW --> EXEC
    GW --> SSH
    GW --> INV
    GW --> RB
    GW --> AP
    SSH -->|SSH + user cert| Target["Target Machine\nsshd + fw-wrapper"]
    SSH_CA -->|signs cert| SSH
    AP -.->|ntfy / Telegram / Slack| Human["Human Operator"]

    style TrustedCore fill:#fff3cd,stroke:#856404
    style ControlPlane fill:#d4edda,stroke:#155724
    style Target fill:#f8d7da,stroke:#721c24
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
| **Gateway / Control Plane** | Go | MCP server, request pipeline, approval channels, executors (SSH real + dry-run), inventory, runbook loading/rendering, CLI |
| **Trusted Core (guardd)** | Rust | Policy decisions, hardcoded `FORBIDDEN` list, hash-chain audit, short-lived credential broker, killswitch, approval verification & state machine, SSH CA |

Communication: **gRPC over Unix domain socket** (`proto/farwarden/guard/v2/guard.proto`).
`guardd` verifies peer UID via `SO_PEERCRED`; socket mode `0600`; audit DB writable only by `guardd` system user.

---

## Quickstart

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
  --data-dir /var/lib/farwarden-guardd \
  --ssh-ca-key-file /etc/farwarden/ssh-ca

# Run gateway (in another terminal)
# SSH execution is enabled automatically when any device in the inventory
# carries an ssh_host_key field.
./bin/farwarden gateway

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

## SSH Read-Only Execution (M1)

The CLI and MCP gateway use SSH for these fixed runbooks when the selected device has a pinned host key:

- `disk_usage`: filesystem usage for `/var`.
- `service_status`: systemd load, active, and sub-state for `nginx.service`.
- `tail_logs`: the last 50 lines of `/var/log/nginx/access.log`.

Without a pinned host key, execution remains dry-run. Other runbooks remain dry-run even on keyed devices. An SSH error or nonzero remote exit fails the run; it never falls back to dry-run. The killswitch continues to allow read-only operations per the [policy specification](docs/policy-spec.md).

### Guardd and target setup

1. Generate an Ed25519 CA with OpenSSH. Set the private key to mode `0600`, make it owned by guardd's effective user, and pass its path to guardd using `--ssh-ca-key-file`. Copy only the CA public key to the target.
2. On the target, run [`scripts/install-farwarden-ssh.sh`](scripts/install-farwarden-ssh.sh) as root with the device ID and CA public-key path as arguments. It creates an unprivileged `fw-readonly` account, installs the restricted shell, and scopes SSH trust and the authorized principal to that account. Review the effective sshd settings before reloading the service. No sudo privileges or broad log-reading groups are required.
3. Grant `fw-readonly` read access to the allowlisted nginx access log and traversal on its parent directories if needed. Ensure your log rotation preserves or restores that access. Keep the log and its parent directories non-writable to the account. Without read access the runbook fails.
4. Register the same device ID in both inventories. The CLI and gateway inventory takes `name`, `tier` (e.g. `tier1`), SSH `address` (host and port), and `ssh_host_key`. Obtain the public host key from a trusted source and use OpenSSH public-key format (`ssh-ed25519 BASE64`), without a known-hosts hostname prefix. Guardd uses a separate [inventory](config/guardd-inventory.example.yaml) with only `id` and numeric `tier` per device.

For each execution, the client generates a fresh Ed25519 keypair and sends only the public key to guardd. The [v2 credential RPC](proto/farwarden/guard/v2/guard.proto:175) carries that public key and returns the signed certificate and guardd-selected force command. It does not accept command text. Guardd authorizes the canonical runbook action and issues a user certificate bound to the device ID, valid for at most five minutes, with no extensions. The target shell independently checks the exact operation and arguments. SSH execution, including credential acquisition, is limited to 30 seconds and combined stdout/stderr is capped at 64 KiB.
