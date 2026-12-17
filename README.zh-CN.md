# Farwarden

**远程设备管理智能体系统** — 一个开源的服务器与设备控制面，让你不依赖任何单一的闭源智能体来管理自己的基础设施。

> **状态：** `pre-alpha, scaffold only`（仅脚手架，尚未实现生产功能）

---

## 架构概览

```mermaid
flowchart LR
    subgraph ControlPlane["控制面 (Go)"]
        CLI["CLI / farwarden"]
        GW["MCP 网关\ninternal/gateway"]
        EXEC["执行器 (dry-run)\ninternal/executors"]
        INV["设备清单\ninternal/inventory"]
        RB["Runbook\ninternal/runbooks"]
        AP["审批渠道\ninternal/approval"]
    end

    subgraph TrustedCore["可信核心 (Rust) — farwarden-guardd"]
        POL["策略引擎\ncrates/fw-policy"]
        AUD["审计日志 + 哈希链\ncrates/fw-audit"]
        CREDS["短期凭证 Broker\ncrates/fw-creds"]
        KS["Killswitch\ncrates/fw-guardd"]
        APR["审批状态机\ncrates/fw-guardd"]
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
    AP -.->|ntfy / Telegram / Slack| Human["人工操作员"]

    style TrustedCore fill:#fff3cd,stroke:#856404
    style ControlPlane fill:#d4edda,stroke:#155724
```

---

## 核心原则（详见 `docs/architecture.md`）

1. **确定性层**（监控、告警、部署流水线）不依赖 AI。告警直接推送给人，不经过智能体。
2. **智能体不持有长期凭证**，只能拿到短期、受限的凭证。
3. **智能体与设备之间唯一的通道是"动作网关"（Gateway）**，没有任何旁路。
4. **所有动作按风险分级**：`READ_ONLY` / `LOW` / `MEDIUM` / `HIGH` / `FORBIDDEN`。高风险需要人工审批，`FORBIDDEN` 永远不能由智能体执行。
5. **日志、客户消息等外部内容一律视为不可信输入**（提示词注入）；高风险把关必须写在策略里，不能依赖模型自身判断。
6. **控制面（智能体）故障不得影响数据面（生产服务）**，并且必须保留一条不经过智能体的人工通道。

设备按重要性分级：
- **Tier 0** — 生产
- **Tier 1** — 开发与云电脑
- **Tier 2** — 可随时重建的节点

---

## 双语言分工（详见 `docs/adr/0002-go-rust-split.md`）

| 层 | 语言 | 职责 |
|----|------|------|
| **网关 / 控制面** | Go | MCP 服务器、请求流水线、审批渠道、执行器（SSH/AWS/GitHub/Cloudflare 的 dry-run 实现）、inventory、runbook 加载与渲染、CLI |
| **可信核心 (guardd)** | Rust | 策略判定、硬编码 `FORBIDDEN` 清单、哈希链审计、短期凭证 Broker、killswitch、审批验证与状态机 |

通信方式：**本机 Unix domain socket 上的 gRPC**（契约在 `proto/farwarden/guard/v1/guard.proto`）。  
`guardd` 使用 `SO_PEERCRED` 校验对端 UID；socket 权限 `0600`；审计数据库只有 `guardd` 的系统用户可写。

---

## 快速开始（脚手架）

```bash
# 前置：Go 1.23+、Rust stable、buf、protoc-gen-go、protoc-gen-go-grpc
make all          # proto + build + lint + test
make proto        # 生成 protobuf 代码
make build        # 构建二进制到 ./bin/
make lint         # golangci-lint、govulncheck、cargo fmt、clippy、cargo-deny
make test         # go test -race ./... ; cargo test --workspace
make e2e          # 端到端冒烟测试（需 guardd 与 gateway 运行）
```

产物：
- `bin/farwarden` — Go CLI 与网关
- `bin/farwarden-guardd` — Rust 可信核心守护进程

```bash
# 启动 guardd（终端 1）
sudo -u farwarden-guardd ./bin/farwarden-guardd --socket /run/farwarden/guardd.sock --data-dir /var/lib/farwarden-guardd

# 启动网关（终端 2，默认 dry-run）
./bin/farwarden gateway serve --dry-run

# CLI 示例
./bin/farwarden --help
./bin/farwarden inventory validate config/inventory.example.yaml
./bin/farwarden policy check config/policy.example.yaml
./bin/farwarden runbooks list
./bin/farwarden audit verify
./bin/farwarden killswitch on
```

---

## 文档

| 文件 | 说明 |
|------|------|
| `docs/architecture.md` | 系统架构、信任边界、模块职责 |
| `docs/threat-model.md` | 威胁模型：提示词注入、凭证泄露、智能体失控、模型提供方被攻破、网关被攻破、审批伪造/绕过、供应链 |
| `docs/policy-spec.md` | 策略格式、风险等级、`FORBIDDEN` 清单 |
| `docs/runbook-spec.md` | Runbook schema、参数校验、命令模板 |
| `docs/adr/0001-gateway-as-only-path.md` | ADR：网关作为唯一通道 |
| `docs/adr/0002-go-rust-split.md` | ADR：Go/Rust 分工的理由与代价 |

每个模块的文档都包含"未实现清单"，TODO 带编号。

---

## 配置示例

`config/` 下均为 `.example.yaml`，复制后本地修改（切勿提交真实密钥）。

- `config/inventory.example.yaml` — 设备清单与 tier
- `config/policy.example.yaml` — 策略覆盖（仅建议性；`FORBIDDEN` 硬编码在 guardd）
- `config/approvals.example.yaml` — 审批渠道配置（ntfy/Telegram/Slack 占位）

---

## Runbook 示例

`runbooks/` 包含示例：
- **只读**：`disk_usage`、`service_status`、`tail_logs`
- **低风险**：`restart_service`
- **中风险**：`deploy_release`、`rollback`

Runbook 为 YAML，参数有类型与白名单/正则约束，命令只能是**模板**（禁止任意 shell 透传）。

---

## 部署示例

`deploy/` 包含：
- `docker-compose.yml` — Uptime Kuma、Prometheus、Alertmanager、ntfy（占位配置，无密钥）
- `systemd/` — `guardd` 与 `gateway` 的加固 systemd 单元（不同用户、`NoNewPrivileges`、`ProtectSystem=strict`、`PrivateTmp` 等）
- `hermes-mcp.json` — Hermes 接入 MCP 的示例配置

---

## 技能（智能体能力）

`skills/` 包含示例技能：
- `read_only_inspection/` — 只读巡检
- `alert_triage/` — 告警分诊

---

## 安全

漏洞报告流程见 `SECURITY.md`（占位邮箱）。  
商标政策见 `TRADEMARK.md`（名称与标志不随代码许可证一并授权）。

---

## 许可证

Apache-2.0 — 见 `LICENSE`。

---

## 贡献

见 `CONTRIBUTING.md`。
