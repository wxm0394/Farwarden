---
name: alert_triage
description: >-
  Triage alerts by running diagnostic runbooks on affected devices. Use for
  initial investigation of alerts (disk full, service down, high latency).
  Actions may require approval depending on device tier and runbook risk.
---

# Alert Triage

Use this skill when an alert fires and you need to quickly gather diagnostic
information from the affected device. This skill runs read-only diagnostic
runbooks and, if needed, escalates to remediation runbooks that require
approval.

## Available Tools

- `inventory_list` — list all devices in the inventory.
- `inventory_get` — get a single device by ID.
- `runbook_list` — list all available runbooks and their risk levels.
- `runbook_get` — get a single runbook and its steps.
- `runbook_run` — run a runbook against a device (dry-run, fail-closed).
- `audit_verify` — verify the integrity of the audit hash chain.
- `killswitch_get` — read the current killswitch state.

## Diagnostic Runbooks (Read-Only)

These runbooks are safe to run without approval on any tier:

- `disk_usage` — report disk usage for a path (e.g., check if disk is full).
- `service_status` — report the status of a service (e.g., check if service is down).
- `tail_logs` — tail the last N lines of a log file (e.g., check for errors).

## Remediation Runbooks (Require Approval)

These runbooks require operator approval on tier0 (production) and tier1
(dev/cloud). On tier2 (ephemeral) they may run without approval.

- `restart_service` — restart a systemd service (medium risk).
- `deploy_release` — deploy a new release (high risk).
- `rollback` — roll back to a previous release (high risk).

## Workflow

1. **Identify the affected device.** Use `inventory_list` or `inventory_get`
   with labels (e.g., `role: web`, `env: prod`) to find the device.
2. **Run diagnostic runbooks.** Start with `disk_usage`, `service_status`,
   and `tail_logs` to understand the problem.
3. **Assess the situation.** Based on the dry-run output, decide if
   remediation is needed.
4. **Request approval if needed.** If a remediation runbook is required,
   run it with `runbook_run`. The gateway will open an approval flow with
   guardd and deliver it via the configured channel (Slack, PagerDuty, email).
5. **Wait for approval.** The human operator reviews the context and submits
   a credential. guardd verifies the credential and either approves or rejects.
6. **Execute if approved.** If approved, the runbook steps execute in dry-run
   mode (the scaffold executors never mutate). In production, the executors
   would perform the actual action.

## Safety Rules

- **Never** run a remediation runbook without understanding the diagnostic
  output first.
- **Never** bypass the approval flow. The gateway is a forwarder; it cannot
  declare an approval itself.
- **Never** include secrets or credentials in any tool argument.
- If `runbook_run` reports `guardd unreachable`, the action was **denied**
  (fail-closed). Do not retry without operator involvement.
- If the killswitch is enabled, all non-read-only actions are denied.
