---
name: read_only_inspection
description: >-
  Inspect devices and services without making any changes. Use for disk usage,
  service status, log tailing, and inventory queries. All actions are read-only
  and never mutate the target device.
---

# Read-Only Inspection

Use this skill when you need to inspect a device or service without changing
anything. Every action in this skill is read-only and safe to run.

## Available Tools

- `inventory_list` — list all devices in the inventory.
- `inventory_get` — get a single device by ID.
- `runbook_list` — list all available runbooks and their risk levels.
- `runbook_get` — get a single runbook and its steps.
- `runbook_run` — run a runbook against a device (dry-run, fail-closed).
- `audit_verify` — verify the integrity of the audit hash chain.
- `killswitch_get` — read the current killswitch state.

## Read-Only Runbooks

These runbooks are safe to run without approval:

- `disk_usage` — report disk usage for a path.
- `service_status` — report the status of a service.
- `tail_logs` — tail the last N lines of a log file.

## Workflow

1. **Identify the device.** Use `inventory_list` or `inventory_get` to find the
   device you need to inspect.
2. **Choose a read-only runbook.** Use `runbook_list` to see what is available.
3. **Run the runbook.** Use `runbook_run` with the device ID and runbook name.
4. **Interpret the result.** The output is a dry-run summary; no changes were
   made to the device.

## Safety Rules

- **Never** run a runbook with risk `medium` or `high` without explicit
  operator approval. These are not read-only.
- **Never** attempt to construct a shell command. Farwarden executors never
  use a shell; parameters are validated data.
- **Never** include secrets or credentials in any tool argument. All arguments
  are audited.
- If `runbook_run` reports `guardd unreachable`, the action was **denied**
  (fail-closed). Do not retry without operator involvement.
