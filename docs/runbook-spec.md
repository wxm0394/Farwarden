# Farwarden Runbook Specification

This document specifies the runbook format used by the Farwarden control plane.
Runbooks are **data, not code**: they are declarative YAML files that reference
named actions. No runbook step may contain a shell command.

## Format

```yaml
name: <runbook_name>
description: <human-readable summary>
risk: <read_only | low | medium | high | forbidden>
steps:
  - action: <namespace:verb>
    description: <optional step description>
    params:
      <key>: <value>
```

## Fields

### `name` (required)

The unique runbook name. Must match `[a-z0-9][a-z0-9_-]*`. Duplicate names
across the runbooks directory are rejected.

### `description` (required)

A human-readable summary of what the runbook does. Must be non-empty and
printable.

### `risk` (required)

The declared risk level of the runbook as a whole. Must be one of:
`read_only`, `low`, `medium`, `high`, `forbidden`.

The authoritative risk is re-derived by guardd; this field is advisory.

### `steps` (required)

An ordered list of steps. A runbook must have at least one step.

#### `action` (required)

The canonical action name. Must match `[a-z][a-z0-9_]*:[a-z][a-z0-9_]*`
(namespace:verb). This references a named action that the executor layer knows
how to perform. It is **never** a shell command.

#### `description` (optional)

A human-readable explanation of the step.

#### `params` (optional)

A map of string parameters for the action. Values are validated by the
executor for the action. No value may contain control characters (`\x00`, `\n`,
`\r`). Values are treated as opaque, validated data and are **never**
interpolated into a shell command.

## Validation

Runbooks are parsed strictly. Any invalid field is an error, so a malformed
runbook can never silently produce a bad action. Validation checks:

- Name matches the regex.
- Description is non-empty and printable.
- Risk is one of the allowed values.
- At least one step.
- Each action matches the `namespace:verb` regex.
- Each param key is non-empty.
- Each param value has no control characters.
- **Each step action is registered in `policy/steps.json`.** An unregistered
  step is a hard error, never a skip: a step with no graded risk could be
  executed without any policy covering it.
- **No step may be riskier than the runbook that declares it.** A `read_only`
  runbook cannot contain an `exec:rollback` (high) step.

Both checks run at load time, in the shared loader used by the CLI and the
gateway, so a violating runbook can never reach execution.

## Example

```yaml
name: disk_usage
description: "Report disk usage for a given path"
risk: read_only
steps:
  - action: exec:disk_usage
    description: "Check disk usage"
    params:
      path: "/var"
```

## Security Properties

- **No shell**: Runbook steps reference named actions, never shell commands.
- **Strict validation**: Malformed runbooks are rejected at load time.
- **Risk-graded**: Each runbook declares a risk; guardd enforces approval
  based on device tier.
- **Audited**: Every step execution is appended to the audit chain.

## Built-in Runbooks

The scaffold ships with these runbooks in `config/runbooks/`:

| Runbook | Risk | Action |
|---------|------|--------|
| `disk_usage` | read_only | `exec:disk_usage` |
| `service_status` | read_only | `exec:service_status` |
| `tail_logs` | read_only | `exec:tail_logs` |
| `restart_service` | medium | `exec:restart_service` |
| `deploy_release` | high | `exec:deploy_release` |
| `rollback` | high | `exec:rollback` |
