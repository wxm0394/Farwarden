// Package policy embeds the single source of truth for action and runbook
// step risk levels at build time.
//
// The two JSON files in this directory are the authoritative mappings:
//
//   - actions.json: action name -> risk level for authorization actions
//     ("runbook:*"). The Rust trusted core embeds the same file with
//     include_str! (see crates/fw-policy/src/lib.rs), so the Go control plane
//     and the Rust core can never drift apart.
//   - steps.json: runbook step action name -> risk level for "exec:*" steps.
//     Step actions are deliberately NOT authorizable on their own; the registry
//     exists so a runbook cannot declare a risk lower than the risk of the
//     steps it contains.
//
// Embedding the files with //go:embed means the control plane never has to
// locate them on the filesystem at runtime. This is what lets the CLI and the
// gateway load runbooks correctly regardless of the working directory (e.g.
// under systemd without a WorkingDirectory, or inside a container image that
// only ships the binary).
package policy

import _ "embed"

// ActionsJSON is the raw bytes of policy/actions.json.
//
//go:embed actions.json
var ActionsJSON []byte

// StepsJSON is the raw bytes of policy/steps.json.
//
//go:embed steps.json
var StepsJSON []byte
