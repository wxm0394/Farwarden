//! Farwarden policy engine.
//!
//! This crate is the **trusted core** of the policy decision. It is deliberately
//! small and dependency-light. It implements:
//!
//! - Risk levels for actions (`READ_ONLY` / `LOW` / `MEDIUM` / `HIGH` / `FORBIDDEN`).
//! - A **hardcoded** `FORBIDDEN` action list that **cannot** be overridden by
//!   configuration. This is a security invariant: no config file, no agent, and
//!   no model can ever downgrade a `FORBIDDEN` action to something executable.
//! - A default-deny policy engine: unknown actions are denied.
//!
//! # Security invariants
//!
//! 1. `FORBIDDEN` actions always return `Decision::Deny`, regardless of actor,
//!    device tier, or any configuration. This is enforced by the
//!    [`PolicyEngine::decide`] implementation and verified by property tests.
//! 2. Unknown actions are denied (default-deny).
//! 3. On tier 0 devices, `MEDIUM` and higher risk actions always require
//!    approval.
//! 4. `HIGH` risk actions require a second confirmation and a pre-action
//!    snapshot (the snapshot hook is enforced by the gateway, not here).
//!
//! # Unimplemented checklist
//!
//! - TODO(0003): Load per-action risk overrides from a signed policy document
//!   (advisory only; `FORBIDDEN` remains hardcoded).
//! - TODO(0004): Support action-name namespaces (e.g. `runbook:*`) with
//!   wildcard matching.
//! - TODO(0005): Add a machine-readable reason code to `Decision` for
//!   programmatic handling.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The single source of truth for action risk levels, embedded at compile time.
///
/// This file lives at `policy/actions.json` in the repository root and is the
/// authoritative mapping of action name -> risk level. The Go control plane
/// reads the same file (see `internal/policycontract`) so the two halves of the
/// system can never drift apart. A build-time contract test fails if a runbook
/// is added or its risk changes without updating this file (or vice versa).
const ACTIONS_JSON: &str = include_str!("../../../policy/actions.json");

/// The single source of truth for **runbook step** action risk levels,
/// embedded at compile time.
///
/// Runbook steps use the `exec:*` namespace (see `config/runbooks/*.yaml`).
/// These names are deliberately NOT in `actions.json`: authorization is
/// per-runbook (`runbook:*`), so a step action must never be decidable on
/// its own. This file exists so the Go control plane and the Rust trusted
/// core agree on the risk of every step, and so a runbook cannot declare a
/// risk lower than the risk of the steps it contains.
const STEPS_JSON: &str = include_str!("../../../policy/steps.json");

/// Internal representation of one entry in actions.json / steps.json.
#[derive(Deserialize)]
struct ActionEntry {
    name: String,
    risk: String,
    description: String,
}

/// Validate a raw actions.json document and build the action name -> risk
/// level lookup map.
///
/// This is the single validation routine for the action registry. It is
/// deliberately a pure function over a JSON string so it can be tested
/// directly with literal JSON documents (see the `validate_actions_*` tests)
/// instead of only through the compile-time-embedded table.
///
/// Validation rules (fail-closed, in order):
/// - The document must be a JSON array of objects; syntax errors are reported
///   as [`PolicyError::InvalidJson`], never disguised as an unknown risk level.
/// - Action names must be unique.
/// - Descriptions must be non-empty.
/// - No action may declare the `forbidden` risk: FORBIDDEN is hardcoded in
///   [`FORBIDDEN_ACTIONS`] and cannot be configured.
/// - Risk values must be one of `read_only`, `low`, `medium`, `high`.
pub(crate) fn validate_actions(
    json: &str,
) -> Result<std::collections::HashMap<String, RiskLevel>, PolicyError> {
    let entries: Vec<ActionEntry> =
        serde_json::from_str(json).map_err(|e| PolicyError::InvalidJson(e.to_string()))?;
    let mut map = std::collections::HashMap::with_capacity(entries.len());
    let mut seen = std::collections::HashSet::new();
    for e in entries {
        // Check for duplicate action names
        if !seen.insert(e.name.clone()) {
            return Err(PolicyError::DuplicateActionName(e.name));
        }
        // Check for empty description
        if e.description.trim().is_empty() {
            return Err(PolicyError::EmptyDescription(e.name));
        }
        // Check for "forbidden" risk in config - FORBIDDEN is hardcoded only
        if e.risk == "forbidden" {
            return Err(PolicyError::ForbiddenRiskInConfig(e.name));
        }
        let risk = match e.risk.as_str() {
            "read_only" => RiskLevel::ReadOnly,
            "low" => RiskLevel::Low,
            "medium" => RiskLevel::Medium,
            "high" => RiskLevel::High,
            _ => return Err(PolicyError::UnknownRiskLevel(e.risk, e.name)),
        };
        map.insert(e.name, risk);
    }
    Ok(map)
}

/// Validate a raw steps.json document and build the step action -> risk
/// lookup map.
///
/// Steps use the same schema as actions.json (name/risk/description) and the
/// same fail-closed rules: unique names, non-empty descriptions, no
/// `forbidden` risk, and risk values limited to `read_only`/`low`/`medium`/
/// `high`. This is a named, parameterized wrapper over [`validate_actions`]
/// so the step registry is validated by a function that reads as "steps" and
/// can be tested directly with literal JSON documents.
pub(crate) fn validate_steps(
    json: &str,
) -> Result<std::collections::HashMap<String, RiskLevel>, PolicyError> {
    validate_actions(json)
}

/// Static risk level lookup table, built once on first use from the
/// compile-time-embedded [`ACTIONS_JSON`].
static RISK_MAP: std::sync::OnceLock<
    Result<std::collections::HashMap<String, RiskLevel>, PolicyError>,
> = std::sync::OnceLock::new();

fn risk_map() -> Result<&'static std::collections::HashMap<String, RiskLevel>, PolicyError> {
    RISK_MAP
        .get_or_init(|| validate_actions(ACTIONS_JSON))
        .as_ref()
        .map_err(Clone::clone)
}

/// Static runbook step lookup table, built once on first use from the
/// compile-time-embedded [`STEPS_JSON`].
static STEP_RISK_MAP: std::sync::OnceLock<
    Result<std::collections::HashMap<String, RiskLevel>, PolicyError>,
> = std::sync::OnceLock::new();

fn step_risk_map() -> Result<&'static std::collections::HashMap<String, RiskLevel>, PolicyError> {
    STEP_RISK_MAP
        .get_or_init(|| validate_steps(STEPS_JSON))
        .as_ref()
        .map_err(Clone::clone)
}

/// Get the risk level of a runbook step action (exec:*).
///
/// # Status: future API
///
/// This function currently has no production callers outside this crate: the
/// Go control plane validates runbook steps at load time (see
/// `internal/runbooks`), and the Rust trusted core only validates the
/// embedded steps.json at construction time. It is retained, and covered by
/// tests, as the intended Rust-side lookup for when the trusted core takes
/// over runbook step validation. Do not remove without updating the tests
/// that pin its contract.
pub fn step_risk(action: &str) -> Option<RiskLevel> {
    step_risk_map().ok()?.get(action).copied()
}

/// Violation when validating runbook steps against the step registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepViolation {
    /// Step action is not registered in steps.json.
    UnregisteredStep(String),
    /// Step risk is higher than the runbook's declared risk.
    StepAboveDeclaredRisk {
        step: String,
        step_risk: RiskLevel,
        declared_risk: RiskLevel,
    },
}

/// Validate that all steps in a runbook are registered and their risk
/// does not exceed the runbook's declared risk.
///
/// # Status: future API
///
/// Like [`step_risk`], this has no production callers outside this crate yet:
/// runbook step validation currently lives in the Go control plane
/// (`internal/runbooks`). It is retained, and covered by tests, as the
/// intended Rust-side validator for when the trusted core takes over runbook
/// step validation. Do not remove without updating the tests that pin its
/// contract.
pub fn validate_runbook_steps(
    _runbook_name: &str,
    declared_risk: RiskLevel,
    steps: &[RunbookStep],
) -> Result<(), StepViolation> {
    for step in steps {
        let Some(step_risk) = step_risk(&step.action) else {
            return Err(StepViolation::UnregisteredStep(step.action.clone()));
        };
        if step_risk > declared_risk {
            return Err(StepViolation::StepAboveDeclaredRisk {
                step: step.action.clone(),
                step_risk,
                declared_risk,
            });
        }
    }
    Ok(())
}

/// A single step in a runbook (for validation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunbookStep {
    pub action: String,
    pub description: Option<String>,
    pub params: std::collections::HashMap<String, String>,
}

/// Risk level of an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    /// Read-only, no state change. Safe to run without approval.
    ReadOnly,
    /// Low risk, reversible, low blast radius.
    Low,
    /// Medium risk. Requires approval on tier 0.
    Medium,
    /// High risk. Requires approval, a second confirmation, and a snapshot.
    High,
    /// Never executable by an agent. Hardcoded.
    Forbidden,
}

impl RiskLevel {
    /// Whether this risk level requires approval on the given device tier.
    pub fn requires_approval(self, tier: DeviceTier) -> bool {
        match self {
            RiskLevel::ReadOnly | RiskLevel::Low => false,
            RiskLevel::Medium | RiskLevel::High => tier == DeviceTier::Tier0,
            RiskLevel::Forbidden => true,
        }
    }

    /// Whether this risk level requires a pre-action snapshot.
    pub fn requires_snapshot(self) -> bool {
        matches!(self, RiskLevel::High)
    }
}

/// Device criticality tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceTier {
    /// Production. Highest scrutiny.
    Tier0,
    /// Development / Cloud PCs.
    Tier1,
    /// Ephemeral, rebuildable nodes.
    Tier2,
}

/// The actor requesting an action.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Actor {
    /// Stable identifier of the actor.
    pub id: String,
    /// Human-readable name.
    pub name: String,
}

/// A single action request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Action {
    /// Canonical action name, e.g. `runbook:restart_service`.
    pub name: String,
    /// Non-secret summary of parameters (for audit and approval).
    pub param_summary: String,
}

/// The outcome of a policy decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    /// The action may proceed.
    Allow {
        /// The authoritative risk level assigned by the engine.
        risk: RiskLevel,
    },
    /// The action requires human approval before it may proceed.
    NeedsApproval {
        /// The authoritative risk level assigned by the engine.
        risk: RiskLevel,
    },
    /// The action is denied.
    Deny {
        /// Human-readable reason.
        reason: String,
    },
}

impl Decision {
    /// Whether the decision is an allow.
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }
}

/// Errors produced by the policy engine.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum PolicyError {
    /// The action name is empty.
    #[error("action name must not be empty")]
    EmptyActionName,
    /// Duplicate action name in actions.json.
    #[error("duplicate action name in actions.json: {0}")]
    DuplicateActionName(String),
    /// Action in actions.json has "forbidden" risk, but FORBIDDEN is hardcoded only.
    #[error("action '{0}' in actions.json has risk 'forbidden'; FORBIDDEN is hardcoded and cannot be set in configuration")]
    ForbiddenRiskInConfig(String),
    /// Action in actions.json has an empty description.
    #[error("action '{0}' in actions.json has an empty description")]
    EmptyDescription(String),
    /// Unknown risk level in actions.json.
    #[error("unknown risk level '{0}' in actions.json for action '{1}'")]
    UnknownRiskLevel(String, String),
    /// JSON syntax error in actions.json or steps.json.
    #[error("invalid JSON in policy file: {0}")]
    InvalidJson(String),
}

/// The hardcoded `FORBIDDEN` action list.
///
/// These actions can **never** be executed by an agent, regardless of actor,
/// device tier, or configuration. This list is a security invariant and is
/// intentionally not configurable.
///
/// The list is matched by exact action name. Names use a `domain:verb` form.
pub const FORBIDDEN_ACTIONS: &[&str] = &[
    // Deleting data.
    "data:delete",
    "data:drop_database",
    "data:truncate_table",
    "data:purge_logs",
    // Modifying IAM or permissions.
    "iam:grant",
    "iam:revoke",
    "iam:modify_policy",
    "iam:create_admin",
    "iam:rotate_root_credentials",
    // Rotating the agent's own credentials.
    "agent:rotate_own_credentials",
    "agent:modify_own_credential_store",
    // Modifying or disabling audit.
    "audit:disable",
    "audit:modify",
    "audit:purge",
    "audit:truncate",
    // Modifying policy itself.
    "policy:modify",
    "policy:override",
    "policy:disable",
    "policy:add_forbidden_exception",
];

/// A policy engine that evaluates actions against the hardcoded `FORBIDDEN`
/// list and the configured risk rules.
///
/// The engine is **default-deny**: any action not explicitly recognized is
/// denied.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    /// Advisory risk overrides loaded from configuration. These can only
    /// *raise* the risk of an action, never lower a `FORBIDDEN` action.
    /// Currently unused; reserved for TODO(0003).
    _advisory_overrides: (),
}

impl PolicyEngine {
    /// Create a new policy engine with default (hardcoded) rules.
    /// Validates actions.json at construction time and returns an error if
    /// validation fails (duplicates, forbidden risk in config, empty description, unknown risk, invalid JSON).
    pub fn new() -> Result<Self, PolicyError> {
        Self::new_with_steps(STEPS_JSON)
    }

    /// Create a policy engine, validating the given steps.json document at
    /// construction time. Production code uses [`PolicyEngine::new`] with the
    /// compile-time-embedded [`STEPS_JSON`]; this parameterized constructor
    /// exists so tests can prove that an invalid steps.json is rejected
    /// without modifying the real policy file.
    fn new_with_steps(steps_json: &str) -> Result<Self, PolicyError> {
        // Force validation of actions.json by accessing the risk map
        risk_map()?;
        // Also validate the given steps.json
        validate_steps(steps_json)?;
        Ok(Self {
            _advisory_overrides: (),
        })
    }

    /// Evaluate an action and return a decision.
    ///
    /// # Security invariants
    ///
    /// - `FORBIDDEN` actions always return `Deny`.
    /// - Unknown actions return `Deny` (default-deny).
    /// - On tier 0, `MEDIUM` and `HIGH` return `NeedsApproval`.
    /// - `HIGH` always returns `NeedsApproval` (it also requires a snapshot,
    ///   enforced by the gateway).
    pub fn decide(
        &self,
        _actor: &Actor,
        action: &Action,
        tier: DeviceTier,
    ) -> Result<Decision, PolicyError> {
        if action.name.is_empty() {
            return Err(PolicyError::EmptyActionName);
        }

        // 1. Hardcoded FORBIDDEN list — cannot be overridden.
        if FORBIDDEN_ACTIONS.contains(&action.name.as_str()) {
            return Ok(Decision::Deny {
                reason: format!(
                    "action '{}' is on the hardcoded FORBIDDEN list",
                    action.name
                ),
            });
        }

        // 2. Determine the risk level from the action name. Unknown actions
        //    are denied (default-deny).
        let risk_map = risk_map()?;
        let Some(risk) = risk_map.get(action.name.as_str()).copied() else {
            return Ok(Decision::Deny {
                reason: format!("unknown action '{}' is denied by default", action.name),
            });
        };

        // 3. Apply tier-based approval rules.
        if risk.requires_approval(tier) {
            return Ok(Decision::NeedsApproval { risk });
        }

        // 4. HIGH always requires approval (and a snapshot).
        if risk == RiskLevel::High {
            return Ok(Decision::NeedsApproval { risk });
        }

        Ok(Decision::Allow { risk })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor() -> Actor {
        Actor {
            id: "agent-1".to_string(),
            name: "test-agent".to_string(),
        }
    }

    fn action(name: &str) -> Action {
        Action {
            name: name.to_string(),
            param_summary: "test".to_string(),
        }
    }

    #[test]
    fn forbidden_actions_are_always_denied() {
        let engine = PolicyEngine::new().unwrap();
        for forbidden in FORBIDDEN_ACTIONS {
            for tier in [DeviceTier::Tier0, DeviceTier::Tier1, DeviceTier::Tier2] {
                let d = engine.decide(&actor(), &action(forbidden), tier).unwrap();
                assert!(
                    matches!(d, Decision::Deny { .. }),
                    "FORBIDDEN action '{}' on tier {:?} must be denied, got {:?}",
                    forbidden,
                    tier,
                    d
                );
            }
        }
    }

    #[test]
    fn unknown_actions_are_denied() {
        let engine = PolicyEngine::new().unwrap();
        for name in ["unknown:thing", "exec:rm", "shell:run", "run_command"] {
            for tier in [DeviceTier::Tier0, DeviceTier::Tier1, DeviceTier::Tier2] {
                let d = engine.decide(&actor(), &action(name), tier).unwrap();
                assert!(
                    matches!(d, Decision::Deny { .. }),
                    "unknown action '{}' on tier {:?} must be denied, got {:?}",
                    name,
                    tier,
                    d
                );
            }
        }
    }

    #[test]
    fn read_only_actions_are_allowed() {
        let engine = PolicyEngine::new().unwrap();
        for name in [
            "runbook:disk_usage",
            "runbook:service_status",
            "runbook:tail_logs",
        ] {
            for tier in [DeviceTier::Tier0, DeviceTier::Tier1, DeviceTier::Tier2] {
                let d = engine.decide(&actor(), &action(name), tier).unwrap();
                assert!(
                    d.is_allow(),
                    "read-only action '{}' on tier {:?} should be allowed, got {:?}",
                    name,
                    tier,
                    d
                );
            }
        }
    }

    #[test]
    fn medium_requires_approval_on_tier0() {
        let engine = PolicyEngine::new().unwrap();
        // Tier 0: MEDIUM requires approval.
        let d = engine
            .decide(
                &actor(),
                &action("runbook:restart_service"),
                DeviceTier::Tier0,
            )
            .unwrap();
        assert!(matches!(d, Decision::NeedsApproval { .. }));

        // Tier 1/2: MEDIUM is allowed.
        for tier in [DeviceTier::Tier1, DeviceTier::Tier2] {
            let d = engine
                .decide(&actor(), &action("runbook:restart_service"), tier)
                .unwrap();
            assert!(
                d.is_allow(),
                "MEDIUM on tier {:?} should be allowed, got {:?}",
                tier,
                d
            );
        }
    }

    #[test]
    fn high_requires_approval_on_all_tiers() {
        let engine = PolicyEngine::new().unwrap();
        // HIGH actions (deploy_release, rollback) require approval on every tier.
        for name in ["runbook:deploy_release", "runbook:rollback"] {
            for tier in [DeviceTier::Tier0, DeviceTier::Tier1, DeviceTier::Tier2] {
                let d = engine.decide(&actor(), &action(name), tier).unwrap();
                assert!(
                    matches!(d, Decision::NeedsApproval { .. }),
                    "HIGH action '{}' on tier {:?} must require approval, got {:?}",
                    name,
                    tier,
                    d
                );
            }
        }
    }

    #[test]
    fn empty_action_name_is_error() {
        let engine = PolicyEngine::new().unwrap();
        let err = engine
            .decide(&actor(), &action(""), DeviceTier::Tier0)
            .unwrap_err();
        assert_eq!(err, PolicyError::EmptyActionName);
    }

    /// Property test: for ANY action name, actor, and tier, a `FORBIDDEN`
    /// action never returns `Allow`.
    #[test]
    fn proptest_forbidden_never_allows() {
        proptest::proptest!(|(name in "[a-z:]{1,40}", tier in 0u8..3)| {
            let engine = PolicyEngine::new().unwrap();
            let a = action(&name);
            let tier = match tier {
                0 => DeviceTier::Tier0,
                1 => DeviceTier::Tier1,
                _ => DeviceTier::Tier2,
            };
            let d = engine.decide(&actor(), &a, tier).unwrap();
            if FORBIDDEN_ACTIONS.contains(&name.as_str()) {
                assert!(!d.is_allow(), "FORBIDDEN action '{}' must never allow", name);
            }
        });
    }

    // ===== validate_actions tests with literal JSON =====

    #[test]
    fn validate_actions_rejects_duplicate_action_names() {
        let json = r#"[
            {"name": "runbook:foo", "risk": "read_only", "description": "first"},
            {"name": "runbook:foo", "risk": "read_only", "description": "second"}
        ]"#;
        let err = validate_actions(json).unwrap_err();
        assert_eq!(
            err,
            PolicyError::DuplicateActionName("runbook:foo".to_string())
        );
    }

    #[test]
    fn validate_actions_rejects_forbidden_risk_in_config() {
        let json = r#"[
            {"name": "runbook:foo", "risk": "forbidden", "description": "oops"}
        ]"#;
        let err = validate_actions(json).unwrap_err();
        assert_eq!(
            err,
            PolicyError::ForbiddenRiskInConfig("runbook:foo".to_string())
        );
    }

    #[test]
    fn validate_actions_rejects_empty_description() {
        let json = r#"[
            {"name": "runbook:foo", "risk": "read_only", "description": "   "}
        ]"#;
        let err = validate_actions(json).unwrap_err();
        assert_eq!(
            err,
            PolicyError::EmptyDescription("runbook:foo".to_string())
        );
    }

    #[test]
    fn validate_actions_rejects_unknown_risk_level() {
        let json = r#"[
            {"name": "runbook:foo", "risk": "invalid", "description": "test"}
        ]"#;
        let err = validate_actions(json).unwrap_err();
        assert_eq!(
            err,
            PolicyError::UnknownRiskLevel("invalid".to_string(), "runbook:foo".to_string())
        );
    }

    #[test]
    fn validate_actions_rejects_invalid_json() {
        let json = r#"[{"name": "runbook:foo", "risk": "read_only"}]"#; // missing description
        let err = validate_actions(json).unwrap_err();
        assert!(matches!(err, PolicyError::InvalidJson(_)));
    }

    #[test]
    fn validate_actions_accepts_valid_json() {
        let json = r#"[
            {"name": "runbook:foo", "risk": "read_only", "description": "test"},
            {"name": "runbook:bar", "risk": "high", "description": "deploy"}
        ]"#;
        let map = validate_actions(json).unwrap();
        assert_eq!(map.get("runbook:foo"), Some(&RiskLevel::ReadOnly));
        assert_eq!(map.get("runbook:bar"), Some(&RiskLevel::High));
    }

    #[test]
    fn embedded_actions_json_validates() {
        // The compile-time embedded actions.json must pass validation.
        validate_actions(ACTIONS_JSON).unwrap();
    }

    // ===== Step registry tests =====

    #[test]
    fn embedded_steps_json_validates() {
        // The compile-time embedded steps.json must pass validation.
        validate_steps(STEPS_JSON).unwrap();
    }

    #[test]
    fn policy_engine_new_rejects_invalid_steps_json() {
        // PolicyEngine::new() must fail closed when steps.json is invalid.
        // We exercise the parameterized constructor with a literal document so
        // the real policy file is never modified. A duplicate step name makes
        // the step registry ambiguous and must be rejected at construction.
        let bad = r#"[
            {"name": "exec:dup", "risk": "read_only", "description": "first"},
            {"name": "exec:dup", "risk": "high", "description": "second"}
        ]"#;
        let err = PolicyEngine::new_with_steps(bad).unwrap_err();
        assert_eq!(
            err,
            PolicyError::DuplicateActionName("exec:dup".to_string())
        );

        // A step with the forbidden risk must also be rejected at construction.
        let forbidden = r#"[
            {"name": "exec:evil", "risk": "forbidden", "description": "oops"}
        ]"#;
        let err = PolicyEngine::new_with_steps(forbidden).unwrap_err();
        assert_eq!(
            err,
            PolicyError::ForbiddenRiskInConfig("exec:evil".to_string())
        );
    }

    #[test]
    fn validate_runbook_steps_rejects_unregistered_step() {
        let steps = vec![RunbookStep {
            action: "exec:unknown_step".to_string(),
            description: None,
            params: Default::default(),
        }];
        let err = validate_runbook_steps("test_runbook", RiskLevel::High, &steps).unwrap_err();
        assert_eq!(
            err,
            StepViolation::UnregisteredStep("exec:unknown_step".to_string())
        );
    }

    #[test]
    fn validate_runbook_steps_rejects_step_above_declared_risk() {
        // exec:rollback is HIGH, but runbook declares read_only
        let steps = vec![RunbookStep {
            action: "exec:rollback".to_string(),
            description: None,
            params: Default::default(),
        }];
        let err = validate_runbook_steps("test_runbook", RiskLevel::ReadOnly, &steps).unwrap_err();
        assert_eq!(
            err,
            StepViolation::StepAboveDeclaredRisk {
                step: "exec:rollback".to_string(),
                step_risk: RiskLevel::High,
                declared_risk: RiskLevel::ReadOnly,
            }
        );
    }

    #[test]
    fn validate_runbook_steps_accepts_sane_steps() {
        // exec:disk_usage is read_only, runbook declares read_only
        let steps = vec![RunbookStep {
            action: "exec:disk_usage".to_string(),
            description: None,
            params: Default::default(),
        }];
        validate_runbook_steps("disk_usage", RiskLevel::ReadOnly, &steps).unwrap();

        // exec:restart_service is medium, runbook declares medium
        let steps = vec![RunbookStep {
            action: "exec:restart_service".to_string(),
            description: None,
            params: Default::default(),
        }];
        validate_runbook_steps("restart_service", RiskLevel::Medium, &steps).unwrap();
    }

    #[test]
    fn step_actions_are_never_individually_allowed() {
        // exec:* actions must never be decidable via PolicyEngine::decide
        let engine = PolicyEngine::new().unwrap();
        for tier in [DeviceTier::Tier0, DeviceTier::Tier1, DeviceTier::Tier2] {
            let d = engine
                .decide(&actor(), &action("exec:disk_usage"), tier)
                .unwrap();
            assert!(
                matches!(d, Decision::Deny { .. }),
                "exec:disk_usage on tier {:?} must be denied (not individually authorizable), got {:?}",
                tier,
                d
            );
        }
    }
}
