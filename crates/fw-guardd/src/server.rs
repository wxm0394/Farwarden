//! gRPC service implementation for `farwarden-guardd`.
//!
//! This module wires together the policy engine, audit store, credential
//! broker, killswitch, inventory, and approval state machine behind the v2
//! gRPC contract. It is served over a local Unix domain socket with mode
//! `0600`, and every connection is verified via `SO_PEERCRED`.
//!
//! # v2 security invariants
//!
//! - **Device tier is authoritative**: `Decide`/`RequestApproval`/
//!   `IssueCredential` carry a `device_id`; guardd resolves the tier from its
//!   own `--inventory`. A client can never escalate by claiming a production
//!   tier, and unknown devices are rejected.
//! - **No generic append**: the caller may only report execution phases for a
//!   `credential_id` guardd actually issued. guardd decides the event type and
//!   source, so a client cannot forge audit records.
//! - **Single-use approvals**: `IssueCredential` marks the approval `Consumed`;
//!   re-issuance is rejected.
//! - **Admin split**: `SetKillswitch` lives only on `AdminService`, served on a
//!   second admin socket restricted to a single admin uid.
//! - **Canonical JSON payloads**: audit payloads are built with `serde_json`
//!   (no `format!`), so the audit chain is deterministic and tamper-evident.

#![forbid(unsafe_code)]

use crate::approval::{ApprovalError, ApprovalStateMachine, ApprovalStatus};
use crate::guard;
use crate::inventory::{Inventory, InventoryError};
use crate::killswitch::KillswitchStore;
use crate::peer;
use crate::ssh_ca::SshCa;
use fw_audit::AuditStore;
use fw_creds::{CredentialBroker, DummyBroker};
use fw_policy::{Action, Actor, Decision, DeviceTier, PolicyEngine, RiskLevel};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use tonic::{Request, Response, Status};

/// State guardd tracks for a credential it has issued, used to validate
/// `ReportExecution` so only guardd-issued credentials can report, and so each
/// credential can report each phase at most once, in order.
#[derive(Debug, Clone)]
struct IssuedCredentialState {
    /// The action the credential was issued for.
    action_name: String,
    /// Unix timestamp (seconds) when the credential expires.
    expires_at: i64,
    /// Whether the `start` phase has been reported.
    has_started: bool,
    /// Whether the `finish` phase has been reported.
    has_finished: bool,
}

/// The guardd service implementation, served on the gateway socket.
#[derive(Clone)]
pub struct GuardService {
    policy: Arc<PolicyEngine>,
    audit: Arc<Mutex<AuditStore>>,
    creds: Arc<DummyBroker>,
    killswitch: Arc<Mutex<KillswitchStore>>,
    approvals: Arc<Mutex<ApprovalStateMachine>>,
    inventory: Arc<Inventory>,
    /// Credential ids guardd has issued, mapped to their state. Used to
    /// validate `ReportExecution` so only guardd-issued credentials can report.
    issued_credentials: Arc<Mutex<HashMap<String, IssuedCredentialState>>>,
    /// The UID allowed to connect (the gateway user).
    allowed_uid: u32,
    /// Approval TTL in seconds.
    approval_ttl_seconds: u64,
    /// SSH CA instance if configured.
    ssh_ca: Option<Arc<SshCa>>,
}

impl GuardService {
    /// Create a new service without an approval HMAC key (approvals fail closed).
    pub fn new(
        audit: AuditStore,
        killswitch: KillswitchStore,
        inventory: Inventory,
        allowed_uid: u32,
        approval_ttl_seconds: u64,
    ) -> Result<Self, fw_policy::PolicyError> {
        let policy = PolicyEngine::new()?;
        Ok(Self {
            policy: Arc::new(policy),
            audit: Arc::new(Mutex::new(audit)),
            creds: Arc::new(DummyBroker::new(300)),
            killswitch: Arc::new(Mutex::new(killswitch)),
            approvals: Arc::new(Mutex::new(ApprovalStateMachine::new())),
            inventory: Arc::new(inventory),
            issued_credentials: Arc::new(Mutex::new(HashMap::new())),
            allowed_uid,
            approval_ttl_seconds,
            ssh_ca: None,
        })
    }

    /// Set the SSH CA instance for signing short-lived certificates.
    pub fn with_ssh_ca(mut self, ssh_ca: SshCa) -> Self {
        self.ssh_ca = Some(Arc::new(ssh_ca));
        self
    }

    /// Configure the HMAC-SHA256 verification key for approval credentials.
    pub fn with_approval_hmac_key(self, key: Vec<u8>) -> Result<Self, ApprovalError> {
        let sm = ApprovalStateMachine::with_hmac_key(key)?;
        Ok(Self {
            approvals: Arc::new(Mutex::new(sm)),
            ..self
        })
    }

    fn lock_audit(&self) -> MutexGuard<'_, AuditStore> {
        self.audit.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_killswitch(&self) -> MutexGuard<'_, KillswitchStore> {
        self.killswitch.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_approvals(&self) -> MutexGuard<'_, ApprovalStateMachine> {
        self.approvals.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_issued(&self) -> MutexGuard<'_, HashMap<String, IssuedCredentialState>> {
        self.issued_credentials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Shared reference to the audit store, for constructing the AdminService.
    pub fn audit_arc(&self) -> Arc<Mutex<AuditStore>> {
        self.audit.clone()
    }

    /// Shared reference to the killswitch store, for constructing the AdminService.
    pub fn killswitch_arc(&self) -> Arc<Mutex<KillswitchStore>> {
        self.killswitch.clone()
    }

    /// Verify the peer UID of the incoming request's connection.
    ///
    /// tonic does not expose the raw socket here directly; the authoritative
    /// peer check is performed at the transport layer (see `main.rs`), which
    /// verifies `SO_PEERCRED` on every accepted connection before any RPC is
    /// processed. This method is a no-op placeholder for a future
    /// metadata-based check (TODO(0019)).
    fn check_peer(&self) -> Result<(), Status> {
        Ok(())
    }

    /// Resolve a device id to a policy tier from guardd's own inventory.
    ///
    /// Unknown devices are rejected (fail-closed), never defaulted to a
    /// permissive tier.
    fn tier_for_device(&self, device_id: &str) -> Result<DeviceTier, Status> {
        self.inventory.tier_for(device_id).map_err(|e| match e {
            InventoryError::UnknownDevice(id) => {
                Status::permission_denied(format!("unknown device '{id}'"))
            }
            other => Status::invalid_argument(other.to_string()),
        })
    }

    /// Map a policy decision to a gRPC decision message.
    fn to_decision(&self, decision: &Decision) -> guard::Decision {
        match decision {
            Decision::Allow { risk } => guard::Decision {
                verdict: guard::decision::Verdict::Allow as i32,
                reason: "allowed".to_string(),
                approval_id: String::new(),
                request_hash: String::new(),
                effective_risk: risk_to_proto(*risk),
            },
            Decision::NeedsApproval { risk } => guard::Decision {
                verdict: guard::decision::Verdict::NeedsApproval as i32,
                reason: "needs approval".to_string(),
                approval_id: String::new(),
                request_hash: String::new(),
                effective_risk: risk_to_proto(*risk),
            },
            Decision::Deny { reason } => guard::Decision {
                verdict: guard::decision::Verdict::Deny as i32,
                reason: reason.clone(),
                approval_id: String::new(),
                request_hash: String::new(),
                effective_risk: risk_to_proto(RiskLevel::Forbidden),
            },
        }
    }

    /// Whether the killswitch blocks the given risk level.
    fn killswitch_blocks(&self, risk: RiskLevel) -> bool {
        self.lock_killswitch().is_enabled() && risk != RiskLevel::ReadOnly
    }

    /// Apply killswitch override to non-read-only `Allow` and `NeedsApproval` decisions.
    fn apply_killswitch(&self, decision: Decision) -> (Decision, Option<RiskLevel>) {
        match decision {
            Decision::Allow { risk } | Decision::NeedsApproval { risk }
                if self.killswitch_blocks(risk) =>
            {
                (
                    Decision::Deny {
                        reason: "killswitch is enabled".to_string(),
                    },
                    Some(risk),
                )
            }
            other => (other, None),
        }
    }

    /// Append a canonical-JSON audit record. The payload is built with
    /// `serde_json` so the audit chain is deterministic (no `format!`).
    fn audit_json(
        &self,
        event_type: &str,
        fields: serde_json::Value,
        request_hash: Option<&str>,
    ) -> Result<fw_audit::AuditRecord, Status> {
        let payload = serde_json::to_string(&fields)
            .map_err(|e| Status::internal(format!("failed to serialize audit payload: {e}")))?;
        self.lock_audit()
            .append(event_type, &payload, request_hash)
            .map_err(|e| Status::internal(e.to_string()))
    }
}

fn risk_to_proto(risk: RiskLevel) -> i32 {
    match risk {
        RiskLevel::ReadOnly => guard::RiskLevel::ReadOnly as i32,
        RiskLevel::Low => guard::RiskLevel::Low as i32,
        RiskLevel::Medium => guard::RiskLevel::Medium as i32,
        RiskLevel::High => guard::RiskLevel::High as i32,
        RiskLevel::Forbidden => guard::RiskLevel::Forbidden as i32,
    }
}

fn action_to_policy(action: &guard::Action) -> Action {
    Action {
        name: action.name.clone(),
        param_summary: action.param_summary.clone(),
    }
}

fn actor_to_policy(actor: &guard::Actor) -> Actor {
    Actor {
        id: actor.id.clone(),
        name: actor.name.clone(),
    }
}

#[tonic::async_trait]
impl guard::guard_service_server::GuardService for GuardService {
    async fn decide(
        &self,
        request: Request<guard::DecideRequest>,
    ) -> Result<Response<guard::DecideResponse>, Status> {
        self.check_peer()?;
        let req = request.into_inner();
        let action = action_to_policy(&req.action.clone().unwrap_or_default());
        let actor = actor_to_policy(&req.actor.clone().unwrap_or_default());
        // Resolve the tier from guardd's own inventory; never trust the client.
        let tier = self.tier_for_device(&req.device_id)?;

        let raw_decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        // Killswitch: block all non-read-only actions (both Allow and NeedsApproval).
        let (decision, overridden_risk) = self.apply_killswitch(raw_decision);

        // Audit every decision, including killswitch blocks, as canonical JSON.
        self.audit_json(
            "decision",
            json!({
                "actor": actor.id,
                "action": action.name,
                "device_id": req.device_id,
                "tier": tier as i32,
                "verdict": format!("{:?}", decision),
            }),
            None,
        )?;

        let mut proto_decision = self.to_decision(&decision);
        if let Some(risk) = overridden_risk {
            proto_decision.effective_risk = risk_to_proto(risk);
        }

        Ok(Response::new(guard::DecideResponse {
            decision: Some(proto_decision),
        }))
    }

    async fn request_approval(
        &self,
        request: Request<guard::RequestApprovalRequest>,
    ) -> Result<Response<guard::RequestApprovalResponse>, Status> {
        self.check_peer()?;
        let req = request.into_inner();
        let action = action_to_policy(&req.action.clone().unwrap_or_default());
        let actor = actor_to_policy(&req.actor.clone().unwrap_or_default());
        let tier = self.tier_for_device(&req.device_id)?;

        let raw_decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        // Killswitch blocks opening approval flows for non-read-only actions.
        let (decision, overridden_risk) = self.apply_killswitch(raw_decision);
        if let Some(risk) = overridden_risk {
            self.audit_json(
                "decision",
                json!({
                    "actor": actor.id,
                    "action": action.name,
                    "device_id": req.device_id,
                    "tier": tier as i32,
                    "verdict": format!("{:?}", decision),
                }),
                None,
            )?;
            let mut proto_decision = self.to_decision(&decision);
            proto_decision.effective_risk = risk_to_proto(risk);
            return Ok(Response::new(guard::RequestApprovalResponse {
                decision: Some(proto_decision),
            }));
        }

        // Only open an approval flow if the action actually needs approval.
        if !matches!(decision, Decision::NeedsApproval { .. }) {
            return Ok(Response::new(guard::RequestApprovalResponse {
                decision: Some(self.to_decision(&decision)),
            }));
        }

        // Compute a request hash binding the approval to this exact request.
        let request_hash = sha256_hex(&format!(
            "{}|{}|{}|{}",
            actor.id, action.name, action.param_summary, tier as i32
        ));

        // Enforce the pending cap (Req4). On overflow, return a denied decision.
        let flow = match self.lock_approvals().try_open_scoped(
            &request_hash,
            &action.name,
            &req.device_id,
            tier as i32,
            self.approval_ttl_seconds,
        ) {
            Ok(flow) => flow,
            Err(ApprovalError::TooManyPending(max)) => {
                let mut d = self.to_decision(&Decision::Deny {
                    reason: format!("too many pending approvals (max {max})"),
                });
                d.effective_risk = risk_to_proto(RiskLevel::High);
                return Ok(Response::new(guard::RequestApprovalResponse {
                    decision: Some(d),
                }));
            }
            Err(_) => {
                return Err(Status::internal("failed to open approval flow"));
            }
        };

        let mut d = self.to_decision(&decision);
        d.approval_id = flow.id.clone();
        d.request_hash = request_hash;

        // Audit the approval request as canonical JSON.
        self.audit_json(
            "approval_request",
            json!({
                "actor": actor.id,
                "action": action.name,
                "device_id": req.device_id,
                "approval_id": flow.id,
            }),
            None,
        )?;

        Ok(Response::new(guard::RequestApprovalResponse {
            decision: Some(d),
        }))
    }

    async fn approve(
        &self,
        request: Request<guard::ApproveRequest>,
    ) -> Result<Response<guard::ApproveResponse>, Status> {
        self.check_peer()?;
        let req = request.into_inner();
        let credential = req.credential.unwrap_or_default();
        let now = now_secs();

        let result = self.lock_approvals().approve_with_nonce(
            &req.approval_id,
            &credential.token,
            &credential.nonce,
            now,
        );

        match result {
            Ok(flow) => {
                self.audit_json(
                    "approval",
                    json!({
                        "approval_id": flow.id,
                        "status": "approved",
                    }),
                    None,
                )?;
                Ok(Response::new(guard::ApproveResponse {
                    approved: true,
                    reason: "approved".to_string(),
                }))
            }
            Err(e) => {
                self.audit_json(
                    "approval",
                    json!({
                        "approval_id": req.approval_id,
                        "status": "rejected",
                        "reason": e.to_string(),
                    }),
                    None,
                )?;
                Ok(Response::new(guard::ApproveResponse {
                    approved: false,
                    reason: e.to_string(),
                }))
            }
        }
    }

    async fn report_execution(
        &self,
        request: Request<guard::ReportExecutionRequest>,
    ) -> Result<Response<guard::ReportExecutionResponse>, Status> {
        self.check_peer()?;
        let req = request.into_inner();

        if req.summary.len() > 4096 {
            return Err(Status::invalid_argument(
                "summary exceeds maximum length of 4096 bytes",
            ));
        }

        let now = now_secs();
        let mut issued = self.lock_issued();
        // Clean credential table on expiration
        issued.retain(|_, state| state.expires_at >= now);

        let state = issued.get_mut(&req.credential_id).ok_or_else(|| {
            Status::permission_denied(format!(
                "credential '{}' was not issued by guardd",
                req.credential_id
            ))
        })?;

        match req.phase.as_str() {
            "start" => {
                if state.has_started {
                    return Err(Status::failed_precondition(
                        "phase 'start' already reported",
                    ));
                }
                if state.has_finished {
                    return Err(Status::failed_precondition(
                        "cannot report 'start' after 'finish'",
                    ));
                }
                state.has_started = true;
            }
            "finish" => {
                if !state.has_started {
                    return Err(Status::failed_precondition(
                        "phase 'finish' requires prior 'start'",
                    ));
                }
                if state.has_finished {
                    return Err(Status::failed_precondition(
                        "phase 'finish' already reported",
                    ));
                }
                state.has_finished = true;
            }
            _ => {
                return Err(Status::invalid_argument(format!(
                    "invalid execution phase '{}'",
                    req.phase
                )));
            }
        }
        let action_name = state.action_name.clone();

        // guardd decides the event type and source; the caller cannot forge them.
        let event_type = if req.ok {
            "execution_success"
        } else {
            "execution_failure"
        };
        let record = self.audit_json(
            event_type,
            json!({
                "credential_id": req.credential_id,
                "action": action_name,
                "phase": req.phase,
                "ok": req.ok,
                "summary": req.summary,
            }),
            None,
        )?;

        Ok(Response::new(guard::ReportExecutionResponse {
            index: record.index,
            record_hash: record.record_hash,
        }))
    }

    async fn verify_chain(
        &self,
        request: Request<guard::VerifyChainRequest>,
    ) -> Result<Response<guard::VerifyChainResponse>, Status> {
        self.check_peer()?;
        let _ = request.into_inner();
        match self.lock_audit().verify() {
            Ok(count) => Ok(Response::new(guard::VerifyChainResponse {
                valid: true,
                record_count: count,
                first_broken_index: 0,
                reason: "ok".to_string(),
            })),
            Err(e) => {
                let (index, reason) = match &e {
                    fw_audit::AuditError::ChainBroken { index, reason } => (*index, reason.clone()),
                    other => (0, other.to_string()),
                };
                Ok(Response::new(guard::VerifyChainResponse {
                    valid: false,
                    record_count: 0,
                    first_broken_index: index,
                    reason,
                }))
            }
        }
    }

    async fn issue_credential(
        &self,
        request: Request<guard::IssueCredentialRequest>,
    ) -> Result<Response<guard::IssueCredentialResponse>, Status> {
        self.check_peer()?;
        let req = request.into_inner();

        let action = Action {
            name: req.action_name.clone(),
            param_summary: String::new(),
        };
        let actor = Actor {
            id: "gateway".to_string(),
            name: "gateway".to_string(),
        };
        // Resolve the tier from guardd's own inventory.
        let tier = self.tier_for_device(&req.device_id)?;
        let decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let (decision, _) = self.apply_killswitch(decision);
        if matches!(decision, Decision::Deny { .. }) {
            if let Decision::Deny { reason } = decision {
                return Err(Status::permission_denied(reason));
            }
        }

        let needs_approval = matches!(decision, Decision::NeedsApproval { .. });
        if needs_approval && req.approval_id.is_empty() {
            return Err(Status::permission_denied(
                "approval_id is required for actions needing approval",
            ));
        }

        let details = self
            .inventory
            .device_details(&req.device_id)
            .map_err(|e| match e {
                InventoryError::UnknownDevice(d) => {
                    Status::permission_denied(format!("unknown device '{d}'"))
                }
                other => Status::invalid_argument(other.to_string()),
            })?;

        // Read-only operations become SSH commands scoped to per-device whitelisted parameters.
        // guardd validates param_name against the device inventory whitelist and constructs the force-command.
        let (force_command, signed_ssh_cert) = if req.ssh_public_key.is_empty() {
            (String::new(), Vec::new())
        } else {
            let command = match req.action_name.as_str() {
                "runbook:disk_usage" => {
                    let param = if !req.param_name.is_empty() {
                        req.param_name.as_str()
                    } else if details.allowed_mounts.contains(&"/var".to_string()) {
                        "/var"
                    } else if let Some(first) = details.allowed_mounts.first() {
                        first.as_str()
                    } else {
                        return Err(Status::permission_denied(
                            "device has no allowed mounts for disk_usage",
                        ));
                    };
                    if !details.allowed_mounts.contains(&param.to_string()) {
                        return Err(Status::permission_denied(format!(
                            "mount point '{param}' is not in allowed_mounts whitelist for device '{}'",
                            req.device_id
                        )));
                    }
                    format!("/usr/local/bin/fw-wrapper disk_usage {param}")
                }
                "runbook:service_status" => {
                    let param = if !req.param_name.is_empty() {
                        req.param_name.as_str()
                    } else if details.allowed_services.contains(&"nginx".to_string()) {
                        "nginx"
                    } else if let Some(first) = details.allowed_services.first() {
                        first.as_str()
                    } else {
                        return Err(Status::permission_denied(
                            "device has no allowed services for service_status",
                        ));
                    };
                    if !details.allowed_services.contains(&param.to_string()) {
                        return Err(Status::permission_denied(format!(
                            "service '{param}' is not in allowed_services whitelist for device '{}'",
                            req.device_id
                        )));
                    }
                    format!("/usr/local/bin/fw-wrapper service_status {param}")
                }
                "runbook:tail_logs" => {
                    let param = if !req.param_name.is_empty() {
                        req.param_name.as_str()
                    } else if details
                        .allowed_log_paths
                        .contains(&"/var/log/nginx/access.log".to_string())
                    {
                        "/var/log/nginx/access.log"
                    } else if let Some(first) = details.allowed_log_paths.first() {
                        first.as_str()
                    } else {
                        return Err(Status::permission_denied(
                            "device has no allowed log paths for tail_logs",
                        ));
                    };
                    if !details.allowed_log_paths.contains(&param.to_string()) {
                        return Err(Status::permission_denied(format!(
                            "log path '{param}' is not in allowed_log_paths whitelist for device '{}'",
                            req.device_id
                        )));
                    }
                    format!("/usr/local/bin/fw-wrapper tail_logs {param} 50")
                }
                _ => {
                    return Err(Status::permission_denied(
                        "action has no read-only SSH operation",
                    ))
                }
            };
            let ca = self
                .ssh_ca
                .as_ref()
                .ok_or_else(|| Status::failed_precondition("SSH CA is not configured on guardd"))?;
            let cert = ca
                .issue_certificate(
                    &req.ssh_public_key,
                    &req.device_id,
                    &command,
                    req.ttl_seconds,
                )
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            (command, cert)
        };

        let mut consumed_approval_id = None;
        if !req.approval_id.is_empty() {
            let now = now_secs();
            let mut approvals = self.lock_approvals();
            let flow = approvals.get(&req.approval_id).ok_or_else(|| {
                Status::permission_denied(format!("approval flow '{}' not found", req.approval_id))
            })?;
            if flow.status != ApprovalStatus::Approved {
                return Err(Status::permission_denied(format!(
                    "approval flow '{}' is not approved",
                    req.approval_id
                )));
            }
            if flow.is_expired_at(now) {
                return Err(Status::permission_denied(format!(
                    "approval flow '{}' has expired",
                    req.approval_id
                )));
            }
            if !flow.action_name.is_empty() && flow.action_name != req.action_name {
                return Err(Status::permission_denied(
                    "approval flow action does not match requested action",
                ));
            }
            if !flow.device_id.is_empty() && flow.device_id != req.device_id {
                return Err(Status::permission_denied(
                    "approval flow device_id does not match requested device_id",
                ));
            }
            if flow.device_tier != 0 && flow.device_tier != tier as i32 {
                return Err(Status::permission_denied(
                    "approval flow device tier does not match requested tier",
                ));
            }
            // Atomically consume approval BEFORE issuing credential (Req B6)
            approvals
                .consume(&req.approval_id)
                .map_err(|e| Status::permission_denied(e.to_string()))?;
            consumed_approval_id = Some(req.approval_id.clone());
        }

        let scopes = vec![format!("action:{}", req.action_name)];
        let cred = match self.creds.issue(&req.action_name, &scopes, req.ttl_seconds) {
            Ok(c) => c,
            Err(e) => {
                // Rollback approval consumption if issuance fails (Req B6)
                if let Some(id) = consumed_approval_id {
                    let _ = self.lock_approvals().unconsume(&id);
                }
                return Err(Status::invalid_argument(e.to_string()));
            }
        };

        // Record the issued credential so ReportExecution can validate it.
        self.lock_issued().insert(
            cred.credential_id.clone(),
            IssuedCredentialState {
                action_name: req.action_name.clone(),
                expires_at: cred.expires_at,
                has_started: false,
                has_finished: false,
            },
        );

        self.audit_json(
            "credential",
            json!({
                "action": req.action_name,
                "device_id": req.device_id,
                "credential_id": cred.credential_id,
                "approval_id": req.approval_id,
                "force_command": force_command,
            }),
            None,
        )?;

        Ok(Response::new(guard::IssueCredentialResponse {
            credential_id: cred.credential_id,
            expires_at: cred.expires_at,
            scopes: cred.scopes,
            signed_ssh_cert,
            force_command,
        }))
    }

    async fn get_killswitch(
        &self,
        request: Request<guard::GetKillswitchRequest>,
    ) -> Result<Response<guard::GetKillswitchResponse>, Status> {
        self.check_peer()?;
        let _ = request.into_inner();
        let ks = self.lock_killswitch();
        Ok(Response::new(guard::GetKillswitchResponse {
            enabled: ks.is_enabled(),
            changed_at: ks.state().changed_at,
        }))
    }
}

/// The guardd admin service implementation, served on the admin socket.
///
/// Only `SetKillswitch` is exposed here. The admin socket is restricted to a
/// single admin uid via `SO_PEERCRED`.
#[derive(Clone)]
pub struct AdminService {
    audit: Arc<Mutex<AuditStore>>,
    killswitch: Arc<Mutex<KillswitchStore>>,
}

impl AdminService {
    /// Create a new admin service sharing the audit store and killswitch.
    pub fn new(audit: Arc<Mutex<AuditStore>>, killswitch: Arc<Mutex<KillswitchStore>>) -> Self {
        Self { audit, killswitch }
    }

    fn lock_audit(&self) -> MutexGuard<'_, AuditStore> {
        self.audit.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_killswitch(&self) -> MutexGuard<'_, KillswitchStore> {
        self.killswitch.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[tonic::async_trait]
impl guard::admin_service_server::AdminService for AdminService {
    async fn set_killswitch(
        &self,
        request: Request<guard::SetKillswitchRequest>,
    ) -> Result<Response<guard::SetKillswitchResponse>, Status> {
        let req = request.into_inner();
        let now = now_secs();
        self.lock_killswitch()
            .set(req.enabled, now)
            .map_err(|e| Status::internal(e.to_string()))?;

        // Canonical JSON payload (no format!).
        let payload = serde_json::to_string(&json!({
            "killswitch": req.enabled,
            "reason": req.reason,
        }))
        .map_err(|e| Status::internal(format!("failed to serialize audit payload: {e}")))?;
        self.lock_audit()
            .append("killswitch", &payload, None)
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(guard::SetKillswitchResponse {
            enabled: req.enabled,
        }))
    }
}

/// Current Unix time in seconds.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// SHA-256 of a string, hex-encoded.
fn sha256_hex(data: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data.as_bytes());
    hex::encode(hasher.finalize())
}

/// The allowed UID for the gateway. Exposed for the transport layer.
pub fn allowed_uid(service: &GuardService) -> u32 {
    service.allowed_uid
}

/// The peer verification function used by the transport layer.
pub fn verify_peer(
    stream: &std::os::unix::net::UnixStream,
    allowed: u32,
) -> Result<u32, peer::PeerError> {
    peer::verify_peer_uid(stream, allowed)
}

/// Build a test inventory with a couple of known devices.
#[cfg(test)]
fn test_inventory() -> Inventory {
    Inventory::parse(
        b"devices:\n  - id: prod-01\n    tier: 0\n    allowed_mounts:\n      - /var\n    allowed_services:\n      - nginx\n    allowed_log_paths:\n      - /var/log/nginx/access.log\n  - id: dev-01\n    tier: 1\n    allowed_mounts:\n      - /var\n    allowed_services:\n      - nginx\n    allowed_log_paths:\n      - /var/log/nginx/access.log\n  - id: ephem-01\n    tier: 2\n    allowed_mounts:\n      - /var\n    allowed_services:\n      - nginx\n    allowed_log_paths:\n      - /var/log/nginx/access.log\n",
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::compute_approval_mac;
    use crate::guard::admin_service_server::AdminService as AdminServiceTrait;
    use crate::guard::guard_service_server::GuardService as GuardServiceTrait;

    fn temp_killswitch(name: &str) -> (std::path::PathBuf, KillswitchStore) {
        let dir = std::env::temp_dir().join(format!("fw-srv-test-{}-{}", name, std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("killswitch.json");
        let _ = std::fs::remove_file(&path);
        let ks = KillswitchStore::open(&path).unwrap();
        (dir, ks)
    }

    fn test_service(name: &str, key: Option<Vec<u8>>) -> (std::path::PathBuf, GuardService) {
        let (dir, ks) = temp_killswitch(name);
        let audit = AuditStore::open_in_memory().unwrap();
        let mut svc = GuardService::new(audit, ks, test_inventory(), 1000, 300).unwrap();
        if let Some(k) = key {
            svc = svc.with_approval_hmac_key(k).unwrap();
        }
        (dir, svc)
    }

    #[tokio::test]
    async fn killswitch_blocks_both_allow_and_needs_approval_and_audits() {
        let (dir, svc) = test_service("ks-blocks", None);

        // SetKillswitch is only on AdminService now.
        let (_dir, _ks) = temp_killswitch("ks-blocks-admin");
        let admin = AdminService::new(svc.audit.clone(), svc.killswitch.clone());
        admin
            .set_killswitch(Request::new(guard::SetKillswitchRequest {
                enabled: true,
                reason: "incident".to_string(),
            }))
            .await
            .unwrap();

        // MEDIUM on tier2 (normally Allow) must be denied and audited.
        let resp = svc
            .decide(Request::new(guard::DecideRequest {
                actor: Some(guard::Actor {
                    id: "a1".into(),
                    name: "A1".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:restart_service".into(),
                    declared_risk: 0,
                    param_summary: "".into(),
                }),
                device_id: "ephem-01".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        let d = resp.decision.unwrap();
        assert_eq!(d.verdict, guard::decision::Verdict::Deny as i32);
        assert_eq!(d.reason, "killswitch is enabled");
        assert_eq!(d.effective_risk, guard::RiskLevel::Medium as i32);

        // HIGH on tier0 (normally NeedsApproval) must ALSO be denied when killswitch is enabled.
        let resp = svc
            .decide(Request::new(guard::DecideRequest {
                actor: Some(guard::Actor {
                    id: "a1".into(),
                    name: "A1".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:deploy_release".into(),
                    declared_risk: 0,
                    param_summary: "".into(),
                }),
                device_id: "prod-01".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        let d = resp.decision.unwrap();
        assert_eq!(d.verdict, guard::decision::Verdict::Deny as i32);
        assert_eq!(d.reason, "killswitch is enabled");
        assert_eq!(d.effective_risk, guard::RiskLevel::High as i32);

        // RequestApproval on tier0 must also deny and NOT open a flow.
        let req_app = svc
            .request_approval(Request::new(guard::RequestApprovalRequest {
                actor: Some(guard::Actor {
                    id: "a1".into(),
                    name: "A1".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:deploy_release".into(),
                    declared_risk: 0,
                    param_summary: "".into(),
                }),
                device_id: "prod-01".into(),
                context: "deploy".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .decision
            .unwrap();
        assert_eq!(req_app.verdict, guard::decision::Verdict::Deny as i32);
        assert!(req_app.approval_id.is_empty());

        // Read-only on tier0 remains allowed.
        let ro = svc
            .decide(Request::new(guard::DecideRequest {
                actor: Some(guard::Actor {
                    id: "a1".into(),
                    name: "A1".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:disk_usage".into(),
                    declared_risk: 0,
                    param_summary: "".into(),
                }),
                device_id: "prod-01".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .decision
            .unwrap();
        assert_eq!(ro.verdict, guard::decision::Verdict::Allow as i32);

        // Audit chain must have recorded all decisions (1 killswitch + 4 decisions = 5) and verify cleanly.
        let verify = svc
            .verify_chain(Request::new(guard::VerifyChainRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(verify.valid);
        assert_eq!(verify.record_count, 5);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn approval_and_issue_credential_enforce_hmac_and_scope() {
        let key = vec![0x55u8; 32];
        let (dir, svc) = test_service("approval-flow", Some(key.clone()));

        let req_app = svc
            .request_approval(Request::new(guard::RequestApprovalRequest {
                actor: Some(guard::Actor {
                    id: "mcp-agent".into(),
                    name: "MCP".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:deploy_release".into(),
                    declared_risk: 0,
                    param_summary: "release=v1".into(),
                }),
                device_id: "prod-01".into(),
                context: "deploy".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .decision
            .unwrap();
        assert_eq!(
            req_app.verdict,
            guard::decision::Verdict::NeedsApproval as i32
        );
        assert!(!req_app.approval_id.is_empty());

        // Issuing credential before approval must fail.
        let err = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_id: "prod-01".into(),
                param_name: "".into(),
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // Forged approval using raw request_hash must be rejected.
        let bad_approve = svc
            .approve(Request::new(guard::ApproveRequest {
                approval_id: req_app.approval_id.clone(),
                credential: Some(guard::ApprovalCredential {
                    token: req_app.request_hash.as_bytes().to_vec(),
                    nonce: vec![],
                }),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(!bad_approve.approved);

        // Valid HMAC approval succeeds.
        let nonce = b"op-nonce-1";
        let mac = compute_approval_mac(&key, &req_app.approval_id, &req_app.request_hash, nonce);
        let ok_approve = svc
            .approve(Request::new(guard::ApproveRequest {
                approval_id: req_app.approval_id.clone(),
                credential: Some(guard::ApprovalCredential {
                    token: mac.to_vec(),
                    nonce: nonce.to_vec(),
                }),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(ok_approve.approved);

        // Mismatched action or tier on IssueCredential must fail.
        let err = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:rollback".into(),
                device_id: "prod-01".into(),
                param_name: "".into(),
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // Matching action and tier succeeds.
        let cred = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_id: "prod-01".into(),
                param_name: "".into(),
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(cred.credential_id.starts_with("dummy-"));

        // Re-issuance with the same (now consumed) approval must fail (Req4).
        let err = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_id: "prod-01".into(),
                param_name: "".into(),
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unknown_device_is_rejected() {
        let (dir, svc) = test_service("unknown-device", None);

        let err = svc
            .decide(Request::new(guard::DecideRequest {
                actor: Some(guard::Actor {
                    id: "a1".into(),
                    name: "A1".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:disk_usage".into(),
                    declared_risk: 0,
                    param_summary: "".into(),
                }),
                device_id: "ghost-99".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("unknown device"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn report_execution_rejects_forged_credential() {
        let (dir, svc) = test_service("report-forged", None);

        // A credential guardd never issued must be rejected.
        let err = svc
            .report_execution(Request::new(guard::ReportExecutionRequest {
                credential_id: "forged-cred-123".into(),
                phase: "start".into(),
                ok: true,
                summary: "".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("was not issued by guardd"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn report_execution_accepts_guardd_issued_credential() {
        let key = vec![0x55u8; 32];
        let (dir, svc) = test_service("report-ok", Some(key.clone()));

        // Open and approve a flow, then issue a credential.
        let req_app = svc
            .request_approval(Request::new(guard::RequestApprovalRequest {
                actor: Some(guard::Actor {
                    id: "mcp-agent".into(),
                    name: "MCP".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:deploy_release".into(),
                    declared_risk: 0,
                    param_summary: "release=v1".into(),
                }),
                device_id: "prod-01".into(),
                context: "deploy".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .decision
            .unwrap();
        let nonce = b"op-nonce-1";
        let mac = compute_approval_mac(&key, &req_app.approval_id, &req_app.request_hash, nonce);
        svc.approve(Request::new(guard::ApproveRequest {
            approval_id: req_app.approval_id.clone(),
            credential: Some(guard::ApprovalCredential {
                token: mac.to_vec(),
                nonce: nonce.to_vec(),
            }),
        }))
        .await
        .unwrap();
        let cred = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_id: "prod-01".into(),
                param_name: "".into(),
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await
            .unwrap()
            .into_inner();

        // Reporting phase 'start' succeeds.
        let resp_start = svc
            .report_execution(Request::new(guard::ReportExecutionRequest {
                credential_id: cred.credential_id.clone(),
                phase: "start".into(),
                ok: true,
                summary: "starting deploy".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(resp_start.index > 0);

        // Reporting phase 'finish' succeeds.
        let resp_finish = svc
            .report_execution(Request::new(guard::ReportExecutionRequest {
                credential_id: cred.credential_id.clone(),
                phase: "finish".into(),
                ok: true,
                summary: "deployed v1".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(resp_finish.index > resp_start.index);
        assert!(!resp_finish.record_hash.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn approval_device_binding_prevents_device_mismatch() {
        let key = vec![0x77u8; 32];
        let (dir, ks) = temp_killswitch("dev-bind");
        let audit = AuditStore::open_in_memory().unwrap();
        let custom_inv = Inventory::parse(
            b"devices:\n  - id: prod-01\n    tier: 0\n  - id: prod-02\n    tier: 0\n",
        )
        .unwrap();
        let svc = GuardService::new(audit, ks, custom_inv, 1000, 300)
            .unwrap()
            .with_approval_hmac_key(key.clone())
            .unwrap();

        // Request approval for prod-01
        let req_app = svc
            .request_approval(Request::new(guard::RequestApprovalRequest {
                actor: Some(guard::Actor {
                    id: "admin".into(),
                    name: "Admin".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:deploy_release".into(),
                    declared_risk: 0,
                    param_summary: "release=v1".into(),
                }),
                device_id: "prod-01".into(),
                context: "deploy".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .decision
            .unwrap();

        let nonce = b"op-nonce-bind";
        let mac = compute_approval_mac(&key, &req_app.approval_id, &req_app.request_hash, nonce);
        svc.approve(Request::new(guard::ApproveRequest {
            approval_id: req_app.approval_id.clone(),
            credential: Some(guard::ApprovalCredential {
                token: mac.to_vec(),
                nonce: nonce.to_vec(),
            }),
        }))
        .await
        .unwrap();

        // Attempting to issue credential for prod-02 using prod-01's approval MUST fail.
        let err = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_id: "prod-02".into(),
                param_name: "".into(),
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("device_id does not match"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn report_execution_phase_ordering_and_validation() {
        let key = vec![0x88u8; 32];
        let (dir, svc) = test_service("report-phase", Some(key.clone()));

        let req_app = svc
            .request_approval(Request::new(guard::RequestApprovalRequest {
                actor: Some(guard::Actor {
                    id: "admin".into(),
                    name: "Admin".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:deploy_release".into(),
                    declared_risk: 0,
                    param_summary: "".into(),
                }),
                device_id: "prod-01".into(),
                context: "deploy".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .decision
            .unwrap();

        let mac = compute_approval_mac(&key, &req_app.approval_id, &req_app.request_hash, &[]);
        svc.approve(Request::new(guard::ApproveRequest {
            approval_id: req_app.approval_id.clone(),
            credential: Some(guard::ApprovalCredential {
                token: mac.to_vec(),
                nonce: vec![],
            }),
        }))
        .await
        .unwrap();

        let cred = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_id: "prod-01".into(),
                param_name: "".into(),
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await
            .unwrap()
            .into_inner();

        // Invalid phase rejected
        let err = svc
            .report_execution(Request::new(guard::ReportExecutionRequest {
                credential_id: cred.credential_id.clone(),
                phase: "invalid_phase".into(),
                ok: true,
                summary: "".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // 'finish' before 'start' rejected
        let err = svc
            .report_execution(Request::new(guard::ReportExecutionRequest {
                credential_id: cred.credential_id.clone(),
                phase: "finish".into(),
                ok: true,
                summary: "".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        // Summary > 4KiB rejected
        let huge_summary = "a".repeat(4097);
        let err = svc
            .report_execution(Request::new(guard::ReportExecutionRequest {
                credential_id: cred.credential_id.clone(),
                phase: "start".into(),
                ok: true,
                summary: huge_summary,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Valid 'start' succeeds
        svc.report_execution(Request::new(guard::ReportExecutionRequest {
            credential_id: cred.credential_id.clone(),
            phase: "start".into(),
            ok: true,
            summary: "start ok".into(),
        }))
        .await
        .unwrap();

        // Duplicate 'start' rejected
        let err = svc
            .report_execution(Request::new(guard::ReportExecutionRequest {
                credential_id: cred.credential_id.clone(),
                phase: "start".into(),
                ok: true,
                summary: "".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        // Valid 'finish' succeeds
        svc.report_execution(Request::new(guard::ReportExecutionRequest {
            credential_id: cred.credential_id.clone(),
            phase: "finish".into(),
            ok: true,
            summary: "finish ok".into(),
        }))
        .await
        .unwrap();

        // Duplicate 'finish' rejected
        let err = svc
            .report_execution(Request::new(guard::ReportExecutionRequest {
                credential_id: cred.credential_id.clone(),
                phase: "finish".into(),
                ok: true,
                summary: "".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn issue_credential_atomic_consumption_concurrent() {
        let key = vec![0x99u8; 32];
        let (dir, svc) = test_service("atomic-concurrency", Some(key.clone()));

        let req_app = svc
            .request_approval(Request::new(guard::RequestApprovalRequest {
                actor: Some(guard::Actor {
                    id: "admin".into(),
                    name: "Admin".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:deploy_release".into(),
                    declared_risk: 0,
                    param_summary: "".into(),
                }),
                device_id: "prod-01".into(),
                context: "deploy".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .decision
            .unwrap();

        let mac = compute_approval_mac(&key, &req_app.approval_id, &req_app.request_hash, &[]);
        svc.approve(Request::new(guard::ApproveRequest {
            approval_id: req_app.approval_id.clone(),
            credential: Some(guard::ApprovalCredential {
                token: mac.to_vec(),
                nonce: vec![],
            }),
        }))
        .await
        .unwrap();

        let mut handles = Vec::new();
        for _ in 0..24 {
            let svc_clone = svc.clone();
            let app_id = req_app.approval_id.clone();
            handles.push(tokio::spawn(async move {
                svc_clone
                    .issue_credential(Request::new(guard::IssueCredentialRequest {
                        action_name: "runbook:deploy_release".into(),
                        device_id: "prod-01".into(),
                        param_name: "".into(),
                        ttl_seconds: 60,
                        approval_id: app_id,
                        ssh_public_key: vec![],
                    }))
                    .await
            }));
        }

        let mut success_count = 0;
        let mut fail_count = 0;
        for handle in handles {
            let res = handle.await.unwrap();
            if res.is_ok() {
                success_count += 1;
            } else {
                fail_count += 1;
            }
        }

        assert_eq!(success_count, 1, "exactly 1 request must succeed");
        assert_eq!(
            fail_count, 23,
            "23 requests must fail due to single-use consumption"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn issue_credential_rollback_on_failure() {
        let key = vec![0x99u8; 32];
        let (dir, svc) = test_service("issue-rollback", Some(key.clone()));

        let req_app = svc
            .request_approval(Request::new(guard::RequestApprovalRequest {
                actor: Some(guard::Actor {
                    id: "admin".into(),
                    name: "Admin".into(),
                }),
                action: Some(guard::Action {
                    name: "runbook:deploy_release".into(),
                    declared_risk: 0,
                    param_summary: "".into(),
                }),
                device_id: "prod-01".into(),
                context: "deploy".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .decision
            .unwrap();

        let mac = compute_approval_mac(&key, &req_app.approval_id, &req_app.request_hash, &[]);
        svc.approve(Request::new(guard::ApproveRequest {
            approval_id: req_app.approval_id.clone(),
            credential: Some(guard::ApprovalCredential {
                token: mac.to_vec(),
                nonce: vec![],
            }),
        }))
        .await
        .unwrap();

        // 1. Attempt issuance with ttl_seconds = 0 (fails in DummyBroker).
        let fail_res = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_id: "prod-01".into(),
                param_name: "".into(),
                ttl_seconds: 0,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await;
        assert!(fail_res.is_err(), "issuance with 0 TTL must fail");

        // 2. Because the issuance failed, the approval must have been unconsumed (rolled back).
        // A second issuance attempt with valid TTL must succeed.
        let ok_res = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_id: "prod-01".into(),
                param_name: "".into(),
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
                ssh_public_key: vec![],
            }))
            .await;
        assert!(ok_res.is_ok(), "issuance after rollback must succeed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn issue_credential_validates_device_whitelists_and_rejects_injections() {
        let key = vec![0x77u8; 32];
        let (dir, svc) = test_service("issue-whitelist", Some(key.clone()));

        let ca = SshCa::from_openssh(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACALAdE/8auR9xpiVI3/5Vzw3DYVKEW11qbtPd7KXfazqAAAAJDDzpvYw86b\n2AAAAAtzc2gtZWQyNTUxOQAAACALAdE/8auR9xpiVI3/5Vzw3DYVKEW11qbtPd7KXfazqA\nAAAECXvHxME+Qiadsrw+Vy0V6JXB/OHlI0RH3kF4gpABl8PQsB0T/xq5H3GmJUjf/lXPDc\nNhUoRbXWpu093spd9rOoAAAAB3Rlc3QtY2EBAgMEBQY=\n-----END OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
        let svc = svc.with_ssh_ca(ca);

        // Helper to issue a credential for a given action/param and return the force-command.
        async fn issue(
            svc: &GuardService,
            key: &[u8],
            action: &str,
            param: &str,
        ) -> Result<String, tonic::Status> {
            let req_app = svc
                .request_approval(Request::new(guard::RequestApprovalRequest {
                    actor: Some(guard::Actor {
                        id: "admin".into(),
                        name: "Admin".into(),
                    }),
                    action: Some(guard::Action {
                        name: action.into(),
                        declared_risk: 0,
                        param_summary: "".into(),
                    }),
                    device_id: "prod-01".into(),
                    context: "whitelist".into(),
                }))
                .await
                .unwrap()
                .into_inner()
                .decision
                .unwrap();

            let mac = compute_approval_mac(key, &req_app.approval_id, &req_app.request_hash, &[]);
            svc.approve(Request::new(guard::ApproveRequest {
                approval_id: req_app.approval_id.clone(),
                credential: Some(guard::ApprovalCredential {
                    token: mac.to_vec(),
                    nonce: vec![],
                }),
            }))
            .await
            .unwrap();

            let resp = svc
                .issue_credential(Request::new(guard::IssueCredentialRequest {
                    action_name: action.into(),
                    device_id: "prod-01".into(),
                    param_name: param.into(),
                    ttl_seconds: 60,
                    approval_id: req_app.approval_id.clone(),
                    ssh_public_key: b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILg71Y/LzGnOjs1N0VWL9zl9O0DTE+R1uqfoYAwwqExl test-ca".to_vec(),
                }))
                .await?;
            Ok(resp.into_inner().force_command)
        }

        // Whitelisted disk_usage mount point.
        let cmd = issue(&svc, &key, "runbook:disk_usage", "/var")
            .await
            .unwrap();
        assert_eq!(cmd, "/usr/local/bin/fw-wrapper disk_usage /var");

        // Non-whitelisted mount point is rejected.
        let err = issue(&svc, &key, "runbook:disk_usage", "/etc")
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // Injection attempts are all rejected.
        for bad in [
            "/var; rm -rf /",
            "/var | cat /etc/passwd",
            "$(id)",
            "/var && touch /tmp/pwned",
            "/var\n/etc/passwd",
        ] {
            let err = issue(&svc, &key, "runbook:disk_usage", bad)
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                tonic::Code::PermissionDenied,
                "injection {bad:?} must be rejected"
            );
        }

        // Whitelisted service name.
        let cmd = issue(&svc, &key, "runbook:service_status", "nginx")
            .await
            .unwrap();
        assert_eq!(cmd, "/usr/local/bin/fw-wrapper service_status nginx");

        // Non-whitelisted service name is rejected.
        let err = issue(&svc, &key, "runbook:service_status", "sshd")
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // Whitelisted log path.
        let cmd = issue(&svc, &key, "runbook:tail_logs", "/var/log/nginx/access.log")
            .await
            .unwrap();
        assert_eq!(
            cmd,
            "/usr/local/bin/fw-wrapper tail_logs /var/log/nginx/access.log 50"
        );

        // Non-whitelisted log path is rejected.
        let err = issue(&svc, &key, "runbook:tail_logs", "/etc/passwd")
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // Empty param_name defaults to the first whitelisted mount point.
        let cmd = issue(&svc, &key, "runbook:disk_usage", "").await.unwrap();
        assert_eq!(cmd, "/usr/local/bin/fw-wrapper disk_usage /var");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
