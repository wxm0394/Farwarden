//! gRPC service implementation for `farwarden-guardd`.
//!
//! This module wires together the policy engine, audit store, credential
//! broker, killswitch, and approval state machine behind the gRPC contract.
//! It is served over a local Unix domain socket with mode `0600`, and every
//! connection is verified via `SO_PEERCRED`.

#![forbid(unsafe_code)]

use crate::approval::{ApprovalError, ApprovalStateMachine, ApprovalStatus};
use crate::guard;
use crate::killswitch::KillswitchStore;
use crate::peer;
use fw_audit::AuditStore;
use fw_creds::{CredentialBroker, DummyBroker};
use fw_policy::{Action, Actor, Decision, DeviceTier, PolicyEngine, RiskLevel};
use std::sync::{Arc, Mutex, MutexGuard};
use tonic::{Request, Response, Status};

/// The guardd service implementation.
#[derive(Clone)]
pub struct GuardService {
    policy: Arc<PolicyEngine>,
    audit: Arc<Mutex<AuditStore>>,
    creds: Arc<DummyBroker>,
    killswitch: Arc<Mutex<KillswitchStore>>,
    approvals: Arc<Mutex<ApprovalStateMachine>>,
    /// The UID allowed to connect (the gateway user).
    allowed_uid: u32,
    /// Approval TTL in seconds.
    approval_ttl_seconds: u64,
}

impl GuardService {
    /// Create a new service without an approval HMAC key (approvals fail closed).
    pub fn new(
        audit: AuditStore,
        killswitch: KillswitchStore,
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
            allowed_uid,
            approval_ttl_seconds,
        })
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

fn tier_to_policy(tier: guard::DeviceTier) -> DeviceTier {
    match tier {
        guard::DeviceTier::DeviceTier0 => DeviceTier::Tier0,
        guard::DeviceTier::DeviceTier1 => DeviceTier::Tier1,
        _ => DeviceTier::Tier2,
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
        let tier = tier_to_policy(req.device_tier());

        let raw_decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        // Killswitch: block all non-read-only actions (both Allow and NeedsApproval).
        let (decision, overridden_risk) = self.apply_killswitch(raw_decision);

        // Audit every decision, including killswitch blocks.
        let payload = format!(
            "actor={} action={} tier={:?} verdict={:?}",
            actor.id, action.name, tier, decision
        );
        self.lock_audit()
            .append("decision", &payload, None)
            .map_err(|e| Status::internal(e.to_string()))?;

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
        let tier_enum = req.device_tier();
        let tier = tier_to_policy(tier_enum);

        let raw_decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        // Killswitch blocks opening approval flows for non-read-only actions.
        let (decision, overridden_risk) = self.apply_killswitch(raw_decision);
        if let Some(risk) = overridden_risk {
            let payload = format!(
                "actor={} action={} tier={:?} verdict={:?}",
                actor.id, action.name, tier, decision
            );
            self.lock_audit()
                .append("decision", &payload, None)
                .map_err(|e| Status::internal(e.to_string()))?;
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

        let flow = self.lock_approvals().open_scoped(
            &request_hash,
            &action.name,
            tier_enum as i32,
            self.approval_ttl_seconds,
        );

        let mut d = self.to_decision(&decision);
        d.approval_id = flow.id.clone();
        d.request_hash = request_hash;

        // Audit the approval request.
        let payload = format!(
            "actor={} action={} approval_id={}",
            actor.id, action.name, flow.id
        );
        self.lock_audit()
            .append("approval_request", &payload, None)
            .map_err(|e| Status::internal(e.to_string()))?;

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
                let payload = format!("approval_id={} status=approved", flow.id);
                self.lock_audit()
                    .append("approval", &payload, None)
                    .map_err(|e| Status::internal(e.to_string()))?;
                Ok(Response::new(guard::ApproveResponse {
                    approved: true,
                    reason: "approved".to_string(),
                }))
            }
            Err(e) => {
                let payload = format!(
                    "approval_id={} status=rejected reason={}",
                    req.approval_id, e
                );
                self.lock_audit()
                    .append("approval", &payload, None)
                    .map_err(|err| Status::internal(err.to_string()))?;
                Ok(Response::new(guard::ApproveResponse {
                    approved: false,
                    reason: e.to_string(),
                }))
            }
        }
    }

    async fn append(
        &self,
        request: Request<guard::AppendRequest>,
    ) -> Result<Response<guard::AppendResponse>, Status> {
        self.check_peer()?;
        let req = request.into_inner();
        let request_hash = if req.request_hash.is_empty() {
            None
        } else {
            Some(req.request_hash.as_str())
        };
        let record = self
            .lock_audit()
            .append(&req.event_type, &req.payload, request_hash)
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(guard::AppendResponse {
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
        let tier_enum = req.device_tier();
        let tier = tier_to_policy(tier_enum);
        let decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let (decision, _) = self.apply_killswitch(decision);
        match decision {
            Decision::Deny { reason } => {
                return Err(Status::permission_denied(reason));
            }
            Decision::NeedsApproval { .. } => {
                if req.approval_id.is_empty() {
                    return Err(Status::permission_denied(
                        "approval_id is required for actions needing approval",
                    ));
                }
                let now = now_secs();
                let approvals = self.lock_approvals();
                let flow = approvals.get(&req.approval_id).ok_or_else(|| {
                    Status::permission_denied(format!(
                        "approval flow '{}' not found",
                        req.approval_id
                    ))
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
                if flow.device_tier != 0 && flow.device_tier != tier_enum as i32 {
                    return Err(Status::permission_denied(
                        "approval flow device tier does not match requested tier",
                    ));
                }
            }
            Decision::Allow { .. } => {}
        }

        let scopes = vec![format!("action:{}", req.action_name)];
        let cred = self
            .creds
            .issue(&req.action_name, &scopes, req.ttl_seconds)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let payload = format!(
            "action={} credential_id={} approval_id={}",
            req.action_name, cred.credential_id, req.approval_id
        );
        self.lock_audit()
            .append("credential", &payload, None)
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(guard::IssueCredentialResponse {
            credential_id: cred.credential_id,
            expires_at: cred.expires_at,
            scopes: cred.scopes,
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

    async fn set_killswitch(
        &self,
        request: Request<guard::SetKillswitchRequest>,
    ) -> Result<Response<guard::SetKillswitchResponse>, Status> {
        self.check_peer()?;
        let req = request.into_inner();
        let now = now_secs();
        self.lock_killswitch()
            .set(req.enabled, now)
            .map_err(|e| Status::internal(e.to_string()))?;

        let payload = format!("killswitch={} reason={}", req.enabled, req.reason);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::compute_approval_mac;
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
        let mut svc = GuardService::new(audit, ks, 1000, 300).unwrap();
        if let Some(k) = key {
            svc = svc.with_approval_hmac_key(k).unwrap();
        }
        (dir, svc)
    }

    #[tokio::test]
    async fn killswitch_blocks_both_allow_and_needs_approval_and_audits() {
        let (dir, svc) = test_service("ks-blocks", None);

        svc.set_killswitch(Request::new(guard::SetKillswitchRequest {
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
                device_tier: guard::DeviceTier::DeviceTier2 as i32,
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
                device_tier: guard::DeviceTier::DeviceTier0 as i32,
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
                device_tier: guard::DeviceTier::DeviceTier0 as i32,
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
                device_tier: guard::DeviceTier::DeviceTier0 as i32,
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
                device_tier: guard::DeviceTier::DeviceTier0 as i32,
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
                device_tier: guard::DeviceTier::DeviceTier0 as i32,
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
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
                device_tier: guard::DeviceTier::DeviceTier0 as i32,
                ttl_seconds: 60,
                approval_id: req_app.approval_id.clone(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // Matching action and tier succeeds.
        let cred = svc
            .issue_credential(Request::new(guard::IssueCredentialRequest {
                action_name: "runbook:deploy_release".into(),
                device_tier: guard::DeviceTier::DeviceTier0 as i32,
                ttl_seconds: 60,
                approval_id: req_app.approval_id,
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(cred.credential_id.starts_with("dummy-"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
