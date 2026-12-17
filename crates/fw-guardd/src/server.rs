//! gRPC service implementation for `farwarden-guardd`.
//!
//! This module wires together the policy engine, audit store, credential
//! broker, killswitch, and approval state machine behind the gRPC contract.
//! It is served over a local Unix domain socket with mode `0600`, and every
//! connection is verified via `SO_PEERCRED`.

#![forbid(unsafe_code)]

use crate::approval::ApprovalStateMachine;
use crate::guard;
use crate::killswitch::KillswitchStore;
use crate::peer;
use fw_audit::AuditStore;
use fw_creds::{CredentialBroker, DummyBroker};
use fw_policy::{Action, Actor, Decision, DeviceTier, PolicyEngine, RiskLevel};
use std::sync::{Arc, Mutex};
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
    /// Create a new service.
    pub fn new(
        audit: AuditStore,
        killswitch: KillswitchStore,
        allowed_uid: u32,
        approval_ttl_seconds: u64,
    ) -> Self {
        Self {
            policy: Arc::new(PolicyEngine::new()),
            audit: Arc::new(Mutex::new(audit)),
            creds: Arc::new(DummyBroker::new(300)),
            killswitch: Arc::new(Mutex::new(killswitch)),
            approvals: Arc::new(Mutex::new(ApprovalStateMachine::new())),
            allowed_uid,
            approval_ttl_seconds,
        }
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
    fn to_decision(&self, decision: Decision) -> guard::Decision {
        match decision {
            Decision::Allow { risk } => guard::Decision {
                verdict: guard::decision::Verdict::Allow as i32,
                reason: "allowed".to_string(),
                approval_id: String::new(),
                request_hash: String::new(),
                effective_risk: risk_to_proto(risk),
            },
            Decision::NeedsApproval { risk } => guard::Decision {
                verdict: guard::decision::Verdict::NeedsApproval as i32,
                reason: "needs approval".to_string(),
                approval_id: String::new(),
                request_hash: String::new(),
                effective_risk: risk_to_proto(risk),
            },
            Decision::Deny { reason } => guard::Decision {
                verdict: guard::decision::Verdict::Deny as i32,
                reason,
                approval_id: String::new(),
                request_hash: String::new(),
                effective_risk: RiskLevel::Forbidden as i32,
            },
        }
    }

    /// Whether the killswitch blocks the given risk level.
    fn killswitch_blocks(&self, risk: RiskLevel) -> bool {
        self.killswitch.lock().unwrap().is_enabled() && risk != RiskLevel::ReadOnly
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

        let decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        // Killswitch: block all non-read-only actions.
        if let Decision::Allow { risk } = &decision {
            if self.killswitch_blocks(*risk) {
                let d = guard::Decision {
                    verdict: guard::decision::Verdict::Deny as i32,
                    reason: "killswitch is enabled".to_string(),
                    approval_id: String::new(),
                    request_hash: String::new(),
                    effective_risk: risk_to_proto(*risk),
                };
                return Ok(Response::new(guard::DecideResponse { decision: Some(d) }));
            }
        }

        // Audit the decision.
        let payload = format!(
            "actor={} action={} tier={:?} verdict={:?}",
            actor.id, action.name, tier, decision
        );
        self.audit
            .lock()
            .unwrap()
            .append("decision", &payload, None)
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(guard::DecideResponse {
            decision: Some(self.to_decision(decision)),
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
        let tier = tier_to_policy(req.device_tier());

        let decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        // Only open an approval flow if the action actually needs approval.
        let needs_approval = matches!(decision, Decision::NeedsApproval { .. });
        if !needs_approval {
            return Ok(Response::new(guard::RequestApprovalResponse {
                decision: Some(self.to_decision(decision)),
            }));
        }

        // Compute a request hash binding the approval to this exact request.
        let request_hash = sha256_hex(&format!(
            "{}|{}|{}|{}",
            actor.id, action.name, action.param_summary, tier as i32
        ));

        let flow = self
            .approvals
            .lock()
            .unwrap()
            .open(&request_hash, self.approval_ttl_seconds);

        let mut d = self.to_decision(decision);
        d.approval_id = flow.id.clone();
        d.request_hash = request_hash;

        // Audit the approval request.
        let payload = format!(
            "actor={} action={} approval_id={}",
            actor.id, action.name, flow.id
        );
        self.audit
            .lock()
            .unwrap()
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

        let result =
            self.approvals
                .lock()
                .unwrap()
                .approve(&req.approval_id, &credential.token, now);

        match result {
            Ok(flow) => {
                let payload = format!("approval_id={} status=approved", flow.id);
                self.audit
                    .lock()
                    .unwrap()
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
                self.audit
                    .lock()
                    .unwrap()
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
        let record = self
            .audit
            .lock()
            .unwrap()
            .append(
                &req.event_type,
                &req.payload,
                Some(req.request_hash.as_str()),
            )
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
        match self.audit.lock().unwrap().verify() {
            Ok(count) => Ok(Response::new(guard::VerifyChainResponse {
                valid: true,
                record_count: count,
                first_broken_index: 0,
                reason: "ok".to_string(),
            })),
            Err(e) => {
                let (index, reason) = match &e {
                    fw_audit::AuditError::ChainBroken { index, reason } => (*index, reason.clone()),
                    fw_audit::AuditError::EmptyChain => (0, "empty chain".to_string()),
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

        // Only issue credentials for actions that are not FORBIDDEN.
        let action = Action {
            name: req.action_name.clone(),
            param_summary: String::new(),
        };
        let actor = Actor {
            id: "gateway".to_string(),
            name: "gateway".to_string(),
        };
        let tier = tier_to_policy(req.device_tier());
        let decision = self
            .policy
            .decide(&actor, &action, tier)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if matches!(decision, Decision::Deny { .. }) {
            return Err(Status::permission_denied(
                "action is not allowed a credential",
            ));
        }

        let scopes = vec![format!("action:{}", req.action_name)];
        let cred = self
            .creds
            .issue(&req.action_name, &scopes, req.ttl_seconds)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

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
        let ks = self.killswitch.lock().unwrap();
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
        self.killswitch
            .lock()
            .unwrap()
            .set(req.enabled, now)
            .map_err(|e| Status::internal(e.to_string()))?;

        let payload = format!("killswitch={} reason={}", req.enabled, req.reason);
        self.audit
            .lock()
            .unwrap()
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
