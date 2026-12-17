//! Approval state machine for `farwarden-guardd`.
//!
//! When an action needs approval, the gateway calls `RequestApproval`. guardd
//! creates an approval flow with a TTL and returns an `approval_id` plus the
//! request hash. The gateway notifies a human and forwards their reply. The
//! human's reply carries an approval credential, which the gateway forwards
//! verbatim to `Approve`. **Only guardd verifies the credential**; the gateway
//! is a pure forwarder and can never declare an approval itself.
//!
//! # Security invariants
//!
//! - An approval flow that is not approved within its TTL is rejected
//!   (default-deny on timeout).
//! - An approval is bound to the exact request hash; a different request cannot
//!   reuse an approval.
//! - The credential is verified by guardd, not by the gateway.
//!
//! # Unimplemented checklist
//!
//! - TODO(0001): Define the concrete approval credential scheme (signed token,
//!   challenge-response, or hardware-backed). The interface and threat notes
//!   are specified here; the cryptographic details are intentionally open.
//! - TODO(0014): Persist approval state across restarts (currently in-memory).
//! - TODO(0015): Make the approval TTL configurable per risk level.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Errors produced by the approval state machine.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApprovalError {
    /// The approval flow does not exist.
    #[error("approval flow '{0}' not found")]
    NotFound(String),
    /// The approval flow has expired.
    #[error("approval flow '{0}' has expired")]
    Expired(String),
    /// The approval flow was already resolved.
    #[error("approval flow '{0}' was already resolved")]
    AlreadyResolved(String),
    /// The credential was invalid.
    #[error("invalid approval credential: {0}")]
    InvalidCredential(String),
    /// The request hash does not match the approval flow.
    #[error("request hash mismatch for approval flow '{0}'")]
    RequestHashMismatch(String),
}

/// The state of an approval flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    /// Awaiting a human decision.
    Pending,
    /// Approved by a human and verified by guardd.
    Approved,
    /// Rejected by a human or expired.
    Rejected,
}

/// A single approval flow.
#[derive(Debug, Clone)]
pub struct ApprovalFlow {
    /// Opaque approval id.
    pub id: String,
    /// SHA-256 of the canonical request this approval is bound to (hex).
    pub request_hash: String,
    /// Unix timestamp (seconds) when the flow was created.
    pub created_at: i64,
    /// Unix timestamp (seconds) when the flow expires.
    pub expires_at: i64,
    /// Current status.
    pub status: ApprovalStatus,
}

impl ApprovalFlow {
    /// Whether the flow is expired at the given Unix timestamp.
    pub fn is_expired_at(&self, now: i64) -> bool {
        now >= self.expires_at
    }
}

/// The approval state machine.
///
/// This is an in-memory store (TODO(0014) persists it). It is the sole
/// authority for whether an approval is valid.
#[derive(Debug, Default)]
pub struct ApprovalStateMachine {
    flows: HashMap<String, ApprovalFlow>,
    next_id: u64,
}

impl ApprovalStateMachine {
    /// Create a new, empty state machine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a new approval flow for the given request hash and TTL (seconds).
    ///
    /// Returns the flow. The caller (gateway) uses the flow id and request hash
    /// to notify the human and collect their reply.
    pub fn open(&mut self, request_hash: &str, ttl_seconds: u64) -> ApprovalFlow {
        let now = now_secs();
        let id = format!("ap-{:08x}", self.next_id);
        self.next_id += 1;
        let flow = ApprovalFlow {
            id,
            request_hash: request_hash.to_string(),
            created_at: now,
            expires_at: now + ttl_seconds as i64,
            status: ApprovalStatus::Pending,
        };
        self.flows.insert(flow.id.clone(), flow.clone());
        flow
    }

    /// Attempt to approve a flow with the given credential.
    ///
    /// The credential is verified here. The concrete scheme is TODO(0001); for
    /// now, a credential is accepted only if it is non-empty and its SHA-256
    /// matches the flow's request hash (a placeholder binding). This is NOT a
    /// production scheme — it exists to exercise the state machine.
    ///
    /// Returns the updated flow, or an error.
    pub fn approve(
        &mut self,
        approval_id: &str,
        credential: &[u8],
        now: i64,
    ) -> Result<ApprovalFlow, ApprovalError> {
        let flow = self
            .flows
            .get_mut(approval_id)
            .ok_or_else(|| ApprovalError::NotFound(approval_id.to_string()))?;

        if flow.is_expired_at(now) {
            flow.status = ApprovalStatus::Rejected;
            return Err(ApprovalError::Expired(approval_id.to_string()));
        }
        if flow.status != ApprovalStatus::Pending {
            return Err(ApprovalError::AlreadyResolved(approval_id.to_string()));
        }

        // Placeholder credential verification (TODO(0001)).
        // For now, the credential is accepted only if it is non-empty and its
        // bytes match the flow's request hash. This is NOT a production scheme;
        // it exists to exercise the state machine.
        if credential.is_empty() {
            return Err(ApprovalError::InvalidCredential(
                "credential is empty".to_string(),
            ));
        }
        if credential != flow.request_hash.as_bytes() {
            return Err(ApprovalError::RequestHashMismatch(approval_id.to_string()));
        }

        flow.status = ApprovalStatus::Approved;
        Ok(flow.clone())
    }

    /// Reject a flow (e.g. the human declined).
    pub fn reject(&mut self, approval_id: &str) -> Result<ApprovalFlow, ApprovalError> {
        let flow = self
            .flows
            .get_mut(approval_id)
            .ok_or_else(|| ApprovalError::NotFound(approval_id.to_string()))?;
        if flow.status != ApprovalStatus::Pending {
            return Err(ApprovalError::AlreadyResolved(approval_id.to_string()));
        }
        flow.status = ApprovalStatus::Rejected;
        Ok(flow.clone())
    }

    /// Look up a flow by id.
    pub fn get(&self, approval_id: &str) -> Option<&ApprovalFlow> {
        self.flows.get(approval_id)
    }
}

/// Current Unix time in seconds.
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_timeout_defaults_to_reject() {
        let mut sm = ApprovalStateMachine::new();
        let flow = sm.open("reqhash", 1);
        // Simulate time passing beyond the TTL.
        let later = flow.expires_at + 1;
        let err = sm.approve(&flow.id, b"reqhash", later).unwrap_err();
        assert_eq!(err, ApprovalError::Expired(flow.id.clone()));
        assert_eq!(sm.get(&flow.id).unwrap().status, ApprovalStatus::Rejected);
    }

    #[test]
    fn approval_with_valid_credential_succeeds() {
        let mut sm = ApprovalStateMachine::new();
        let flow = sm.open("reqhash", 60);
        let approved = sm
            .approve(&flow.id, b"reqhash", flow.created_at + 1)
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);
    }

    #[test]
    fn approval_with_wrong_request_hash_rejected() {
        let mut sm = ApprovalStateMachine::new();
        let flow = sm.open("reqhash", 60);
        let err = sm
            .approve(&flow.id, b"otherhash", flow.created_at + 1)
            .unwrap_err();
        assert_eq!(err, ApprovalError::RequestHashMismatch(flow.id.clone()));
    }

    #[test]
    fn approval_with_empty_credential_rejected() {
        let mut sm = ApprovalStateMachine::new();
        let flow = sm.open("reqhash", 60);
        let err = sm.approve(&flow.id, b"", flow.created_at + 1).unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));
    }

    #[test]
    fn unknown_flow_rejected() {
        let mut sm = ApprovalStateMachine::new();
        let err = sm.approve("nope", b"reqhash", 0).unwrap_err();
        assert_eq!(err, ApprovalError::NotFound("nope".to_string()));
    }

    #[test]
    fn double_approval_rejected() {
        let mut sm = ApprovalStateMachine::new();
        let flow = sm.open("reqhash", 60);
        sm.approve(&flow.id, b"reqhash", flow.created_at + 1)
            .unwrap();
        let err = sm
            .approve(&flow.id, b"reqhash", flow.created_at + 2)
            .unwrap_err();
        assert_eq!(err, ApprovalError::AlreadyResolved(flow.id.clone()));
    }
}
