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
//! - An approval is single-use: once a credential is issued against it, the
//!   flow is marked `Consumed` and cannot be re-issued (Req4).
//! - Approval ids are 128-bit random values drawn from the OS CSPRNG
//!   (`getrandom`), so they are unguessable (Req4).
//! - The pending set is capped at [`MAX_PENDING_APPROVALS`]; expired flows are
//!   pruned on open (Req4).
//! - HMAC-SHA256 is computed with the `hmac` crate and compared in constant
//!   time with `subtle` (Req6).

#![forbid(unsafe_code)]

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Minimum length (in bytes) of an HMAC-SHA256 approval verification key.
pub const MIN_APPROVAL_KEY_LEN: usize = 32;

/// Maximum number of pending (unresolved) approval flows. Opening a new flow
/// beyond this cap is rejected (Req4).
pub const MAX_PENDING_APPROVALS: usize = 256;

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
    /// The approval flow was already consumed by a credential issuance.
    #[error("approval flow '{0}' was already consumed")]
    AlreadyConsumed(String),
    /// The credential was invalid.
    #[error("invalid approval credential: {0}")]
    InvalidCredential(String),
    /// No approval verification key is configured on guardd (fail-closed).
    #[error("approval verifier key is not configured on guardd")]
    VerifierNotConfigured,
    /// The approval verification key does not meet security requirements.
    #[error("invalid approval verifier key: {0}")]
    InvalidVerifierKey(String),
    /// The pending approval cap was exceeded.
    #[error("too many pending approvals (max {0})")]
    TooManyPending(usize),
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
    /// A credential was issued against this approval; it is single-use.
    Consumed,
}

/// A single approval flow.
#[derive(Debug, Clone)]
pub struct ApprovalFlow {
    /// Opaque approval id (128-bit random, hex-encoded).
    pub id: String,
    /// SHA-256 of the canonical request this approval is bound to (hex).
    pub request_hash: String,
    /// Canonical action name this approval is scoped to (empty if opened unscoped).
    pub action_name: String,
    /// Canonical device id this approval is bound to (empty if opened unscoped).
    pub device_id: String,
    /// Proto DeviceTier integer this approval is scoped to.
    pub device_tier: i32,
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

/// Compute the canonical HMAC-SHA256 approval credential over an approval flow.
///
/// The MAC binds the credential to `approval_id`, `request_hash`, and `nonce`
/// using length-prefixed domain separation so a credential for one flow or
/// request cannot be replayed on another, and a compromised gateway (which
/// only sees `approval_id` and `request_hash`, never `key`) cannot forge it.
pub fn compute_approval_mac(
    key: &[u8],
    approval_id: &str,
    request_hash: &str,
    nonce: &[u8],
) -> [u8; 32] {
    let mut msg =
        Vec::with_capacity(21 + 4 + approval_id.len() + 4 + request_hash.len() + 4 + nonce.len());
    msg.extend_from_slice(b"farwarden-approval-v1");
    append_len_prefixed(&mut msg, approval_id.as_bytes());
    append_len_prefixed(&mut msg, request_hash.as_bytes());
    append_len_prefixed(&mut msg, nonce);
    hmac_sha256(key, &msg)
}

fn append_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

/// HMAC-SHA256 computed with the `hmac` crate (Req6).
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// Constant-time byte-slice equality using `subtle` (Req6).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Parse an approval verification key from file contents.
///
/// Accepts either:
/// - 64 hexadecimal characters (optionally followed by trailing whitespace/newline),
///   decoded into a 32-byte key; or
/// - raw key bytes of at least [`MIN_APPROVAL_KEY_LEN`] (32) bytes.
pub fn parse_approval_key(bytes: &[u8]) -> Result<Vec<u8>, ApprovalError> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let decoded = hex::decode(trimmed)
                .map_err(|e| ApprovalError::InvalidVerifierKey(e.to_string()))?;
            return Ok(decoded);
        }
    }
    if bytes.len() < MIN_APPROVAL_KEY_LEN {
        return Err(ApprovalError::InvalidVerifierKey(format!(
            "key must be at least {} bytes (got {})",
            MIN_APPROVAL_KEY_LEN,
            bytes.len()
        )));
    }
    Ok(bytes.to_vec())
}

/// The approval state machine.
///
/// This is an in-memory store (TODO(0014) persists it). It is the sole
/// authority for whether an approval is valid.
#[derive(Debug)]
pub struct ApprovalStateMachine {
    flows: HashMap<String, ApprovalFlow>,
    hmac_key: Option<Vec<u8>>,
}

impl Default for ApprovalStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalStateMachine {
    /// Create a new, empty state machine with no verifier key configured.
    ///
    /// Without a verifier key, [`ApprovalStateMachine::approve`] fails closed
    /// and rejects all approval attempts.
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
            hmac_key: None,
        }
    }

    /// Create a state machine configured with an HMAC-SHA256 verification key.
    pub fn with_hmac_key(key: Vec<u8>) -> Result<Self, ApprovalError> {
        if key.len() < MIN_APPROVAL_KEY_LEN {
            return Err(ApprovalError::InvalidVerifierKey(format!(
                "key must be at least {} bytes (got {})",
                MIN_APPROVAL_KEY_LEN,
                key.len()
            )));
        }
        let mut sm = Self::new();
        sm.hmac_key = Some(key);
        Ok(sm)
    }

    /// Open a new unscoped approval flow for the given request hash and TTL (seconds).
    ///
    /// Returns the flow. The caller (gateway) uses the flow id and request hash
    /// to notify the human and collect their reply.
    ///
    /// When the pending cap [`MAX_PENDING_APPROVALS`] is reached, returns a
    /// sentinel flow that is immediately `Rejected` so the caller can surface
    /// the error without panicking. Prefer [`ApprovalStateMachine::try_open_scoped`]
    /// when the caller needs to distinguish the cap condition.
    pub fn open(&mut self, request_hash: &str, ttl_seconds: u64) -> ApprovalFlow {
        self.open_scoped(request_hash, "", "", 0, ttl_seconds)
    }

    /// Open a new approval flow bound to a specific action, device id, and device tier.
    ///
    /// Prunes expired flows first, then enforces the pending cap
    /// [`MAX_PENDING_APPROVALS`]. The id is a 128-bit random value from the OS
    /// CSPRNG (Req4).
    ///
    /// When the pending cap is reached, returns a sentinel flow that is
    /// immediately `Rejected` (no panic). Prefer
    /// [`ApprovalStateMachine::try_open_scoped`] to detect the cap as an error.
    pub fn open_scoped(
        &mut self,
        request_hash: &str,
        action_name: &str,
        device_id: &str,
        device_tier: i32,
        ttl_seconds: u64,
    ) -> ApprovalFlow {
        match self.try_open_scoped(
            request_hash,
            action_name,
            device_id,
            device_tier,
            ttl_seconds,
        ) {
            Ok(flow) => flow,
            Err(ApprovalError::TooManyPending(_)) => {
                // Sentinel flow that is immediately rejected; the server layer
                // surfaces the cap condition to the caller.
                ApprovalFlow {
                    id: random_approval_id(),
                    request_hash: request_hash.to_string(),
                    action_name: action_name.to_string(),
                    device_id: device_id.to_string(),
                    device_tier,
                    created_at: now_secs(),
                    expires_at: 0,
                    status: ApprovalStatus::Rejected,
                }
            }
            Err(_) => {
                // No other error path exists for opening a flow.
                ApprovalFlow {
                    id: random_approval_id(),
                    request_hash: request_hash.to_string(),
                    action_name: action_name.to_string(),
                    device_id: device_id.to_string(),
                    device_tier,
                    created_at: now_secs(),
                    expires_at: 0,
                    status: ApprovalStatus::Rejected,
                }
            }
        }
    }

    /// Open a new approval flow, enforcing the pending cap.
    ///
    /// Returns [`ApprovalError::TooManyPending`] when the number of unresolved
    /// flows is at [`MAX_PENDING_APPROVALS`].
    pub fn try_open_scoped(
        &mut self,
        request_hash: &str,
        action_name: &str,
        device_id: &str,
        device_tier: i32,
        ttl_seconds: u64,
    ) -> Result<ApprovalFlow, ApprovalError> {
        let now = now_secs();
        self.prune_expired(now);

        let pending = self
            .flows
            .values()
            .filter(|f| f.status == ApprovalStatus::Pending)
            .count();
        if pending >= MAX_PENDING_APPROVALS {
            return Err(ApprovalError::TooManyPending(MAX_PENDING_APPROVALS));
        }

        let id = random_approval_id();
        let flow = ApprovalFlow {
            id,
            request_hash: request_hash.to_string(),
            action_name: action_name.to_string(),
            device_id: device_id.to_string(),
            device_tier,
            created_at: now,
            expires_at: now.saturating_add(i64::try_from(ttl_seconds).unwrap_or(i64::MAX)),
            status: ApprovalStatus::Pending,
        };
        self.flows.insert(flow.id.clone(), flow.clone());
        Ok(flow)
    }

    /// Remove expired flows from the store (Req4 expiry cleanup).
    fn prune_expired(&mut self, now: i64) {
        self.flows.retain(|_, f| !f.is_expired_at(now));
    }

    /// Attempt to approve a flow with the given credential (no nonce).
    pub fn approve(
        &mut self,
        approval_id: &str,
        credential: &[u8],
        now: i64,
    ) -> Result<ApprovalFlow, ApprovalError> {
        self.approve_with_nonce(approval_id, credential, &[], now)
    }

    /// Attempt to approve a flow with the given credential and optional nonce.
    ///
    /// Verifies the HMAC-SHA256 tag over `(approval_id, request_hash, nonce)`
    /// in constant time. Fails closed if no verification key is configured,
    /// the flow is unknown/expired/resolved, or the credential tag does not
    /// match.
    pub fn approve_with_nonce(
        &mut self,
        approval_id: &str,
        credential: &[u8],
        nonce: &[u8],
        now: i64,
    ) -> Result<ApprovalFlow, ApprovalError> {
        let Some(key) = &self.hmac_key else {
            return Err(ApprovalError::VerifierNotConfigured);
        };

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

        if credential.is_empty() {
            return Err(ApprovalError::InvalidCredential(
                "credential is empty".to_string(),
            ));
        }

        let expected = compute_approval_mac(key, &flow.id, &flow.request_hash, nonce);
        // Accept raw 32-byte MAC or 64-byte hex-encoded MAC.
        let matched = if credential.len() == 32 {
            constant_time_eq(credential, &expected)
        } else if credential.len() == 64 {
            match hex::decode(credential) {
                Ok(decoded) if decoded.len() == 32 => constant_time_eq(&decoded, &expected),
                _ => false,
            }
        } else {
            false
        };

        if !matched {
            return Err(ApprovalError::InvalidCredential(
                "signature verification failed".to_string(),
            ));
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

    /// Mark an approved flow as consumed (single-use). Returns the flow.
    ///
    /// Fails if the flow is not currently `Approved` (Req4).
    pub fn consume(&mut self, approval_id: &str) -> Result<ApprovalFlow, ApprovalError> {
        let flow = self
            .flows
            .get_mut(approval_id)
            .ok_or_else(|| ApprovalError::NotFound(approval_id.to_string()))?;
        if flow.status != ApprovalStatus::Approved {
            return Err(ApprovalError::AlreadyConsumed(approval_id.to_string()));
        }
        flow.status = ApprovalStatus::Consumed;
        Ok(flow.clone())
    }

    /// Unconsume a flow (rollback when credential issuance fails after consumption).
    pub fn unconsume(&mut self, approval_id: &str) -> Result<ApprovalFlow, ApprovalError> {
        let flow = self
            .flows
            .get_mut(approval_id)
            .ok_or_else(|| ApprovalError::NotFound(approval_id.to_string()))?;
        if flow.status != ApprovalStatus::Consumed {
            return Err(ApprovalError::AlreadyConsumed(approval_id.to_string()));
        }
        flow.status = ApprovalStatus::Approved;
        Ok(flow.clone())
    }

    /// Look up a flow by id.
    pub fn get(&self, approval_id: &str) -> Option<&ApprovalFlow> {
        self.flows.get(approval_id)
    }
}

/// Generate a 128-bit random approval id from the OS CSPRNG (Req4).
fn random_approval_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("OS CSPRNG must be available");
    hex::encode(bytes)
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
    fn verifier_without_key_fails_closed() {
        let mut sm = ApprovalStateMachine::new();
        let flow = sm.open("hash", 60);
        let err = sm.approve(&flow.id, &[0u8; 32], now_secs()).unwrap_err();
        assert_eq!(err, ApprovalError::VerifierNotConfigured);
    }

    #[test]
    fn short_hmac_key_is_rejected() {
        let err = ApprovalStateMachine::with_hmac_key(vec![0u8; 16]).unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidVerifierKey(_)));
    }

    #[test]
    fn approval_timeout_defaults_to_reject() {
        let key = vec![0x42u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let flow = sm.open("hash", 1);
        let mac = compute_approval_mac(&key, &flow.id, &flow.request_hash, b"");
        let err = sm
            .approve_with_nonce(&flow.id, &mac, b"", now_secs() + 2)
            .unwrap_err();
        assert_eq!(err, ApprovalError::Expired(flow.id));
    }

    #[test]
    fn approval_with_valid_hmac_succeeds() {
        let key = vec![0x55u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let flow = sm.open("hash", 60);
        let mac = compute_approval_mac(&key, &flow.id, &flow.request_hash, b"");
        let approved = sm
            .approve_with_nonce(&flow.id, &mac, b"", now_secs())
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);
    }

    #[test]
    fn approval_with_hex_hmac_succeeds() {
        let key = vec![0x55u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let flow = sm.open("hash", 60);
        let mac = compute_approval_mac(&key, &flow.id, &flow.request_hash, b"");
        let hex_mac = hex::encode(mac);
        let approved = sm
            .approve_with_nonce(&flow.id, hex_mac.as_bytes(), b"", now_secs())
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);
    }

    #[test]
    fn raw_request_hash_is_rejected_even_with_key() {
        let key = vec![0x55u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let flow = sm.open("hash", 60);
        let err = sm
            .approve_with_nonce(&flow.id, flow.request_hash.as_bytes(), b"", now_secs())
            .unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));
    }

    #[test]
    fn credential_for_different_flow_or_nonce_rejected() {
        let key = vec![0x55u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let flow_a = sm.open("hash-a", 60);
        let flow_b = sm.open("hash-b", 60);
        let mac_a = compute_approval_mac(&key, &flow_a.id, &flow_a.request_hash, b"nonce-a");
        // Wrong flow.
        let err = sm
            .approve_with_nonce(&flow_b.id, &mac_a, b"nonce-a", now_secs())
            .unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));
        // Wrong nonce.
        let err = sm
            .approve_with_nonce(&flow_a.id, &mac_a, b"nonce-b", now_secs())
            .unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));
    }

    #[test]
    fn approval_with_empty_credential_rejected() {
        let key = vec![0x55u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let flow = sm.open("hash", 60);
        let err = sm
            .approve_with_nonce(&flow.id, b"", b"", now_secs())
            .unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));
    }

    #[test]
    fn unknown_flow_rejected() {
        let key = vec![0x55u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let err = sm
            .approve_with_nonce("nope", &[0u8; 32], b"", now_secs())
            .unwrap_err();
        assert_eq!(err, ApprovalError::NotFound("nope".to_string()));
    }

    #[test]
    fn double_approval_rejected() {
        let key = vec![0x55u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let flow = sm.open("hash", 60);
        let mac = compute_approval_mac(&key, &flow.id, &flow.request_hash, b"");
        sm.approve_with_nonce(&flow.id, &mac, b"", now_secs())
            .unwrap();
        let err = sm
            .approve_with_nonce(&flow.id, &mac, b"", now_secs())
            .unwrap_err();
        assert_eq!(err, ApprovalError::AlreadyResolved(flow.id));
    }

    #[test]
    fn parse_approval_key_accepts_hex_and_raw() {
        let hex_key = hex::encode([0x11u8; 32]);
        assert_eq!(
            parse_approval_key(hex_key.as_bytes()).unwrap(),
            vec![0x11u8; 32]
        );
        assert_eq!(parse_approval_key(&[0x22u8; 32]).unwrap(), vec![0x22u8; 32]);
    }

    #[test]
    fn rfc2104_hmac_sha256_test_vector() {
        // RFC 4231 test case 1: key = 0x0b * 20, data = "Hi There".
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        let mac = hmac_sha256(&key, data);
        assert_eq!(hex::encode(mac), expected);
    }

    #[test]
    fn approval_id_is_128_bit_random() {
        let mut sm = ApprovalStateMachine::new();
        let a = sm.open("hash-a", 60);
        let b = sm.open("hash-b", 60);
        // 16 bytes = 32 hex chars.
        assert_eq!(a.id.len(), 32);
        assert_eq!(b.id.len(), 32);
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn consumed_approval_cannot_be_reused() {
        let key = vec![0x55u8; 32];
        let mut sm = ApprovalStateMachine::with_hmac_key(key.clone()).unwrap();
        let flow = sm.open("hash", 60);
        let flow_id = flow.id.clone();
        let mac = compute_approval_mac(&key, &flow.id, &flow.request_hash, b"");
        sm.approve_with_nonce(&flow.id, &mac, b"", now_secs())
            .unwrap();
        // Consume once.
        sm.consume(&flow.id).unwrap();
        // Consuming again fails.
        let err = sm.consume(&flow.id).unwrap_err();
        assert_eq!(err, ApprovalError::AlreadyConsumed(flow_id.clone()));
        // Re-approving a consumed flow fails.
        let err = sm
            .approve_with_nonce(&flow.id, &mac, b"", now_secs())
            .unwrap_err();
        assert_eq!(err, ApprovalError::AlreadyResolved(flow_id));
    }

    #[test]
    fn pending_cap_is_enforced() {
        let mut sm = ApprovalStateMachine::new();
        for i in 0..MAX_PENDING_APPROVALS {
            sm.open(&format!("hash-{i}"), 60);
        }
        let err = sm.try_open_scoped("hash-over", "", "", 0, 60).unwrap_err();
        assert_eq!(err, ApprovalError::TooManyPending(MAX_PENDING_APPROVALS));
    }

    #[test]
    fn expired_flows_are_pruned_on_open() {
        let mut sm = ApprovalStateMachine::new();
        // Open a flow with a 0-second TTL so it is already expired.
        let expired = sm.open("hash-expired", 0);
        assert_eq!(sm.flows.len(), 1);
        // Opening a new flow prunes the expired one.
        let fresh = sm.open("hash-fresh", 60);
        assert_eq!(sm.flows.len(), 1);
        assert!(sm.get(&expired.id).is_none());
        assert!(sm.get(&fresh.id).is_some());
    }
}
