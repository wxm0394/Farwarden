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

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Minimum length (in bytes) of an HMAC-SHA256 approval verification key.
pub const MIN_APPROVAL_KEY_LEN: usize = 32;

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
    /// No approval verification key is configured on guardd (fail-closed).
    #[error("approval verifier key is not configured on guardd")]
    VerifierNotConfigured,
    /// The approval verification key does not meet security requirements.
    #[error("invalid approval verifier key: {0}")]
    InvalidVerifierKey(String),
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
    /// Canonical action name this approval is scoped to (empty if opened unscoped).
    pub action_name: String,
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

/// RFC 2104 HMAC-SHA256 implemented purely in safe Rust over `sha2::Sha256`.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut normalized_key = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        normalized_key[..32].copy_from_slice(&digest);
    } else {
        normalized_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= normalized_key[i];
        opad[i] ^= normalized_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Constant-time byte-slice equality check (assuming equal length).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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
    next_id: u64,
    instance_tag: String,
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
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let mut h = Sha256::new();
        h.update(nanos.to_le_bytes());
        h.update(pid.to_le_bytes());
        let tag = hex::encode(&h.finalize()[..4]);
        Self {
            flows: HashMap::new(),
            next_id: 0,
            instance_tag: tag,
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
    pub fn open(&mut self, request_hash: &str, ttl_seconds: u64) -> ApprovalFlow {
        self.open_scoped(request_hash, "", 0, ttl_seconds)
    }

    /// Open a new approval flow bound to a specific action and device tier.
    pub fn open_scoped(
        &mut self,
        request_hash: &str,
        action_name: &str,
        device_tier: i32,
        ttl_seconds: u64,
    ) -> ApprovalFlow {
        let now = now_secs();
        let id = format!("ap-{}-{:08x}", self.instance_tag, self.next_id);
        self.next_id += 1;
        let flow = ApprovalFlow {
            id,
            request_hash: request_hash.to_string(),
            action_name: action_name.to_string(),
            device_tier,
            created_at: now,
            expires_at: now.saturating_add(i64::try_from(ttl_seconds).unwrap_or(i64::MAX)),
            status: ApprovalStatus::Pending,
        };
        self.flows.insert(flow.id.clone(), flow.clone());
        flow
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

    fn test_key() -> Vec<u8> {
        vec![0x42u8; 32]
    }

    #[test]
    fn verifier_without_key_fails_closed() {
        let mut sm = ApprovalStateMachine::new();
        let flow = sm.open("reqhash", 60);
        // Even passing the raw request_hash (old placeholder) must be rejected.
        let err = sm
            .approve(&flow.id, b"reqhash", flow.created_at + 1)
            .unwrap_err();
        assert_eq!(err, ApprovalError::VerifierNotConfigured);
        assert_eq!(sm.get(&flow.id).unwrap().status, ApprovalStatus::Pending);
    }

    #[test]
    fn short_hmac_key_is_rejected() {
        let err = ApprovalStateMachine::with_hmac_key(vec![1u8; 16]).unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidVerifierKey(_)));
    }

    #[test]
    fn approval_timeout_defaults_to_reject() {
        let mut sm = ApprovalStateMachine::with_hmac_key(test_key()).unwrap();
        let flow = sm.open("reqhash", 1);
        let mac = compute_approval_mac(&test_key(), &flow.id, &flow.request_hash, &[]);
        // Simulate time passing beyond the TTL.
        let later = flow.expires_at + 1;
        let err = sm.approve(&flow.id, &mac, later).unwrap_err();
        assert_eq!(err, ApprovalError::Expired(flow.id.clone()));
        assert_eq!(sm.get(&flow.id).unwrap().status, ApprovalStatus::Rejected);
    }

    #[test]
    fn approval_with_valid_hmac_succeeds() {
        let mut sm = ApprovalStateMachine::with_hmac_key(test_key()).unwrap();
        let flow = sm.open("reqhash", 60);
        let mac = compute_approval_mac(&test_key(), &flow.id, &flow.request_hash, b"nonce-1");
        let approved = sm
            .approve_with_nonce(&flow.id, &mac, b"nonce-1", flow.created_at + 1)
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);
    }

    #[test]
    fn approval_with_hex_hmac_succeeds() {
        let mut sm = ApprovalStateMachine::with_hmac_key(test_key()).unwrap();
        let flow = sm.open("reqhash", 60);
        let mac = compute_approval_mac(&test_key(), &flow.id, &flow.request_hash, &[]);
        let hex_mac = hex::encode(mac);
        let approved = sm
            .approve(&flow.id, hex_mac.as_bytes(), flow.created_at + 1)
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);
    }

    #[test]
    fn raw_request_hash_is_rejected_even_with_key() {
        let mut sm = ApprovalStateMachine::with_hmac_key(test_key()).unwrap();
        let flow = sm.open("reqhash", 60);
        let err = sm
            .approve(&flow.id, b"reqhash", flow.created_at + 1)
            .unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));
    }

    #[test]
    fn credential_for_different_flow_or_nonce_rejected() {
        let mut sm = ApprovalStateMachine::with_hmac_key(test_key()).unwrap();
        let flow1 = sm.open("reqhash", 60);
        let flow2 = sm.open("reqhash", 60);
        let mac1 = compute_approval_mac(&test_key(), &flow1.id, &flow1.request_hash, b"n1");

        // Replaying flow1's MAC onto flow2 must fail.
        let err = sm
            .approve_with_nonce(&flow2.id, &mac1, b"n1", flow2.created_at + 1)
            .unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));

        // Wrong nonce for flow1 must fail.
        let err = sm
            .approve_with_nonce(&flow1.id, &mac1, b"n2", flow1.created_at + 1)
            .unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));
    }

    #[test]
    fn approval_with_empty_credential_rejected() {
        let mut sm = ApprovalStateMachine::with_hmac_key(test_key()).unwrap();
        let flow = sm.open("reqhash", 60);
        let err = sm.approve(&flow.id, b"", flow.created_at + 1).unwrap_err();
        assert!(matches!(err, ApprovalError::InvalidCredential(_)));
    }

    #[test]
    fn unknown_flow_rejected() {
        let mut sm = ApprovalStateMachine::with_hmac_key(test_key()).unwrap();
        let err = sm.approve("nope", &[0u8; 32], 0).unwrap_err();
        assert_eq!(err, ApprovalError::NotFound("nope".to_string()));
    }

    #[test]
    fn double_approval_rejected() {
        let mut sm = ApprovalStateMachine::with_hmac_key(test_key()).unwrap();
        let flow = sm.open("reqhash", 60);
        let mac = compute_approval_mac(&test_key(), &flow.id, &flow.request_hash, &[]);
        sm.approve(&flow.id, &mac, flow.created_at + 1).unwrap();
        let err = sm.approve(&flow.id, &mac, flow.created_at + 2).unwrap_err();
        assert_eq!(err, ApprovalError::AlreadyResolved(flow.id.clone()));
    }

    #[test]
    fn parse_approval_key_accepts_hex_and_raw() {
        let hex_key = "ab".repeat(32);
        let parsed = parse_approval_key(format!("{hex_key}\n").as_bytes()).unwrap();
        assert_eq!(parsed, vec![0xab; 32]);

        let raw_key = vec![0x7fu8; 32];
        let parsed = parse_approval_key(&raw_key).unwrap();
        assert_eq!(parsed, raw_key);

        let short = vec![0x7fu8; 16];
        assert!(matches!(
            parse_approval_key(&short).unwrap_err(),
            ApprovalError::InvalidVerifierKey(_)
        ));
    }

    #[test]
    fn rfc2104_hmac_sha256_test_vector() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
