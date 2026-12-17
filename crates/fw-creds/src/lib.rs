//! Farwarden short-lived credential broker.
//!
//! This crate defines the [`CredentialBroker`] trait and a [`DummyBroker`]
//! implementation. The broker issues **short-lived, scoped** credentials for
//! approved actions. Long-lived credentials exist only on the `guardd` side;
//! the Go gateway and the agent never see them.
//!
//! # Future integrations (TODO)
//!
//! The broker is designed to be backed by real credential systems later:
//!
//! - **SSH certificates**: issue a short-lived OpenSSH user certificate signed
//!   by a CA held by `guardd`, scoped to a single host and command.
//! - **AWS STS**: call `AssumeRole` with a session policy scoped to the
//!   approved action, returning temporary credentials with a short TTL.
//! - **GitHub App**: mint a short-lived installation access token scoped to a
//!   single repository and permission set.
//! - **Cloudflare restricted tokens**: create a scoped API token with a short
//!   TTL and minimal permissions.
//!
//! In all cases, the long-lived root secret stays on the `guardd` side and is
//! never returned to the caller. The broker returns only an opaque handle and
//! metadata (expiry, scopes); the actual secret material is delivered to the
//! executor through a separate, audited channel (TODO).
//!
//! # Unimplemented checklist
//!
//! - TODO(0009): Implement the SSH certificate broker.
//! - TODO(0010): Implement the AWS STS broker.
//! - TODO(0011): Implement the GitHub App broker.
//! - TODO(0012): Implement the Cloudflare restricted-token broker.
//! - TODO(0013): Define how secret material is delivered to the executor
//!   without passing through the Go gateway's memory (e.g. a separate socket
//!   or a one-time secret file with restrictive permissions).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Errors produced by the credential broker.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CredError {
    /// The requested TTL exceeds the broker's maximum.
    #[error("requested TTL {requested}s exceeds maximum {max}s")]
    TtlTooLong { requested: u32, max: u32 },
    /// The requested TTL is zero.
    #[error("TTL must be greater than zero")]
    ZeroTtl,
    /// The action is not allowed to receive a credential.
    #[error("action '{0}' is not allowed to receive a credential")]
    ActionNotAllowed(String),
}

/// A short-lived, scoped credential handle.
///
/// This object contains **no secret material**. It is an opaque handle plus
/// metadata. The actual secret is delivered to the executor through a separate
/// audited channel (TODO(0013)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortLivedCredential {
    /// Opaque credential identifier.
    pub credential_id: String,
    /// The action this credential is scoped to.
    pub action_name: String,
    /// Scopes the credential is valid for.
    pub scopes: Vec<String>,
    /// Expiry as Unix timestamp (seconds).
    pub expires_at: i64,
    /// TTL in seconds.
    pub ttl_seconds: u32,
}

impl ShortLivedCredential {
    /// Whether the credential is expired at the given Unix timestamp.
    pub fn is_expired_at(&self, now: i64) -> bool {
        now >= self.expires_at
    }
}

/// The credential broker trait.
///
/// Implementations issue short-lived, scoped credentials. The broker is the
/// only component that holds long-lived secrets.
pub trait CredentialBroker: Send + Sync {
    /// Issue a short-lived credential for an approved action.
    fn issue(
        &self,
        action_name: &str,
        scopes: &[String],
        ttl_seconds: u32,
    ) -> Result<ShortLivedCredential, CredError>;

    /// The maximum TTL the broker will issue, in seconds.
    fn max_ttl_seconds(&self) -> u32;
}

/// A dummy broker that issues opaque handles without any real secret material.
///
/// This is the scaffold implementation. It is safe to use in dry-run mode and
/// tests. It never touches any real credential system.
#[derive(Debug)]
pub struct DummyBroker {
    /// Maximum TTL in seconds.
    max_ttl: u32,
    /// Counter used to generate unique credential ids.
    counter: std::sync::atomic::AtomicU64,
}

impl DummyBroker {
    /// Create a new dummy broker with the given maximum TTL (seconds).
    pub fn new(max_ttl: u32) -> Self {
        Self {
            max_ttl,
            counter: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

impl Default for DummyBroker {
    fn default() -> Self {
        Self::new(300)
    }
}

impl CredentialBroker for DummyBroker {
    fn issue(
        &self,
        action_name: &str,
        scopes: &[String],
        ttl_seconds: u32,
    ) -> Result<ShortLivedCredential, CredError> {
        if ttl_seconds == 0 {
            return Err(CredError::ZeroTtl);
        }
        if ttl_seconds > self.max_ttl {
            return Err(CredError::TtlTooLong {
                requested: ttl_seconds,
                max: self.max_ttl,
            });
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let seq = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Deterministic opaque id derived from action + seq + time. No secret.
        let mut hasher = Sha256::new();
        hasher.update(action_name.as_bytes());
        hasher.update(b"\x00");
        hasher.update(seq.to_string().as_bytes());
        hasher.update(b"\x00");
        hasher.update(now.to_string().as_bytes());
        let credential_id = format!("dummy-{}", hex::encode(&hasher.finalize()[..8]));

        Ok(ShortLivedCredential {
            credential_id,
            action_name: action_name.to_string(),
            scopes: scopes.to_vec(),
            expires_at: now + i64::from(ttl_seconds),
            ttl_seconds,
        })
    }

    fn max_ttl_seconds(&self) -> u32 {
        self.max_ttl
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dummy_broker_issues_credential() {
        let broker = DummyBroker::new(300);
        let cred = broker
            .issue("runbook:restart_service", &["ssh:host-1".to_string()], 60)
            .unwrap();
        assert_eq!(cred.action_name, "runbook:restart_service");
        assert_eq!(cred.ttl_seconds, 60);
        assert_eq!(cred.scopes, vec!["ssh:host-1".to_string()]);
        assert!(cred.credential_id.starts_with("dummy-"));
    }

    #[test]
    fn dummy_broker_rejects_zero_ttl() {
        let broker = DummyBroker::new(300);
        assert_eq!(
            broker.issue("runbook:restart_service", &[], 0).unwrap_err(),
            CredError::ZeroTtl
        );
    }

    #[test]
    fn dummy_broker_rejects_ttl_too_long() {
        let broker = DummyBroker::new(300);
        assert_eq!(
            broker
                .issue("runbook:restart_service", &[], 301)
                .unwrap_err(),
            CredError::TtlTooLong {
                requested: 301,
                max: 300
            }
        );
    }

    #[test]
    fn credential_expiry() {
        let broker = DummyBroker::new(300);
        let cred = broker.issue("runbook:disk_usage", &[], 60).unwrap();
        assert!(!cred.is_expired_at(cred.expires_at - 1));
        assert!(cred.is_expired_at(cred.expires_at));
    }
}
