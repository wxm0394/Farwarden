//! SSH CA key loading and OpenSSH User Certificate issuance for `farwarden-guardd`.

use ssh_key::certificate::{Builder, CertType};
use ssh_key::{Algorithm, PrivateKey, PublicKey};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, thiserror::Error)]
pub enum SshCaError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SSH key error: {0}")]
    SshKey(#[from] ssh_key::Error),
    #[error("Invalid CA key permissions or owner: {0}")]
    Validation(String),
    #[error("Invalid request: {0}")]
    InvalidRequest(String),
}

/// Validates that the CA key file is a regular file owned by EUID with permissions 0600.
pub fn validate_ca_key_file(path: &Path) -> Result<(), SshCaError> {
    let meta = std::fs::metadata(path).map_err(|e| {
        SshCaError::Validation(format!(
            "failed to stat SSH CA key file {}: {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(SshCaError::Validation(format!(
            "SSH CA key file {} is not a regular file",
            path.display()
        )));
    }
    let euid = nix::unistd::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(SshCaError::Validation(format!(
            "SSH CA key file {} owner {} does not match effective UID {euid}",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.mode() & 0o7777;
    if mode != 0o600 {
        return Err(SshCaError::Validation(format!(
            "SSH CA key file {} mode {mode:04o} must be 0600",
            path.display()
        )));
    }
    Ok(())
}

pub struct SshCa {
    key: PrivateKey,
}

impl SshCa {
    /// Load CA private key from file after validating file security properties.
    pub fn load_from_file(path: &Path) -> Result<Self, SshCaError> {
        validate_ca_key_file(path)?;
        let key = PrivateKey::read_openssh_file(path)?;
        if key.algorithm() != Algorithm::Ed25519 {
            return Err(SshCaError::Validation(
                "SSH CA key must be an ed25519 private key".to_string(),
            ));
        }
        Ok(Self { key })
    }

    /// Load CA private key from string in memory (for tests).
    pub fn from_openssh(pem_or_openssh: &str) -> Result<Self, SshCaError> {
        let key = PrivateKey::from_openssh(pem_or_openssh)?;
        if key.algorithm() != Algorithm::Ed25519 {
            return Err(SshCaError::Validation(
                "SSH CA key must be an ed25519 private key".to_string(),
            ));
        }
        Ok(Self { key })
    }

    /// Issue an SSH User Certificate for the gateway's ephemeral public key.
    ///
    /// Properties:
    /// - `valid_after`: current time (unix epoch)
    /// - `valid_before`: current time + min(requested_ttl, 300)
    /// - `principal`: device_id
    /// - `critical_options`: force-command=<force_command>
    /// - zero extensions (no pty, no port forwarding, no agent forwarding)
    pub fn issue_certificate(
        &self,
        public_key_bytes: &[u8],
        device_id: &str,
        force_command: &str,
        ttl_seconds: u32,
    ) -> Result<Vec<u8>, SshCaError> {
        let user_pubkey = PublicKey::from_bytes(public_key_bytes)
            .or_else(|_| {
                PublicKey::from_openssh(std::str::from_utf8(public_key_bytes).unwrap_or(""))
            })
            .map_err(|e| {
                SshCaError::InvalidRequest(format!("invalid ephemeral public key: {e}"))
            })?;

        if user_pubkey.algorithm() != Algorithm::Ed25519 || ttl_seconds == 0 {
            return Err(SshCaError::InvalidRequest(
                "expected an Ed25519 public key and positive TTL".into(),
            ));
        }

        let ttl = std::cmp::min(ttl_seconds, 300) as u64;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| SshCaError::InvalidRequest(e.to_string()))?
            .as_secs();

        let valid_after = now;
        let valid_before = now + ttl;

        let mut builder = Builder::new_with_random_nonce(
            &mut rand::thread_rng(),
            &user_pubkey,
            valid_after,
            valid_before,
        )?;
        builder.cert_type(CertType::User)?;
        builder.key_id(format!("farwarden-{device_id}-{now}"))?;
        builder.valid_principal(device_id)?;
        builder.critical_option("force-command", force_command)?;

        // Note: No extensions added (zero extensions for pty/forwarding).
        let cert = builder.sign(&self.key)?;
        let cert_bytes = cert.to_bytes()?;
        Ok(cert_bytes)
    }
}
