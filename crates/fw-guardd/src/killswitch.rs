//! Killswitch state for `farwarden-guardd`.
//!
//! When the killswitch is enabled, **all non-read-only actions are denied**.
//! The state is persisted to disk so it survives restarts.
//!
//! # Security invariants
//!
//! - When enabled, every action with risk > `READ_ONLY` is denied.
//! - The state is persisted atomically (write to temp file, then rename).
//! - The killswitch can be toggled by a human operator via the CLI; the
//!   gateway cannot bypass it.
//!
//! # Unimplemented checklist
//!
//! - TODO(0018): Add a "dead man's switch" that auto-enables the killswitch if
//!   guardd loses contact with the gateway for too long.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

/// Errors produced by the killswitch store.
#[derive(Debug, Error)]
pub enum KillswitchError {
    /// Failed to read or write the state file.
    #[error("killswitch state I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Failed to serialize or deserialize the state.
    #[error("killswitch state serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Persisted killswitch state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillswitchState {
    /// Whether the killswitch is enabled.
    pub enabled: bool,
    /// Unix timestamp (seconds) when the state was last changed.
    pub changed_at: i64,
}

impl Default for KillswitchState {
    fn default() -> Self {
        Self {
            enabled: false,
            changed_at: 0,
        }
    }
}

/// The killswitch store, backed by a JSON file on disk.
#[derive(Debug)]
pub struct KillswitchStore {
    path: std::path::PathBuf,
    state: KillswitchState,
}

impl KillswitchStore {
    /// Open (or create) the killswitch store at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, KillswitchError> {
        let path = path.as_ref().to_path_buf();
        let state = if path.exists() {
            let data = std::fs::read_to_string(&path)?;
            serde_json::from_str(&data)?
        } else {
            KillswitchState::default()
        };
        Ok(Self { path, state })
    }

    /// Current state.
    pub fn state(&self) -> &KillswitchState {
        &self.state
    }

    /// Whether the killswitch is enabled.
    pub fn is_enabled(&self) -> bool {
        self.state.enabled
    }

    /// Set the killswitch state and persist it atomically.
    pub fn set(&mut self, enabled: bool, now: i64) -> Result<(), KillswitchError> {
        self.state = KillswitchState {
            enabled,
            changed_at: now,
        };
        self.persist()
    }

    /// Persist the state atomically (write temp file, then rename).
    fn persist(&self) -> Result<(), KillswitchError> {
        let tmp = self.path.with_extension("tmp");
        let data = serde_json::to_string_pretty(&self.state)?;
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_disabled() {
        let dir = std::env::temp_dir().join(format!("fw-ks-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("killswitch.json");
        let _ = std::fs::remove_file(&path);
        let store = KillswitchStore::open(&path).unwrap();
        assert!(!store.is_enabled());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_persists_across_reopen() {
        let dir = std::env::temp_dir().join(format!("fw-ks-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("killswitch.json");
        let _ = std::fs::remove_file(&path);
        {
            let mut store = KillswitchStore::open(&path).unwrap();
            store.set(true, 12345).unwrap();
        }
        let store = KillswitchStore::open(&path).unwrap();
        assert!(store.is_enabled());
        assert_eq!(store.state().changed_at, 12345);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
