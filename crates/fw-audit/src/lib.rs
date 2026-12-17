//! Farwarden append-only audit log with a hash chain.
//!
//! This crate implements the audit store used by `farwarden-guardd`. It is
//! **append-only**: records are only ever added, never modified or deleted.
//! Each record stores the SHA-256 hash of the previous record, forming a hash
//! chain. Tampering with any record breaks the chain and is detectable via
//! [`AuditStore::verify`].
//!
//! # Security invariants
//!
//! - Records are append-only. The store refuses to modify or delete existing
//!   records.
//! - Each record contains the hash of the previous record.
//! - **Secrets and credentials are never recorded.** The caller is responsible
//!   for passing only non-secret payloads; the store does not inspect payload
//!   content but the contract is enforced by the gateway and guardd.
//! - The audit database is writable only by the `guardd` system user (enforced
//!   by file permissions at the OS level, not by this crate).
//!
//! # Unimplemented checklist
//!
//! - TODO(0006): Add a monotonic sequence number that is also chained, so a
//!   deleted tail record is detectable even if the hash chain is recomputed.
//! - TODO(0007): Add periodic snapshot/checkpointing of the chain head to
//!   bound the cost of `verify` on very large logs.
//! - TODO(0008): Add a `verify_range(start, end)` API for partial verification.

#![forbid(unsafe_code)]

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors produced by the audit store.
#[derive(Debug, Error)]
pub enum AuditError {
    /// A database operation failed.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    /// An attempt was made to modify or delete an existing record.
    #[error("audit log is append-only; modification/deletion is not allowed")]
    AppendOnlyViolation,
    /// The chain is broken (tampering detected).
    #[error("audit chain is broken at index {index}: {reason}")]
    ChainBroken { index: u64, reason: String },
    /// The chain is empty.
    #[error("audit chain is empty")]
    EmptyChain,
}

/// A single audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Zero-based index of the record.
    pub index: u64,
    /// Canonical event type, e.g. `decision`, `approval`, `execution`, `result`.
    pub event_type: String,
    /// Non-secret payload.
    pub payload: String,
    /// Optional reference to a prior request hash.
    pub request_hash: Option<String>,
    /// SHA-256 of the previous record (hex). Empty for the first record.
    pub prev_hash: String,
    /// SHA-256 of this record (hex).
    pub record_hash: String,
}

/// The append-only audit store backed by SQLite.
#[derive(Debug)]
pub struct AuditStore {
    conn: Connection,
}

impl AuditStore {
    /// Open (or create) the audit database at `path`.
    ///
    /// The caller is responsible for ensuring the file is owned by the `guardd`
    /// system user and has restrictive permissions.
    pub fn open(path: &str) -> Result<Self, AuditError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS audit (
                 idx INTEGER PRIMARY KEY,
                 event_type TEXT NOT NULL,
                 payload TEXT NOT NULL,
                 request_hash TEXT,
                 prev_hash TEXT NOT NULL,
                 record_hash TEXT NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    /// Open an in-memory audit store (for tests).
    pub fn open_in_memory() -> Result<Self, AuditError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS audit (
                 idx INTEGER PRIMARY KEY,
                 event_type TEXT NOT NULL,
                 payload TEXT NOT NULL,
                 request_hash TEXT,
                 prev_hash TEXT NOT NULL,
                 record_hash TEXT NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    /// Append a record to the chain. Returns the appended record.
    ///
    /// The record's `prev_hash` is the hash of the previous record, and its
    /// `record_hash` is the SHA-256 of its own canonical serialization.
    pub fn append(
        &mut self,
        event_type: &str,
        payload: &str,
        request_hash: Option<&str>,
    ) -> Result<AuditRecord, AuditError> {
        let prev_hash = self.last_hash()?;
        let index = self.count()?;
        let record = AuditRecord {
            index,
            event_type: event_type.to_string(),
            payload: payload.to_string(),
            request_hash: request_hash.map(str::to_string),
            prev_hash,
            record_hash: String::new(),
        };
        let record_hash = hash_record(&record);
        let mut record = record;
        record.record_hash = record_hash;

        self.conn.execute(
            "INSERT INTO audit (idx, event_type, payload, request_hash, prev_hash, record_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.index as i64,
                record.event_type,
                record.payload,
                record.request_hash,
                record.prev_hash,
                record.record_hash,
            ],
        )?;
        Ok(record)
    }

    /// Verify the integrity of the entire hash chain.
    ///
    /// Returns the number of records verified on success, or a
    /// [`AuditError::ChainBroken`] describing the first broken link.
    ///
    /// An empty chain is trivially consistent and verifies as valid with a
    /// count of `0`; it is not an error. This lets a freshly-started guardd
    /// (which appends a `guardd_start` record on boot) report a valid chain
    /// even before any decision has been recorded.
    pub fn verify(&self) -> Result<u64, AuditError> {
        let records = self.all_records()?;
        if records.is_empty() {
            return Ok(0);
        }
        let mut prev_hash = String::new();
        for record in &records {
            if record.prev_hash != prev_hash {
                return Err(AuditError::ChainBroken {
                    index: record.index,
                    reason: format!(
                        "prev_hash mismatch: expected '{}', got '{}'",
                        prev_hash, record.prev_hash
                    ),
                });
            }
            let expected = hash_record(record);
            if expected != record.record_hash {
                return Err(AuditError::ChainBroken {
                    index: record.index,
                    reason: format!(
                        "record_hash mismatch: expected '{}', got '{}'",
                        expected, record.record_hash
                    ),
                });
            }
            prev_hash = record.record_hash.clone();
        }
        Ok(records.len() as u64)
    }

    /// Number of records in the chain.
    pub fn count(&self) -> Result<u64, AuditError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))?;
        Ok(n as u64)
    }

    /// The hash of the last record, or empty string if the chain is empty.
    fn last_hash(&self) -> Result<String, AuditError> {
        let n = self.count()?;
        if n == 0 {
            return Ok(String::new());
        }
        let h: String = self.conn.query_row(
            "SELECT record_hash FROM audit ORDER BY idx DESC LIMIT 1",
            [],
            |r| r.get(0),
        )?;
        Ok(h)
    }

    /// Load all records in index order.
    fn all_records(&self) -> Result<Vec<AuditRecord>, AuditError> {
        let mut stmt = self.conn.prepare(
            "SELECT idx, event_type, payload, request_hash, prev_hash, record_hash
             FROM audit ORDER BY idx ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AuditRecord {
                index: r.get::<_, i64>(0)? as u64,
                event_type: r.get(1)?,
                payload: r.get(2)?,
                request_hash: r.get(3)?,
                prev_hash: r.get(4)?,
                record_hash: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

/// Compute the SHA-256 hash of a record's canonical serialization.
///
/// The serialization is the concatenation of the record's fields (excluding the
/// `record_hash` itself, which is what we are computing). This is deterministic
/// and stable.
fn hash_record(record: &AuditRecord) -> String {
    let mut hasher = Sha256::new();
    hasher.update(record.index.to_string().as_bytes());
    hasher.update(b"\x00");
    hasher.update(record.event_type.as_bytes());
    hasher.update(b"\x00");
    hasher.update(record.payload.as_bytes());
    hasher.update(b"\x00");
    hasher.update(record.request_hash.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\x00");
    hasher.update(record.prev_hash.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_verify_ok() {
        let mut store = AuditStore::open_in_memory().unwrap();
        store.append("decision", "allow", None).unwrap();
        store.append("execution", "dry-run", Some("abc")).unwrap();
        store.append("result", "ok", None).unwrap();
        assert_eq!(store.verify().unwrap(), 3);
    }

    #[test]
    fn tampering_with_any_record_breaks_chain() {
        let mut store = AuditStore::open_in_memory().unwrap();
        store.append("decision", "allow", None).unwrap();
        store.append("execution", "dry-run", None).unwrap();
        store.append("result", "ok", None).unwrap();

        // Tamper with the middle record's payload directly in the DB.
        store
            .conn
            .execute("UPDATE audit SET payload = 'tampered' WHERE idx = 1", [])
            .unwrap();

        let err = store.verify().unwrap_err();
        match err {
            AuditError::ChainBroken { index, .. } => assert_eq!(index, 1),
            other => panic!("expected ChainBroken, got {:?}", other),
        }
    }

    #[test]
    fn tampering_with_first_record_breaks_chain() {
        let mut store = AuditStore::open_in_memory().unwrap();
        store.append("decision", "allow", None).unwrap();
        store.append("execution", "dry-run", None).unwrap();

        store
            .conn
            .execute("UPDATE audit SET event_type = 'tampered' WHERE idx = 0", [])
            .unwrap();

        let err = store.verify().unwrap_err();
        match err {
            AuditError::ChainBroken { index, .. } => assert_eq!(index, 0),
            other => panic!("expected ChainBroken, got {:?}", other),
        }
    }

    #[test]
    fn empty_chain_verifies_valid_with_zero_count() {
        // An empty chain is a valid (trivially consistent) chain: there is
        // nothing to tamper with. verify() must report valid with count 0,
        // not an error. Regression: previously an empty chain was treated as
        // an error, which made a freshly-started guardd report an invalid
        // audit chain.
        let store = AuditStore::open_in_memory().unwrap();
        assert_eq!(store.verify().unwrap(), 0);
    }

    #[test]
    fn append_only_no_update_api() {
        // There is no public update/delete API; this test documents the
        // invariant that the store only exposes append and verify.
        let mut store = AuditStore::open_in_memory().unwrap();
        store.append("decision", "allow", None).unwrap();
        assert_eq!(store.count().unwrap(), 1);
    }
}
