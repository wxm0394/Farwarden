//! Peer identity verification via `SO_PEERCRED`.
//!
//! On Linux, `SO_PEERCRED` returns the PID, UID, and GID of the process on the
//! other end of a Unix domain socket. guardd uses this to verify that the
//! connecting process is running as the expected UID (the gateway user).
//!
//! # Security invariants
//!
//! - Only the configured allowed UID may connect. All other UIDs are rejected.
//! - This check runs on every connection, before any RPC is processed.
//!
//! # Unimplemented checklist
//!
//! - TODO(0017): Also verify the peer executable path (via `/proc/<pid>/exe`)
//!   to defend against a same-UID process that is not the gateway.

#![forbid(unsafe_code)]

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::os::fd::AsFd;
use thiserror::Error;

/// Errors produced by peer verification.
#[derive(Debug, Error)]
pub enum PeerError {
    /// The peer UID does not match the allowed UID.
    #[error("peer UID {peer} does not match allowed UID {allowed}")]
    UidMismatch { peer: u32, allowed: u32 },
    /// The socket option could not be read.
    #[error("failed to read SO_PEERCRED: {0}")]
    Io(#[from] nix::errno::Errno),
}

/// Verify that the peer on the other end of `stream` is running as `allowed_uid`.
///
/// Accepts any type that implements `AsFd` (e.g. `std::os::unix::net::UnixStream`
/// or `tokio::net::UnixStream`). Returns the peer's UID on success.
pub fn verify_peer_uid<S: AsFd>(stream: &S, allowed_uid: u32) -> Result<u32, PeerError> {
    let cred = getsockopt(stream, PeerCredentials)?;
    let peer_uid = cred.uid();
    if peer_uid != allowed_uid {
        return Err(PeerError::UidMismatch {
            peer: peer_uid,
            allowed: allowed_uid,
        });
    }
    Ok(peer_uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    /// Read the current process's real UID from `/proc/self/status` (safe, no
    /// libc dependency).
    fn current_uid() -> u32 {
        let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let uid: u32 = rest
                    .split_whitespace()
                    .next()
                    .expect("uid field")
                    .parse()
                    .expect("uid is a number");
                return uid;
            }
        }
        panic!("Uid: not found in /proc/self/status");
    }

    #[test]
    fn same_process_uid_matches() {
        // A socketpair's peer is the same process, so its UID equals our own.
        let (_a, b) = UnixStream::pair().unwrap();
        let our_uid = current_uid();
        assert_eq!(verify_peer_uid(&b, our_uid).unwrap(), our_uid);
    }

    #[test]
    fn mismatched_uid_is_rejected() {
        let (_a, b) = UnixStream::pair().unwrap();
        let our_uid = current_uid();
        // Use a UID that is definitely not ours (0 is root; if we are root,
        // use a large non-existent UID).
        let wrong = if our_uid == 0 { 424242 } else { 0 };
        let err = verify_peer_uid(&b, wrong).unwrap_err();
        match err {
            PeerError::UidMismatch { peer, allowed } => {
                assert_eq!(peer, our_uid);
                assert_eq!(allowed, wrong);
            }
            other => panic!("expected UidMismatch, got {:?}", other),
        }
    }
}
