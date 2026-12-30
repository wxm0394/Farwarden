//! Farwarden trusted core daemon (`farwarden-guardd`).
//!
//! This crate implements the gRPC service served over a local Unix domain
//! socket. It is the **only** authority for:
//!
//! - Policy decisions (via [`fw_policy`]).
//! - Approval verification and the approval state machine.
//! - Short-lived credential issuance (via [`fw_creds`]).
//! - Killswitch state.
//! - Audit-chain writes and verification (via [`fw_audit`]).
//!
//! # Security invariants
//!
//! - **Peer UID verification**: every connection is checked via `SO_PEERCRED`.
//!   Only the configured allowed UID may connect. Others are rejected.
//! - **Socket permissions**: the socket is created with mode `0600`.
//! - **Fail closed**: if the gateway cannot reach guardd, it must deny. guardd
//!   itself never grants anything without a policy decision.
//! - **Approval timeout**: an approval flow that is not approved within its TTL
//!   is rejected (default-deny on timeout).
//! - **Killswitch**: when enabled, all non-read-only actions are denied.
//! - **Audit DB**: writable only by the `guardd` system user (OS-level file
//!   permissions; the daemon does not relax them).
//!
//! # Unimplemented checklist
//!
//! - TODO(0001): Concrete approval credential scheme (signed token,
//!   challenge-response, or hardware-backed). The interface and threat notes
//!   are specified; the cryptographic details are open.
//! - TODO(0014): Persist approval state across restarts (currently in-memory).
//! - TODO(0015): Add a configurable approval TTL and per-approval expiry.
//! - TODO(0016): Add a `--verify` subcommand to check the audit chain on disk.

#![forbid(unsafe_code)]

pub mod approval;
pub mod inventory;
pub mod killswitch;
pub mod peer;
pub mod server;
pub mod ssh_ca;

pub mod guard {
    tonic::include_proto!("farwarden.guard.v2");
}

pub use fw_audit::AuditStore;
pub use killswitch::KillswitchStore;
pub use server::GuardService;
