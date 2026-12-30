//! `farwarden-guardd` — the trusted core daemon.
//!
//! This binary runs the gRPC service over two local Unix domain sockets:
//!
//! - **Gateway socket** (`--socket`, mode `0600`/`0660`): serves the
//!   `GuardService` (Decide, RequestApproval, Approve, IssueCredential,
//!   ReportExecution, VerifyChain, GetKillswitch). Only the gateway UID
//!   (`--allowed-uid`) may connect.
//! - **Admin socket** (`--admin-socket`, mode `0600`): serves the
//!   `AdminService` (SetKillswitch only). Only the admin UID (`--admin-uid`)
//!   may connect.
//!
//! Peer UIDs are verified via `SO_PEERCRED` on every connection. The audit
//! database and killswitch state are persisted to disk in the configured data
//! directory. The device inventory (`--inventory`) is loaded strictly and is
//! the sole authority for device -> tier resolution.

#![forbid(unsafe_code)]

use clap::Parser;
use fw_guardd::{
    approval::parse_approval_key,
    inventory::Inventory,
    peer::verify_peer_uid,
    server::{AdminService, GuardService},
    ssh_ca::SshCa,
    AuditStore, KillswitchStore,
};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use tonic::transport::Server;
use tracing::{error, info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "farwarden-guardd",
    version,
    about = "Farwarden trusted core daemon"
)]
struct Args {
    /// Unix domain socket path (gateway service).
    #[arg(
        long,
        default_value = "/run/farwarden/guardd.sock",
        env = "GUARDD_SOCKET"
    )]
    socket: PathBuf,

    /// Unix domain socket file mode (must be "0600" or "0660").
    #[arg(long, default_value = "0600", env = "GUARDD_SOCKET_MODE")]
    socket_mode: String,

    /// Unix domain socket path for the admin service (SetKillswitch only).
    #[arg(
        long,
        default_value = "/run/farwarden-admin/guardd-admin.sock",
        env = "GUARDD_ADMIN_SOCKET"
    )]
    admin_socket: PathBuf,

    /// Group name or GID for the admin socket file ownership (chgrp, mode 0660).
    #[arg(long, env = "GUARDD_ADMIN_SOCKET_GROUP")]
    admin_socket_group: Option<String>,

    /// Data directory for audit DB and killswitch state.
    #[arg(
        long,
        default_value = "/var/lib/farwarden-guardd",
        env = "GUARDD_DATA_DIR"
    )]
    data_dir: PathBuf,

    /// Path to the device inventory YAML (required).
    #[arg(long, env = "GUARDD_INVENTORY")]
    inventory: PathBuf,

    /// Username of the gateway process (allowed to connect).
    #[arg(long, env = "GUARDD_ALLOWED_USER", conflicts_with = "allowed_uid")]
    allowed_user: Option<String>,

    /// UID of the gateway process (allowed to connect).
    #[arg(long, env = "GUARDD_ALLOWED_UID")]
    allowed_uid: Option<u32>,

    /// Username of the admin process (allowed to connect to the admin socket).
    #[arg(long, env = "GUARDD_ADMIN_USER", conflicts_with = "admin_uid")]
    admin_user: Option<String>,

    /// UID of the admin process (allowed to connect to the admin socket).
    #[arg(long, env = "GUARDD_ADMIN_UID")]
    admin_uid: Option<u32>,

    /// Development and e2e only: allow the gateway (allowed) UID and the admin
    /// UID to be the same. Without this flag guardd refuses to start when the
    /// two UIDs are equal, because that would let the gateway connect to the
    /// admin socket (SetKillswitch) too.
    #[arg(long, env = "GUARDD_ALLOW_SAME_ADMIN_UID")]
    allow_same_admin_uid: bool,

    /// Approval TTL in seconds.
    #[arg(long, default_value_t = 300, env = "GUARDD_APPROVAL_TTL")]
    approval_ttl: u64,

    /// Path to the HMAC-SHA256 approval verification key file (>= 32 bytes or 64 hex chars).
    /// When omitted, all approval attempts fail closed.
    #[arg(long, env = "GUARDD_APPROVAL_KEY_FILE")]
    approval_key_file: Option<PathBuf>,

    /// Path to the ed25519 SSH CA private key file (0600 permissions checked on startup).
    #[arg(long, env = "GUARDD_SSH_CA_KEY_FILE")]
    ssh_ca_key_file: Option<PathBuf>,

    /// Log level (trace, debug, info, warn, error).
    #[arg(long, default_value = "info", env = "RUST_LOG")]
    log_level: String,
}

/// Resolve a Linux username to its UID using `getpwnam` via `nix::unistd::User`.
///
/// Returns an error if the user does not exist or lookup fails.
fn resolve_user_to_uid(name: &str) -> Result<u32, String> {
    match nix::unistd::User::from_name(name) {
        Ok(Some(user)) => Ok(user.uid.as_raw()),
        Ok(None) | Err(nix::errno::Errno::ENOENT) => {
            Err(format!("unknown user '{name}': user does not exist"))
        }
        Err(e) => Err(format!("failed to lookup user '{name}': {e}")),
    }
}

/// Resolve target UID from user string or explicit numeric UID.
fn resolve_target_uid(
    user_arg: Option<&str>,
    uid_arg: Option<u32>,
    flag_name: &str,
) -> Result<u32, String> {
    if let Some(user) = user_arg {
        resolve_user_to_uid(user)
    } else if let Some(uid) = uid_arg {
        Ok(uid)
    } else {
        Err(format!(
            "either --{flag_name}-user or --{flag_name}-uid must be specified"
        ))
    }
}

/// Validate that the gateway (allowed) UID and the admin UID are distinct.
///
/// If they are equal, the gateway process could connect to the admin socket and
/// flip the killswitch, so guardd refuses to start unless `allow_same` is set
/// (development and e2e only).
fn check_uid_separation(allowed_uid: u32, admin_uid: u32, allow_same: bool) -> Result<(), String> {
    if allowed_uid == admin_uid && !allow_same {
        return Err(format!(
            "refusing to start: allowed UID {allowed_uid} equals admin UID {admin_uid}; \
             the gateway would be able to reach the admin socket. \
             Pass --allow-same-admin-uid only for development and e2e."
        ));
    }
    Ok(())
}

/// Validate and parse the configured socket mode.
///
/// Only `0600` (same-UID only) and `0660` (owner + IPC group, still gated by
/// `SO_PEERCRED`) are accepted; world permissions are strictly rejected.
fn parse_socket_mode(mode: &str) -> Result<u32, String> {
    match mode.trim() {
        "0600" | "600" => Ok(0o600),
        "0660" | "660" => Ok(0o660),
        other => Err(format!(
            "invalid socket mode '{other}': only 0600 or 0660 is permitted"
        )),
    }
}

/// Validate the approval key file before use.
///
/// Enforces the startup checks from the security requirements:
/// - the file must be a regular file (not a symlink, device, etc.),
/// - the file owner must equal the effective UID of the daemon,
/// - the file mode must not grant any group/other permission
///   (`mode & 0o077 == 0`).
fn check_approval_key_file(path: &PathBuf) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("failed to stat approval key file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "approval key file {} is not a regular file",
            path.display()
        ));
    }
    let euid = nix::unistd::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(format!(
            "approval key file {} owner {} does not match effective UID {euid}",
            path.display(),
            meta.uid()
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "approval key file {} mode {mode:04o} grants group/other permissions (must be 0600 or stricter)",
            path.display()
        ));
    }
    Ok(())
}

/// Build a tracing `EnvFilter` from an optional env value and a CLI level.
/// Pure function: does not read the global environment or initialize tracing.
/// Falls back to "info" when neither input produces a valid filter, so an
/// invalid env var or CLI flag never panics.
fn build_filter(env_value: Option<&str>, level: &str) -> tracing_subscriber::EnvFilter {
    if let Some(env) = env_value {
        if let Ok(f) = tracing_subscriber::EnvFilter::try_new(env) {
            return f;
        }
    }
    if let Ok(f) = level.parse::<tracing_subscriber::EnvFilter>() {
        return f;
    }
    tracing_subscriber::EnvFilter::new("info")
}

/// Initialize tracing with the given log level. Falls back to "info" when
/// neither RUST_LOG nor the --log-level argument produce a valid filter,
/// so an invalid env var or CLI flag never panics.
fn init_logging(level: &str) {
    let env_value = std::env::var("RUST_LOG").ok();
    let filter = build_filter(env_value.as_deref(), level);
    // try_init (not init) so repeated calls in tests don't panic.
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

/// Resolve a group name or GID string to a `Gid`.
fn resolve_group(group: &str) -> Result<nix::unistd::Gid, String> {
    if let Ok(gid) = group.parse::<u32>() {
        Ok(nix::unistd::Gid::from_raw(gid))
    } else {
        match nix::unistd::Group::from_name(group) {
            Ok(Some(grp)) => Ok(grp.gid),
            Ok(None) | Err(nix::errno::Errno::ENOENT) => {
                Err(format!("unknown group '{group}': group does not exist"))
            }
            Err(e) => Err(format!("failed to lookup group '{group}': {e}")),
        }
    }
}

/// Bind a Unix socket with a strict umask to prevent any permissive permissions window,
/// then optionally set explicit mode and group ownership (chgrp).
fn bind_socket(path: &PathBuf, mode: u32, group: Option<&str>) -> Result<UnixListener, String> {
    if path.exists() {
        std::fs::remove_file(path)
            .map_err(|e| format!("failed to remove stale socket {}: {e}", path.display()))?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create socket parent directory {}: {e}",
                parent.display()
            )
        })?;
    }

    // Set restrictive umask (0077 -> socket created as 0700 max) before bind to prevent
    // any window where group/world could access the socket before chmod/chgrp.
    let old_umask = nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
    let bind_result = UnixListener::bind(path);
    nix::sys::stat::umask(old_umask);

    let listener =
        bind_result.map_err(|e| format!("failed to bind Unix socket {}: {e}", path.display()))?;

    // Perform chgrp if a group was specified.
    if let Some(group_str) = group {
        let gid = resolve_group(group_str)?;
        nix::unistd::chown(path, None, Some(gid)).map_err(|e| {
            format!(
                "failed to chgrp socket {} to group '{group_str}' (GID {}): {e}",
                path.display(),
                gid.as_raw()
            )
        })?;
    }

    // Set explicit permissions (e.g. 0600 or 0660).
    let mut perms = std::fs::metadata(path)
        .map_err(|e| format!("failed to stat socket {}: {e}", path.display()))?
        .permissions();
    perms.set_mode(mode);
    std::fs::set_permissions(path, perms).map_err(|e| {
        format!(
            "failed to set socket permissions on {}: {e}",
            path.display()
        )
    })?;

    info!(
        "listening on {} (mode {:04o}{})",
        path.display(),
        mode,
        group.map_or(String::new(), |g| format!(", group {g}"))
    );
    Ok(listener)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Initialize tracing.
    init_logging(&args.log_level);

    let allowed_uid =
        resolve_target_uid(args.allowed_user.as_deref(), args.allowed_uid, "allowed")?;
    let admin_uid = resolve_target_uid(args.admin_user.as_deref(), args.admin_uid, "admin")?;

    // Refuse to start when the gateway UID and the admin UID are the same:
    // that would let the gateway process connect to the admin socket and flip
    // the killswitch. Only --allow-same-admin-uid (development/e2e) permits it.
    check_uid_separation(allowed_uid, admin_uid, args.allow_same_admin_uid)?;

    let socket_mode = parse_socket_mode(&args.socket_mode)?;

    // Ensure data directory exists.
    std::fs::create_dir_all(&args.data_dir).map_err(|e| {
        format!(
            "failed to create data directory {}: {e}",
            args.data_dir.display()
        )
    })?;

    // Load the device inventory strictly (regular file, mode <= 0640, no
    // unknown fields, no unknown devices at decision time).
    let inventory = Inventory::load(&args.inventory)
        .map_err(|e| format!("failed to load inventory {}: {e}", args.inventory.display()))?;
    info!(
        "loaded inventory {} ({} devices)",
        args.inventory.display(),
        inventory.len()
    );

    // Open audit store.
    let audit_path = args.data_dir.join("audit.db");
    let mut audit = AuditStore::open(audit_path.to_str().unwrap()).map_err(|e| {
        format!(
            "failed to open audit store at {}: {e}",
            audit_path.display()
        )
    })?;
    info!("audit store opened at {}", audit_path.display());

    // Append a startup marker so the audit chain is never empty. This makes
    // `verify_chain` report a valid chain (count >= 1) immediately after boot,
    // and anchors the chain to a known event.
    audit
        .append("guardd_start", "guardd started", None)
        .map_err(|e| format!("failed to append guardd_start audit record: {e}"))?;
    info!("appended guardd_start audit record");

    // Open killswitch store.
    let ks_path = args.data_dir.join("killswitch.json");
    let killswitch = KillswitchStore::open(&ks_path).map_err(|e| {
        format!(
            "failed to open killswitch store at {}: {e}",
            ks_path.display()
        )
    })?;
    info!("killswitch store opened at {}", ks_path.display());

    // Build the gateway service.
    let mut service =
        GuardService::new(audit, killswitch, inventory, allowed_uid, args.approval_ttl)
            .map_err(|e| format!("failed to create policy engine: {e}"))?;

    if let Some(key_path) = &args.approval_key_file {
        // Startup checks: regular file, owner == euid, mode & 0o077 == 0.
        check_approval_key_file(key_path)?;
        let raw = std::fs::read(key_path).map_err(|e| {
            format!(
                "failed to read approval key file {}: {e}",
                key_path.display()
            )
        })?;
        let key = parse_approval_key(&raw)
            .map_err(|e| format!("invalid approval key file {}: {e}", key_path.display()))?;
        service = service
            .with_approval_hmac_key(key)
            .map_err(|e| format!("failed to configure approval verifier: {e}"))?;
        info!(
            "loaded approval verification key from {}",
            key_path.display()
        );
    } else {
        warn!("no --approval-key-file configured; approval requests will fail closed");
    }

    if let Some(ca_key_path) = &args.ssh_ca_key_file {
        let ca = SshCa::load_from_file(ca_key_path).map_err(|e| {
            format!(
                "failed to load SSH CA key from {}: {e}",
                ca_key_path.display()
            )
        })?;
        service = service.with_ssh_ca(ca);
        info!("loaded SSH CA key from {}", ca_key_path.display());
    } else {
        warn!("no --ssh-ca-key-file configured; SSH certificate issuance will be unavailable");
    }

    // Build the admin service sharing the audit store and killswitch.
    let admin_service = AdminService::new(service.audit_arc(), service.killswitch_arc());

    // Prepare the gateway socket.
    let gateway_listener = bind_socket(&args.socket, socket_mode, None)?;
    gateway_listener.set_nonblocking(true).map_err(|e| {
        format!(
            "failed to set socket {} non-blocking: {e}",
            args.socket.display()
        )
    })?;
    let gateway_listener = tokio::net::UnixListener::from_std(gateway_listener).map_err(|e| {
        format!(
            "failed to convert socket {} to tokio listener: {e}",
            args.socket.display()
        )
    })?;

    // Prepare the admin socket:
    // If --admin-socket-group is specified, mode is 0660 and socket is chgrp'd to that group;
    // otherwise mode defaults to 0600 (owner only). Peer UID check always enforces admin_uid.
    let (admin_mode, admin_grp) = if let Some(grp) = &args.admin_socket_group {
        (0o660, Some(grp.as_str()))
    } else {
        (0o600, None)
    };
    let admin_listener = bind_socket(&args.admin_socket, admin_mode, admin_grp)?;
    admin_listener.set_nonblocking(true).map_err(|e| {
        format!(
            "failed to set socket {} non-blocking: {e}",
            args.admin_socket.display()
        )
    })?;
    let admin_listener = tokio::net::UnixListener::from_std(admin_listener).map_err(|e| {
        format!(
            "failed to convert socket {} to tokio listener: {e}",
            args.admin_socket.display()
        )
    })?;

    // Build the tonic servers with custom incoming streams that verify the
    // peer UID on every connection.
    let gateway_svc = fw_guardd::guard::guard_service_server::GuardServiceServer::new(service);
    let admin_svc = fw_guardd::guard::admin_service_server::AdminServiceServer::new(admin_service);

    // Run both servers concurrently. Each incoming stream verifies the peer
    // UID via SO_PEERCRED before yielding the connection.
    let gateway_task = {
        Server::builder()
            .add_service(gateway_svc)
            .serve_with_incoming(async_stream::stream! {
                loop {
                    match gateway_listener.accept().await {
                        Ok((stream, _addr)) => {
                            match verify_peer_uid(&stream, allowed_uid) {
                                Ok(peer_uid) => {
                                    info!("accepted connection from UID {}", peer_uid);
                                    yield Ok(stream);
                                }
                                Err(e) => {
                                    warn!("rejected connection: {}", e);
                                }
                            }
                        }
                        Err(e) => {
                            error!("accept error: {}", e);
                            yield Err(e);
                        }
                    }
                }
            })
    };
    let admin_task = {
        let allowed_uid = admin_uid;
        Server::builder()
            .add_service(admin_svc)
            .serve_with_incoming(async_stream::stream! {
                loop {
                    match admin_listener.accept().await {
                        Ok((stream, _addr)) => {
                            match verify_peer_uid(&stream, allowed_uid) {
                                Ok(peer_uid) => {
                                    info!("accepted admin connection from UID {}", peer_uid);
                                    yield Ok(stream);
                                }
                                Err(e) => {
                                    warn!("rejected admin connection: {}", e);
                                }
                            }
                        }
                        Err(e) => {
                            error!("admin accept error: {}", e);
                            yield Err(e);
                        }
                    }
                }
            })
    };

    tokio::select! {
        r = gateway_task => r?,
        r = admin_task => r?,
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serializes all tests that read or write process environment variables.
    // Rust 2024 makes std::env::set_var/remove_var unsafe in multi-threaded
    // contexts, so every env-mutating test must hold this lock.
    static TEST_ENV_MUTEX: Mutex<()> = Mutex::new(());

    /// RAII guard that snapshots an env var on creation and restores it on
    /// drop, so tests never leak their env changes into other tests.
    struct EnvVarGuard {
        key: &'static str,
        original: Option<String>,
    }

    impl EnvVarGuard {
        fn new(key: &'static str) -> Self {
            let original = std::env::var(key).ok();
            std::env::remove_var(key);
            Self { key, original }
        }

        fn set(&self, value: &str) {
            std::env::set_var(self.key, value);
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.original {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    // --- build_filter pure function tests ---

    #[test]
    fn build_filter_both_valid() {
        let filter = build_filter(Some("debug"), "info");
        assert_eq!(filter.to_string(), "debug");
    }

    #[test]
    fn build_filter_env_invalid() {
        let filter = build_filter(Some("==="), "debug");
        assert_eq!(filter.to_string(), "debug");
    }

    #[test]
    fn build_filter_level_invalid() {
        let filter = build_filter(Some("debug"), "###");
        assert_eq!(filter.to_string(), "debug");
    }

    #[test]
    fn build_filter_both_invalid() {
        let filter = build_filter(Some("==="), "###");
        assert_eq!(filter.to_string(), "info");
    }

    // --- clap env var tests (serialized via TEST_ENV_MUTEX) ---
    //
    // `--inventory`, `--allowed-uid`, and `--admin-uid` are required (no
    // defaults), so every parse in these tests supplies them explicitly.

    /// Required args that every parse must include.
    const REQUIRED: &[&str] = &[
        "--inventory",
        "/tmp/inv.yaml",
        "--allowed-uid",
        "1000",
        "--admin-uid",
        "1001",
    ];

    #[test]
    fn env_vars_are_read_for_socket() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_SOCKET");
        g.set("/tmp/env-test/guardd.sock");
        let args = Args::try_parse_from(["farwarden-guardd"].iter().chain(REQUIRED)).unwrap();
        assert_eq!(args.socket, PathBuf::from("/tmp/env-test/guardd.sock"));
    }

    #[test]
    fn env_vars_are_read_for_admin_socket() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_ADMIN_SOCKET");
        g.set("/tmp/env-test/guardd-admin.sock");
        let args = Args::try_parse_from(["farwarden-guardd"].iter().chain(REQUIRED)).unwrap();
        assert_eq!(
            args.admin_socket,
            PathBuf::from("/tmp/env-test/guardd-admin.sock")
        );
    }

    #[test]
    fn env_vars_are_read_for_data_dir() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_DATA_DIR");
        g.set("/tmp/env-test/data");
        let args = Args::try_parse_from(["farwarden-guardd"].iter().chain(REQUIRED)).unwrap();
        assert_eq!(args.data_dir, PathBuf::from("/tmp/env-test/data"));
    }

    #[test]
    fn env_vars_are_read_for_inventory() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_INVENTORY");
        g.set("/etc/farwarden/inventory.yaml");
        // Do not pass --inventory on the CLI so the env var is read.
        let args = Args::try_parse_from([
            "farwarden-guardd",
            "--allowed-uid",
            "1000",
            "--admin-uid",
            "1001",
        ])
        .unwrap();
        assert_eq!(
            args.inventory,
            PathBuf::from("/etc/farwarden/inventory.yaml")
        );
    }

    #[test]
    fn env_vars_are_read_for_allowed_uid() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_ALLOWED_UID");
        g.set("4242");
        // Do not pass --allowed-uid on the CLI so the env var is read.
        let args = Args::try_parse_from([
            "farwarden-guardd",
            "--inventory",
            "/tmp/inv.yaml",
            "--admin-uid",
            "1001",
        ])
        .unwrap();
        assert_eq!(args.allowed_uid, Some(4242));
    }

    #[test]
    fn env_vars_are_read_for_admin_uid() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_ADMIN_UID");
        g.set("4243");
        // Do not pass --admin-uid on the CLI so the env var is read.
        let args = Args::try_parse_from([
            "farwarden-guardd",
            "--inventory",
            "/tmp/inv.yaml",
            "--allowed-uid",
            "1000",
        ])
        .unwrap();
        assert_eq!(args.admin_uid, Some(4243));
    }

    #[test]
    fn env_vars_are_read_for_allowed_user() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_ALLOWED_USER");
        g.set("farwarden-gateway");
        let args = Args::try_parse_from([
            "farwarden-guardd",
            "--inventory",
            "/tmp/inv.yaml",
            "--admin-uid",
            "1001",
        ])
        .unwrap();
        assert_eq!(args.allowed_user.as_deref(), Some("farwarden-gateway"));
    }

    #[test]
    fn env_vars_are_read_for_admin_user() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_ADMIN_USER");
        g.set("farwarden-admin");
        let args = Args::try_parse_from([
            "farwarden-guardd",
            "--inventory",
            "/tmp/inv.yaml",
            "--allowed-uid",
            "1000",
        ])
        .unwrap();
        assert_eq!(args.admin_user.as_deref(), Some("farwarden-admin"));
    }

    #[test]
    fn user_lookup_and_resolution() {
        // Looking up root should succeed and return UID 0.
        let root_uid = resolve_user_to_uid("root").unwrap();
        assert_eq!(root_uid, 0);

        // Non-existent user should fail lookup.
        let err = resolve_user_to_uid("nonexistent_farwarden_user_xyz_9999").unwrap_err();
        assert!(err.contains("unknown user"));

        // Target resolution logic test
        assert_eq!(
            resolve_target_uid(Some("root"), None, "allowed").unwrap(),
            0
        );
        assert_eq!(
            resolve_target_uid(None, Some(1000), "allowed").unwrap(),
            1000
        );
        assert!(resolve_target_uid(None, None, "allowed").is_err());
    }

    #[test]
    fn env_vars_are_read_for_approval_ttl() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_APPROVAL_TTL");
        g.set("900");
        let args = Args::try_parse_from(["farwarden-guardd"].iter().chain(REQUIRED)).unwrap();
        assert_eq!(args.approval_ttl, 900);
    }

    #[test]
    fn env_vars_are_read_for_log_level() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("RUST_LOG");
        g.set("debug");
        let args = Args::try_parse_from(["farwarden-guardd"].iter().chain(REQUIRED)).unwrap();
        assert_eq!(args.log_level, "debug");
    }

    // CLI flags take precedence over environment variables.
    #[test]
    fn cli_flag_overrides_env() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_SOCKET");
        g.set("/tmp/env-test/guardd.sock");
        let args = Args::try_parse_from(
            ["farwarden-guardd", "--socket", "/tmp/cli-test/guardd.sock"]
                .iter()
                .chain(REQUIRED),
        )
        .unwrap();
        assert_eq!(args.socket, PathBuf::from("/tmp/cli-test/guardd.sock"));
    }

    // --- UID separation check (gateway UID must differ from admin UID) ---

    #[test]
    fn same_allowed_and_admin_uid_is_rejected() {
        let err = check_uid_separation(1000, 1000, false).unwrap_err();
        assert!(
            err.contains("refusing to start"),
            "expected refusal, got: {err}"
        );
        assert!(
            err.contains("1000"),
            "expected the UID in the message, got: {err}"
        );
    }

    #[test]
    fn same_allowed_and_admin_uid_is_allowed_with_flag() {
        check_uid_separation(1000, 1000, true).unwrap();
    }

    #[test]
    fn distinct_uids_are_accepted_without_flag() {
        check_uid_separation(1000, 1001, false).unwrap();
        check_uid_separation(0, 1000, false).unwrap();
    }

    // --- clap conflicts_with: --allowed-user vs --allowed-uid, --admin-user vs --admin-uid ---

    #[test]
    fn allowed_user_and_allowed_uid_conflict() {
        let err = Args::try_parse_from([
            "farwarden-guardd",
            "--inventory",
            "/tmp/inv.yaml",
            "--allowed-user",
            "farwarden-gateway",
            "--allowed-uid",
            "1000",
            "--admin-uid",
            "1001",
        ])
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot be used with"),
            "expected a conflict error, got: {err}"
        );
    }

    #[test]
    fn admin_user_and_admin_uid_conflict() {
        let err = Args::try_parse_from([
            "farwarden-guardd",
            "--inventory",
            "/tmp/inv.yaml",
            "--allowed-uid",
            "1000",
            "--admin-user",
            "farwarden-admin",
            "--admin-uid",
            "1001",
        ])
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot be used with"),
            "expected a conflict error, got: {err}"
        );
    }

    #[test]
    fn user_and_uid_can_be_used_separately() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        // --allowed-user alone (admin-uid numeric) parses fine.
        let args = Args::try_parse_from([
            "farwarden-guardd",
            "--inventory",
            "/tmp/inv.yaml",
            "--allowed-user",
            "farwarden-gateway",
            "--admin-uid",
            "1001",
        ])
        .unwrap();
        assert_eq!(args.allowed_user.as_deref(), Some("farwarden-gateway"));
        assert_eq!(args.admin_uid, Some(1001));

        // --admin-user alone (allowed-uid numeric) parses fine.
        let args = Args::try_parse_from([
            "farwarden-guardd",
            "--inventory",
            "/tmp/inv.yaml",
            "--allowed-uid",
            "1000",
            "--admin-user",
            "farwarden-admin",
        ])
        .unwrap();
        assert_eq!(args.allowed_uid, Some(1000));
        assert_eq!(args.admin_user.as_deref(), Some("farwarden-admin"));
    }

    #[test]
    fn parse_socket_mode_allows_0600_and_0660_only() {
        assert_eq!(parse_socket_mode("0600").unwrap(), 0o600);
        assert_eq!(parse_socket_mode("600").unwrap(), 0o600);
        assert_eq!(parse_socket_mode("0660").unwrap(), 0o660);
        assert_eq!(parse_socket_mode("660").unwrap(), 0o660);
        assert!(parse_socket_mode("0666").is_err());
        assert!(parse_socket_mode("0777").is_err());
        assert!(parse_socket_mode("0644").is_err());
        assert!(parse_socket_mode("invalid").is_err());
    }

    #[test]
    fn env_vars_are_read_for_socket_mode_and_approval_key_file() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g_mode = EnvVarGuard::new("GUARDD_SOCKET_MODE");
        g_mode.set("0660");
        let g_key = EnvVarGuard::new("GUARDD_APPROVAL_KEY_FILE");
        g_key.set("/etc/farwarden/guardd-approval.key");
        let args = Args::try_parse_from(["farwarden-guardd"].iter().chain(REQUIRED)).unwrap();
        assert_eq!(args.socket_mode, "0660");
        assert_eq!(
            args.approval_key_file,
            Some(PathBuf::from("/etc/farwarden/guardd-approval.key"))
        );
    }

    // --- approval key file startup checks ---

    #[test]
    fn approval_key_file_must_be_regular_file() {
        let dir =
            std::env::temp_dir().join(format!("fw-guardd-key-{}-regular", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("not-a-file");
        // Create a directory at the path: metadata succeeds but is_file() is false.
        std::fs::create_dir(&path).unwrap();
        let err = check_approval_key_file(&path).unwrap_err();
        assert!(err.contains("not a regular file"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn approval_key_file_rejects_group_or_other_permissions() {
        let dir = std::env::temp_dir().join(format!("fw-guardd-key-{}-perms", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, b"0123456789abcdef0123456789abcdef").unwrap();
        // 0644 grants group/other read.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = check_approval_key_file(&path).unwrap_err();
        assert!(err.contains("group/other"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn approval_key_file_accepts_0600() {
        let dir = std::env::temp_dir().join(format!("fw-guardd-key-{}-ok", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, b"0123456789abcdef0123456789abcdef").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Owner is the current euid, so this should pass.
        check_approval_key_file(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
