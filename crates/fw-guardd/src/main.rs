//! `farwarden-guardd` — the trusted core daemon.
//!
//! This binary runs the gRPC service over a local Unix domain socket with
//! mode `0600`. It verifies the peer UID via `SO_PEERCRED` on every
//! connection. The audit database and killswitch state are persisted to disk
//! in the configured data directory.

#![forbid(unsafe_code)]

use clap::Parser;
use fw_guardd::{
    approval::parse_approval_key, peer::verify_peer_uid, server::GuardService, AuditStore,
    KillswitchStore,
};
use std::os::unix::fs::PermissionsExt;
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
    /// Unix domain socket path.
    #[arg(
        long,
        default_value = "/run/farwarden/guardd.sock",
        env = "GUARDD_SOCKET"
    )]
    socket: PathBuf,

    /// Unix domain socket file mode (must be "0600" or "0660").
    #[arg(long, default_value = "0600", env = "GUARDD_SOCKET_MODE")]
    socket_mode: String,

    /// Data directory for audit DB and killswitch state.
    #[arg(
        long,
        default_value = "/var/lib/farwarden-guardd",
        env = "GUARDD_DATA_DIR"
    )]
    data_dir: PathBuf,

    /// UID of the gateway process (allowed to connect).
    #[arg(long, default_value_t = 1000, env = "GUARDD_ALLOWED_UID")]
    allowed_uid: u32,

    /// Approval TTL in seconds.
    #[arg(long, default_value_t = 300, env = "GUARDD_APPROVAL_TTL")]
    approval_ttl: u64,

    /// Path to the HMAC-SHA256 approval verification key file (>= 32 bytes or 64 hex chars).
    /// When omitted, all approval attempts fail closed.
    #[arg(long, env = "GUARDD_APPROVAL_KEY_FILE")]
    approval_key_file: Option<PathBuf>,

    /// Log level (trace, debug, info, warn, error).
    #[arg(long, default_value = "info", env = "RUST_LOG")]
    log_level: String,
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Initialize tracing.
    init_logging(&args.log_level);

    let socket_mode = parse_socket_mode(&args.socket_mode)?;

    // Ensure data directory exists.
    std::fs::create_dir_all(&args.data_dir).map_err(|e| {
        format!(
            "failed to create data directory {}: {e}",
            args.data_dir.display()
        )
    })?;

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

    // Build the service.
    let mut service = GuardService::new(audit, killswitch, args.allowed_uid, args.approval_ttl)
        .map_err(|e| format!("failed to create policy engine: {e}"))?;

    if let Some(key_path) = &args.approval_key_file {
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

    // Prepare the socket.
    if args.socket.exists() {
        std::fs::remove_file(&args.socket).map_err(|e| {
            format!(
                "failed to remove stale socket {}: {e}",
                args.socket.display()
            )
        })?;
    }
    if let Some(parent) = args.socket.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create socket parent directory {}: {e}",
                parent.display()
            )
        })?;
    }
    let listener = UnixListener::bind(&args.socket)
        .map_err(|e| format!("failed to bind Unix socket {}: {e}", args.socket.display()))?;
    // Set socket permissions (0600 or 0660).
    let mut perms = std::fs::metadata(&args.socket)
        .map_err(|e| format!("failed to stat socket {}: {e}", args.socket.display()))?
        .permissions();
    perms.set_mode(socket_mode);
    std::fs::set_permissions(&args.socket, perms).map_err(|e| {
        format!(
            "failed to set socket permissions on {}: {e}",
            args.socket.display()
        )
    })?;
    info!(
        "listening on {} (mode {:04o})",
        args.socket.display(),
        socket_mode
    );

    // tokio's UnixListener::from_std requires the socket to be non-blocking.
    // Without this, from_std panics on tokio 1.54.x.
    listener.set_nonblocking(true).map_err(|e| {
        format!(
            "failed to set socket {} non-blocking: {e}",
            args.socket.display()
        )
    })?;

    // Convert the std listener to a tokio listener.
    let listener = tokio::net::UnixListener::from_std(listener).map_err(|e| {
        format!(
            "failed to convert socket {} to tokio listener: {e}",
            args.socket.display()
        )
    })?;

    // Build the tonic server with a custom incoming stream that verifies
    // the peer UID on every connection.
    let allowed_uid = args.allowed_uid;
    let incoming = async_stream::stream! {
        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    // Verify peer UID before accepting the connection.
                    match verify_peer_uid(&stream, allowed_uid) {
                        Ok(peer_uid) => {
                            info!("accepted connection from UID {}", peer_uid);
                            yield Ok(stream);
                        }
                        Err(e) => {
                            warn!("rejected connection: {}", e);
                            // Drop the connection.
                        }
                    }
                }
                Err(e) => {
                    error!("accept error: {}", e);
                    yield Err(e);
                }
            }
        }
    };

    // Run the server.
    let svc = fw_guardd::guard::guard_service_server::GuardServiceServer::new(service);
    Server::builder()
        .add_service(svc)
        .serve_with_incoming(incoming)
        .await?;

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
            std::env::set_var(key, "");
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
    //
    // These assert on the filter's rendered string (EnvFilter::to_string) so
    // they verify the actual fallback behaviour, not just that no panic occurs.

    #[test]
    fn build_filter_both_valid() {
        // env="debug" takes priority over level="info".
        let filter = build_filter(Some("debug"), "info");
        assert_eq!(filter.to_string(), "debug");
    }

    #[test]
    fn build_filter_env_invalid() {
        // env invalid, fall back to level="debug".
        let filter = build_filter(Some("==="), "debug");
        assert_eq!(filter.to_string(), "debug");
    }

    #[test]
    fn build_filter_level_invalid() {
        // level invalid, fall back to env="debug".
        let filter = build_filter(Some("debug"), "###");
        assert_eq!(filter.to_string(), "debug");
    }

    #[test]
    fn build_filter_both_invalid() {
        // both invalid, fall back to "info".
        let filter = build_filter(Some("==="), "###");
        assert_eq!(filter.to_string(), "info");
    }

    // --- clap env var tests (serialized via TEST_ENV_MUTEX) ---

    // Verifies that the clap args read their values from the GUARDD_* / RUST_LOG
    // environment variables, so the Dockerfile and docker-compose env settings
    // actually take effect. Each test sets the env var, parses with no CLI
    // flags, and asserts the parsed value matches.
    #[test]
    fn env_vars_are_read_for_socket() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_SOCKET");
        g.set("/tmp/env-test/guardd.sock");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.socket, PathBuf::from("/tmp/env-test/guardd.sock"));
    }

    #[test]
    fn env_vars_are_read_for_data_dir() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_DATA_DIR");
        g.set("/tmp/env-test/data");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.data_dir, PathBuf::from("/tmp/env-test/data"));
    }

    #[test]
    fn env_vars_are_read_for_allowed_uid() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_ALLOWED_UID");
        g.set("4242");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.allowed_uid, 4242);
    }

    #[test]
    fn env_vars_are_read_for_approval_ttl() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_APPROVAL_TTL");
        g.set("900");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.approval_ttl, 900);
    }

    #[test]
    fn env_vars_are_read_for_log_level() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("RUST_LOG");
        g.set("debug");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.log_level, "debug");
    }

    // CLI flags take precedence over environment variables.
    #[test]
    fn cli_flag_overrides_env() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let g = EnvVarGuard::new("GUARDD_SOCKET");
        g.set("/tmp/env-test/guardd.sock");
        let args =
            Args::try_parse_from(["farwarden-guardd", "--socket", "/tmp/cli-test/guardd.sock"])
                .unwrap();
        assert_eq!(args.socket, PathBuf::from("/tmp/cli-test/guardd.sock"));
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
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.socket_mode, "0660");
        assert_eq!(
            args.approval_key_file,
            Some(PathBuf::from("/etc/farwarden/guardd-approval.key"))
        );
    }
}
