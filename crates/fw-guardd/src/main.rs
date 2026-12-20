//! `farwarden-guardd` — the trusted core daemon.
//!
//! This binary runs the gRPC service over a local Unix domain socket with
//! mode `0600`. It verifies the peer UID via `SO_PEERCRED` on every
//! connection. The audit database and killswitch state are persisted to disk
//! in the configured data directory.

#![forbid(unsafe_code)]

use clap::Parser;
use fw_guardd::{peer::verify_peer_uid, server::GuardService, AuditStore, KillswitchStore};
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

    /// Log level (trace, debug, info, warn, error).
    #[arg(long, default_value = "info", env = "RUST_LOG")]
    log_level: String,
}

/// Build a tracing `EnvFilter` from optional env value and CLI level.
/// Pure function: does not read global environment or initialize tracing.
/// Falls back to "info" when neither input produces a valid filter.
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

    // Ensure data directory exists.
    std::fs::create_dir_all(&args.data_dir)?;

    // Open audit store.
    let audit_path = args.data_dir.join("audit.db");
    let audit = AuditStore::open(audit_path.to_str().unwrap())?;
    info!("audit store opened at {}", audit_path.display());

    // Open killswitch store.
    let ks_path = args.data_dir.join("killswitch.json");
    let killswitch = KillswitchStore::open(&ks_path)?;
    info!("killswitch store opened at {}", ks_path.display());

    // Build the service.
    let service = GuardService::new(audit, killswitch, args.allowed_uid, args.approval_ttl);

    // Prepare the socket.
    if args.socket.exists() {
        std::fs::remove_file(&args.socket)?;
    }
    if let Some(parent) = args.socket.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&args.socket)?;
    // Set socket permissions to 0600.
    let mut perms = std::fs::metadata(&args.socket)?.permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&args.socket, perms)?;
    info!("listening on {} (mode 0600)", args.socket.display());

    // Convert the std listener to a tokio listener.
    let listener = tokio::net::UnixListener::from_std(listener)?;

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
    static TEST_ENV_MUTEX: Mutex<()> = Mutex::new(());

    /// RAII guard that snapshots an env var on creation and restores it on drop.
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

    #[test]
    fn build_filter_both_valid() {
        // env="debug" takes priority over level="info"
        let filter = build_filter(Some("debug"), "info");
        // Verify filter was created successfully (doesn't panic)
        let _ = filter;
    }

    #[test]
    fn build_filter_env_invalid() {
        // env invalid, fall back to level="debug"
        let filter = build_filter(Some("==="), "debug");
        // Verify filter was created successfully (doesn't panic)
        let _ = filter;
    }

    #[test]
    fn build_filter_level_invalid() {
        // level invalid, fall back to env="debug"
        let filter = build_filter(Some("debug"), "###");
        // Verify filter was created successfully (doesn't panic)
        let _ = filter;
    }

    #[test]
    fn build_filter_both_invalid() {
        // both invalid, fall back to "info"
        let filter = build_filter(Some("==="), "###");
        // Verify filter was created successfully (doesn't panic)
        let _ = filter;
    }

    // --- clap env var tests (serialized via TEST_ENV_MUTEX) ---

    // Verifies that the clap args read their values from the GUARDD_* / RUST_LOG
    // environment variables, so the Dockerfile and docker-compose env settings
    // actually take effect. Each test sets the env var, parses with no CLI
    // flags, and asserts the parsed value matches.
    #[test]
    fn env_vars_are_read_for_socket() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap();
        let g = EnvVarGuard::new("GUARDD_SOCKET");
        g.set("/tmp/env-test/guardd.sock");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.socket, PathBuf::from("/tmp/env-test/guardd.sock"));
    }

    #[test]
    fn env_vars_are_read_for_data_dir() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap();
        let g = EnvVarGuard::new("GUARDD_DATA_DIR");
        g.set("/tmp/env-test/data");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.data_dir, PathBuf::from("/tmp/env-test/data"));
    }

    #[test]
    fn env_vars_are_read_for_allowed_uid() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap();
        let g = EnvVarGuard::new("GUARDD_ALLOWED_UID");
        g.set("4242");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.allowed_uid, 4242);
    }

    #[test]
    fn env_vars_are_read_for_approval_ttl() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap();
        let g = EnvVarGuard::new("GUARDD_APPROVAL_TTL");
        g.set("900");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.approval_ttl, 900);
    }

    #[test]
    fn env_vars_are_read_for_log_level() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap();
        let g = EnvVarGuard::new("RUST_LOG");
        g.set("debug");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.log_level, "debug");
    }

    // CLI flags take precedence over environment variables.
    #[test]
    fn cli_flag_overrides_env() {
        let _guard = TEST_ENV_MUTEX.lock().unwrap();
        let g = EnvVarGuard::new("GUARDD_SOCKET");
        g.set("/tmp/env-test/guardd.sock");
        let args =
            Args::try_parse_from(["farwarden-guardd", "--socket", "/tmp/cli-test/guardd.sock"])
                .unwrap();
        assert_eq!(args.socket, PathBuf::from("/tmp/cli-test/guardd.sock"));
    }
}
