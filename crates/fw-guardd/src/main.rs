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

/// Initialize tracing with the given log level. Falls back to "info" when
/// neither RUST_LOG nor the --log-level argument produce a valid filter,
/// so an invalid env var or CLI flag never panics.
fn init_logging(level: &str) {
    let filter = match tracing_subscriber::EnvFilter::try_from_default_env() {
        Ok(f) => f,
        Err(_) => match level.parse::<tracing_subscriber::EnvFilter>() {
            Ok(f) => f,
            Err(_) => tracing_subscriber::EnvFilter::new("info"),
        },
    };
    // try_init (not init) so repeated calls in tests don't panic.
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Initialize tracing.
    init_logging(&args.log_level);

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
    let service = GuardService::new(audit, killswitch, args.allowed_uid, args.approval_ttl)
        .map_err(|e| format!("failed to create policy engine: {e}"))?;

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
    // Set socket permissions to 0600.
    let mut perms = std::fs::metadata(&args.socket)
        .map_err(|e| format!("failed to stat socket {}: {e}", args.socket.display()))?
        .permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&args.socket, perms).map_err(|e| {
        format!(
            "failed to set socket permissions on {}: {e}",
            args.socket.display()
        )
    })?;
    info!("listening on {} (mode 0600)", args.socket.display());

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

    // Verifies that the clap args read their values from the GUARDD_* / RUST_LOG
    // environment variables, so the Dockerfile and docker-compose env settings
    // actually take effect. Each test sets the env var, parses with no CLI
    // flags, and asserts the parsed value matches.
    #[test]
    fn env_vars_are_read_for_socket() {
        std::env::set_var("GUARDD_SOCKET", "/tmp/env-test/guardd.sock");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.socket, PathBuf::from("/tmp/env-test/guardd.sock"));
    }

    #[test]
    fn env_vars_are_read_for_data_dir() {
        std::env::set_var("GUARDD_DATA_DIR", "/tmp/env-test/data");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.data_dir, PathBuf::from("/tmp/env-test/data"));
    }

    #[test]
    fn env_vars_are_read_for_allowed_uid() {
        std::env::set_var("GUARDD_ALLOWED_UID", "4242");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.allowed_uid, 4242);
    }

    #[test]
    fn env_vars_are_read_for_approval_ttl() {
        std::env::set_var("GUARDD_APPROVAL_TTL", "900");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.approval_ttl, 900);
    }

    #[test]
    fn env_vars_are_read_for_log_level() {
        std::env::set_var("RUST_LOG", "debug");
        let args = Args::try_parse_from(["farwarden-guardd"]).unwrap();
        assert_eq!(args.log_level, "debug");
    }

    // CLI flags take precedence over environment variables.
    #[test]
    fn cli_flag_overrides_env() {
        std::env::set_var("GUARDD_SOCKET", "/tmp/env-test/guardd.sock");
        let args =
            Args::try_parse_from(["farwarden-guardd", "--socket", "/tmp/cli-test/guardd.sock"])
                .unwrap();
        assert_eq!(args.socket, PathBuf::from("/tmp/cli-test/guardd.sock"));
    }
}
