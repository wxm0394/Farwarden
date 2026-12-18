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
    #[arg(long, default_value = "/run/farwarden/guardd.sock")]
    socket: PathBuf,

    /// Data directory for audit DB and killswitch state.
    #[arg(long, default_value = "/var/lib/farwarden-guardd")]
    data_dir: PathBuf,

    /// UID of the gateway process (allowed to connect).
    #[arg(long, default_value_t = 1000)]
    allowed_uid: u32,

    /// Approval TTL in seconds.
    #[arg(long, default_value_t = 300)]
    approval_ttl: u64,

    /// Log level (trace, debug, info, warn, error).
    #[arg(long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Initialize tracing.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| args.log_level.parse().unwrap());
    tracing_subscriber::fmt().with_env_filter(filter).init();

    // Ensure data directory exists.
    std::fs::create_dir_all(&args.data_dir)?;

    // Open audit store.
    let audit_path = args.data_dir.join("audit.db");
    let mut audit = AuditStore::open(audit_path.to_str().unwrap())?;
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
    let killswitch = KillswitchStore::open(&ks_path)?;
    info!("killswitch store opened at {}", ks_path.display());

    // Build the service.
    let service = GuardService::new(audit, killswitch, args.allowed_uid, args.approval_ttl)
        .map_err(|e| format!("failed to create policy engine: {e}"))?;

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

    // tokio's UnixListener::from_std requires the socket to be non-blocking.
    // Without this, from_std panics on tokio 1.54.x.
    listener.set_nonblocking(true)?;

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
