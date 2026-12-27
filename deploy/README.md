# Deployment Guide for Farwarden

This directory contains container and systemd service configurations for `farwarden-guardd` (the Rust trusted core daemon) and `farwarden-gateway` (the Go control plane).

## Security & File Permission Requirements

### Inventory File (`GUARDD_INVENTORY`)

`farwarden-guardd` loads the device inventory from YAML and enforces strict security checks on the file before reading:

1. **Owner Check**: The inventory file must be owned by the process effective UID running `farwarden-guardd` (e.g. `farwarden` user inside container or systemd service).
2. **Permission Check**: File permissions must be `0640` or tighter (e.g., `0600`).
   - Any bit outside `0o640` (such as world-readable `0604`, `0644`, or write permissions for group/others) causes `guardd` to reject startup immediately.
   - When mounting an external inventory file into a Docker container, ensure it is created with `umask 077`, `chmod 0640`, and owned by the runtime container UID.

### Socket Permissions

- The Unix domain sockets (`/run/farwarden/guardd.sock` and `/run/farwarden/guardd-admin.sock`) are created with mode `0600` (or `0660`).
- Peer authentication relies on kernel `SO_PEERCRED` to verify that connecting processes belong to allowed user accounts (`--allowed-user` / `--admin-user` or `--allowed-uid` / `--admin-uid`).

## Docker Deployment

### Building Containers

```bash
docker build -f deploy/Dockerfile.guardd -t farwarden/guardd:latest .
docker build -f deploy/Dockerfile.gateway -t farwarden/gateway:latest .
```

### Docker Compose

See [`docker-compose.yml`](docker-compose.yml) for local development setup.

## Systemd Deployment

See [`systemd/`](systemd/) for systemd unit files.
