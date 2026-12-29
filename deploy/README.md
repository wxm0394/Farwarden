# Deployment Guide for Farwarden

This directory contains container and systemd service configurations for `farwarden-guardd` (the Rust trusted core daemon) and `farwarden-gateway` (the Go control plane).

## Security & File Permission Requirements

### Inventory File (`GUARDD_INVENTORY`)

`farwarden-guardd` loads the device inventory from YAML and enforces strict security checks on the file before reading:

1. **Owner Check**: The inventory file must be owned by the process effective UID running `farwarden-guardd` (e.g. `farwarden` user inside container or systemd service).
2. **Permission Check**: File permissions must be `0640` or tighter (e.g., `0600`).
   - Any bit outside `0o640` (such as world-readable `0604`, `0644`, or write permissions for group/others) causes `guardd` to reject startup immediately.
   - When mounting an external inventory file into a Docker container, ensure it is created with `umask 077`, `chmod 0640`, and owned by the runtime container UID.

### Socket Permissions and Group Separation

- The gateway Unix domain socket (`/run/farwarden/guardd.sock`) is created with mode `0660` under directory `/run/farwarden` (mode `0750`, `farwarden-guardd:farwarden`).
- The admin Unix domain socket (`/run/farwarden-admin/guardd-admin.sock`) is created under a separate directory `/run/farwarden-admin` (mode `0750`, `farwarden-guardd:farwarden-admin`), set to mode `0660`, and `chgrp`ed to `farwarden-admin` via `--admin-socket-group farwarden-admin` (`GUARDD_ADMIN_SOCKET_GROUP=farwarden-admin`). `farwarden-guardd` is a member of group `farwarden-admin`.
- The gateway account (`farwarden-gateway`) is **not** a member of group `farwarden-admin`, preventing OS-level directory and file permission access to the admin socket.
- Peer authentication relies on kernel `SO_PEERCRED` to verify that connecting processes belong to allowed user accounts (`--allowed-user` / `--admin-user` or `--allowed-uid` / `--admin-uid`).

### Multi-User Administration CLI Usage

When operating as an admin user (e.g., `farwarden-admin` or member of group `farwarden-admin`), specify both `--socket` (gateway socket for queries) and `--admin-socket` (admin socket for killswitch modifications):

```bash
farwarden --admin-socket /run/farwarden-admin/guardd-admin.sock killswitch set true "Emergency lock down"
```

### Gateway UID and Admin UID Must Differ

`guardd` refuses to start when the resolved gateway (allowed) UID equals the admin UID: with a single UID the gateway process could connect to the admin socket and flip the killswitch. Pass `--allow-same-admin-uid` (or `GUARDD_ALLOW_SAME_ADMIN_UID=1`) **only** for single-machine development and e2e tests. Production defaults in `Dockerfile.guardd` and `docker-compose.yml` use gateway UID `1002`, admin UID `1001`, and guardd UID `1000` with group `farwarden-admin` (`1001`).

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

### Creating the system users and the `farwarden` group

[`systemd/sysusers.d/farwarden.conf`](systemd/sysusers.d/farwarden.conf) creates the
three accounts and the shared group:

```bash
sudo systemd-sysusers deploy/systemd/sysusers.d/farwarden.conf
```

To make it apply automatically at boot (and on later `systemd-sysusers` runs), copy it
into the system directory instead:

```bash
sudo cp deploy/systemd/sysusers.d/farwarden.conf /usr/lib/sysusers.d/farwarden.conf
```

It creates:

- **`farwarden`** — the shared IPC **group** (not a login account). `guardd` creates its
  gateway socket with mode `0660` and group `farwarden`, so the gateway — which is a
  supplementary member of `farwarden` — can traverse `/run/farwarden` and connect. The
  group grants no file access by itself: every sensitive file (audit DB, killswitch
  state, approval key) is owner-only (`0700`) or `0640` at tightest, so group membership
  never exposes secrets.
- **`farwarden-guardd`** — the trusted core daemon. Primary group `farwarden` so it can
  create the `0660` gateway socket; its data directory is `0700` owner-only.
- **`farwarden-gateway`** — the Go control plane. Own group `farwarden-gateway` plus
  `farwarden` as a supplementary group, so a compromised gateway cannot read guardd's
  audit DB, killswitch state, or approval key.
- **`farwarden-admin`** — the account allowed to connect to the admin socket
  (`SetKillswitch`). This should be the **actual operations staff login**, not a service
  account: it is the only identity that can flip the killswitch, so it must belong to a
  human who is accountable for production changes. Do not share its credentials, and do
  not run the gateway or any agent as this user.

### Installing the units

```bash
sudo cp deploy/systemd/farwarden-guardd.service /etc/systemd/system/
sudo cp deploy/systemd/farwarden-gateway.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now farwarden-guardd.service farwarden-gateway.service
```

`farwarden-guardd.service` resolves the gateway and admin accounts by name
(`--allowed-user farwarden-gateway`, `--admin-user farwarden-admin`), so the sysusers.d
file must be applied before the units are started.
