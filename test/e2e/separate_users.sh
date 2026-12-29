#!/usr/bin/env bash
# Farwarden separate users security integration test.
# Exercises multi-user deployment where guardd, gateway, admin, and unprivileged
# users run as distinct UIDs under Linux setpriv.
#
# Must be executed as root (e.g. via sudo in CI or root shell).
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "FAIL: separate_users.sh must be run as root (uid 0)" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "==> Building guardd (Rust)"
cargo build --release -p fw-guardd 2>&1 | tail -2
GUARDD="$ROOT/target/release/farwarden-guardd"

echo "==> Building farwarden CLI (Go)"
go build -o "$TMPDIR/farwarden" ./cmd/farwarden
CLI="$TMPDIR/farwarden"

# Create test users and groups if they don't exist
groupadd -f farwarden-admin
groupadd -f farwarden-gateway

if ! id farwarden-guardd >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin farwarden-guardd
fi
if ! id farwarden-gateway >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin -g farwarden-gateway farwarden-gateway
fi
if ! id farwarden-admin >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin -g farwarden-admin -G farwarden-admin farwarden-admin
fi
if ! id farwarden-nobody >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin farwarden-nobody
fi

# Make guardd user belong to farwarden-admin group as well
usermod -aG farwarden-admin farwarden-guardd

GUARDD_UID=$(id -u farwarden-guardd)
GATEWAY_UID=$(id -u farwarden-gateway)
ADMIN_UID=$(id -u farwarden-admin)
NOBODY_UID=$(id -u farwarden-nobody)

ADMIN_GID=$(getent group farwarden-admin | cut -d: -f3)
GATEWAY_GID=$(id -g farwarden-gateway)

echo "    guardd UID:   $GUARDD_UID"
echo "    gateway UID:  $GATEWAY_UID"
echo "    admin UID:    $ADMIN_UID (GID $ADMIN_GID)"
echo "    nobody UID:   $NOBODY_UID"

# Setup directories
DATADIR="$TMPDIR/data"
mkdir -p "$DATADIR"
chown -R farwarden-guardd:farwarden-guardd "$DATADIR"
chmod 0700 "$DATADIR"

# Gateway socket dir: 0755 owned by farwarden-guardd
GW_DIR="$TMPDIR/gw"
mkdir -p "$GW_DIR"
chown farwarden-guardd:farwarden-guardd "$GW_DIR"
chmod 0755 "$GW_DIR"
SOCKET="$GW_DIR/guardd.sock"

# Admin socket dir: 0750 owned by farwarden-guardd:farwarden-admin
ADMIN_DIR="$TMPDIR/admin"
mkdir -p "$ADMIN_DIR"
chown farwarden-guardd:farwarden-admin "$ADMIN_DIR"
chmod 0750 "$ADMIN_DIR"
ADMIN_SOCKET="$ADMIN_DIR/guardd-admin.sock"

APPROVAL_KEY="$TMPDIR/approval.key"
head -c 32 /dev/urandom | xxd -p -c 64 > "$APPROVAL_KEY"
chown farwarden-guardd:farwarden-guardd "$APPROVAL_KEY"
chmod 0600 "$APPROVAL_KEY"

GUARDD_INVENTORY="$TMPDIR/guardd-inventory.yaml"
cat > "$GUARDD_INVENTORY" <<'EOF'
devices:
  - id: prod-01
    tier: 0
  - id: ephemeral-01
    tier: 2
EOF
chown farwarden-guardd:farwarden-guardd "$GUARDD_INVENTORY"
chmod 0640 "$GUARDD_INVENTORY"

# Allow CLI to read TMPDIR
chmod 0755 "$TMPDIR"

echo "==> Starting guardd as farwarden-guardd (UID $GUARDD_UID)"
setpriv --reuid="$GUARDD_UID" --regid="$GATEWAY_GID" --init-groups "$GUARDD" \
    --socket-mode 0660 \
    --socket "$SOCKET" \
    --admin-socket "$ADMIN_SOCKET" \
    --admin-socket-group farwarden-admin \
    --data-dir "$DATADIR" \
    --inventory "$GUARDD_INVENTORY" \
    --allowed-uid "$GATEWAY_UID" \
    --admin-uid "$ADMIN_UID" \
    --approval-key-file "$APPROVAL_KEY" \
    --approval-ttl 1800 \
    --log-level info &
GUARDD_PID=$!
trap 'kill "$GUARDD_PID" 2>/dev/null || true; rm -rf "$TMPDIR"' EXIT

# Wait for sockets
for i in $(seq 1 50); do
    if [ -S "$SOCKET" ] && [ -S "$ADMIN_SOCKET" ]; then
        break
    fi
    sleep 0.1
done
if [ ! -S "$SOCKET" ]; then
    echo "FAIL: guardd gateway socket did not appear" >&2
    exit 1
fi
if [ ! -S "$ADMIN_SOCKET" ]; then
    echo "FAIL: guardd admin socket did not appear" >&2
    exit 1
fi
echo "    Sockets ready."

# Setup Go CLI inventory for test commands
CLI_INVENTORY="$TMPDIR/cli-inventory.yaml"
cat > "$CLI_INVENTORY" <<'EOF'
devices:
  - id: prod-01
    name: Production Server
    tier: tier0
    address: "192.0.2.10:22"
  - id: ephemeral-01
    name: Ephemeral Test Node
    tier: tier2
    address: "192.0.2.20:22"
EOF
chmod 0644 "$CLI_INVENTORY"

echo "==> Assertion 1: Gateway user (UID $GATEWAY_UID) can run Decide on gateway socket"
GW_DECIDE=$(setpriv --reuid="$GATEWAY_UID" --regid="$GATEWAY_GID" --clear-groups "$CLI" --socket "$SOCKET" policy decide "runbook:disk_usage" prod-01)
echo "    $GW_DECIDE"
if ! echo "$GW_DECIDE" | grep -q "VERDICT_ALLOW"; then
    echo "FAIL: gateway user could not run Decide" >&2
    exit 1
fi

echo "==> Assertion 2: Gateway user (UID $GATEWAY_UID) CANNOT access/use admin socket"
set +e
GW_ADMIN=$(setpriv --reuid="$GATEWAY_UID" --regid="$GATEWAY_GID" --clear-groups "$CLI" --socket "$SOCKET" --admin-socket "$ADMIN_SOCKET" killswitch set true "test" 2>&1)
GW_ADMIN_EXIT=$?
set -e
echo "    Result (exit $GW_ADMIN_EXIT): $GW_ADMIN"
if [ "$GW_ADMIN_EXIT" -eq 0 ]; then
    echo "FAIL: gateway user was able to execute killswitch set on admin socket!" >&2
    exit 1
fi

echo "==> Assertion 3: Admin user (UID $ADMIN_UID) CAN execute killswitch set on admin socket"
ADMIN_SET=$(setpriv --reuid="$ADMIN_UID" --regid="$ADMIN_UID" --init-groups "$CLI" --socket "$SOCKET" --admin-socket "$ADMIN_SOCKET" killswitch set true "admin test")
echo "    $ADMIN_SET"
if ! echo "$ADMIN_SET" | grep -q "enabled=true"; then
    echo "FAIL: admin user could not set killswitch" >&2
    exit 1
fi

ADMIN_RESET=$(setpriv --reuid="$ADMIN_UID" --regid="$ADMIN_UID" --init-groups "$CLI" --socket "$SOCKET" --admin-socket "$ADMIN_SOCKET" killswitch set false "admin reset")
echo "    $ADMIN_RESET"
if ! echo "$ADMIN_RESET" | grep -q "enabled=false"; then
    echo "FAIL: admin user could not reset killswitch" >&2
    exit 1
fi

echo "==> Assertion 4: Unprivileged user (UID $NOBODY_UID) CANNOT access gateway socket or admin socket"
set +e
NOBODY_GW=$(setpriv --reuid="$NOBODY_UID" --regid="$NOBODY_UID" --clear-groups "$CLI" --socket "$SOCKET" policy decide "runbook:disk_usage" prod-01 2>&1)
NOBODY_GW_EXIT=$?
set -e
echo "    Gateway check (exit $NOBODY_GW_EXIT): $NOBODY_GW"
if [ "$NOBODY_GW_EXIT" -eq 0 ]; then
    echo "FAIL: unprivileged user could connect to gateway socket!" >&2
    exit 1
fi

set +e
NOBODY_ADMIN=$(setpriv --reuid="$NOBODY_UID" --regid="$NOBODY_UID" --clear-groups "$CLI" --socket "$SOCKET" --admin-socket "$ADMIN_SOCKET" killswitch set true "test" 2>&1)
NOBODY_ADMIN_EXIT=$?
set -e
echo "    Admin check (exit $NOBODY_ADMIN_EXIT): $NOBODY_ADMIN"
if [ "$NOBODY_ADMIN_EXIT" -eq 0 ]; then
    echo "FAIL: unprivileged user could connect to admin socket!" >&2
    exit 1
fi

echo "==> Stopping guardd"
kill "$GUARDD_PID" 2>/dev/null || true
wait "$GUARDD_PID" 2>/dev/null || true

echo ""
echo "PASS: Separate users security integration test passed"
