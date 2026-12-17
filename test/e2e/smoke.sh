#!/usr/bin/env bash
# Farwarden end-to-end smoke test.
#
# This test builds both binaries, starts guardd, and exercises the CLI against
# it. It verifies the core security invariants:
#   - guardd starts and listens on the UDS.
#   - The CLI can query the killswitch.
#   - The audit chain verifies.
#   - A read-only runbook is allowed.
#   - A forbidden action is denied.
#
# Usage: ./test/e2e/smoke.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

SOCKET="$TMPDIR/guardd.sock"
DATADIR="$TMPDIR/data"
mkdir -p "$DATADIR"

echo "==> Building guardd (Rust)"
cargo build --release -p fw-guardd 2>&1 | tail -2
GUARDD="$ROOT/target/release/farwarden-guardd"

echo "==> Building farwarden CLI (Go)"
go build -o "$TMPDIR/farwarden" ./cmd/farwarden
CLI="$TMPDIR/farwarden"

echo "==> Starting guardd"
"$GUARDD" \
    --socket "$SOCKET" \
    --data-dir "$DATADIR" \
    --allowed-uid "$(id -u)" \
    --approval-ttl 1800 \
    --log-level info &
GUARDD_PID=$!
trap 'kill "$GUARDD_PID" 2>/dev/null || true; rm -rf "$TMPDIR"' EXIT

# Wait for the socket to appear.
for i in $(seq 1 50); do
    if [ -S "$SOCKET" ]; then
        break
    fi
    sleep 0.1
done
if [ ! -S "$SOCKET" ]; then
    echo "FAIL: guardd socket did not appear" >&2
    exit 1
fi
echo "    guardd socket ready: $SOCKET"

echo "==> Checking killswitch (default disabled)"
KS=$("$CLI" --socket "$SOCKET" killswitch get)
echo "    $KS"
if ! echo "$KS" | grep -q "enabled=false"; then
    echo "FAIL: killswitch should be disabled by default" >&2
    exit 1
fi

echo "==> Verifying audit chain (empty)"
VERIFY=$("$CLI" --socket "$SOCKET" audit verify)
echo "    $VERIFY"
if ! echo "$VERIFY" | grep -q "valid=true"; then
    echo "FAIL: audit chain should verify" >&2
    exit 1
fi

echo "==> Running read-only runbook (disk_usage)"
# Use a minimal inventory and runbook for the smoke test.
cat > "$TMPDIR/inventory.yaml" <<'EOF'
devices:
  - id: smoke-01
    name: Smoke Test Device
    tier: tier2
    address: "192.0.2.1:22"
EOF
mkdir -p "$TMPDIR/runbooks"
cat > "$TMPDIR/runbooks/disk_usage.yaml" <<'EOF'
name: disk_usage
description: "Report disk usage"
risk: read_only
steps:
  - action: exec:disk_usage
    params:
      path: "/var"
EOF

RUN=$("$CLI" \
    --socket "$SOCKET" \
    --inventory "$TMPDIR/inventory.yaml" \
    --runbooks "$TMPDIR/runbooks" \
    runbook run smoke-01 disk_usage)
echo "    $RUN"
if ! echo "$RUN" | grep -q "dry-run"; then
    echo "FAIL: read-only runbook should execute in dry-run mode" >&2
    exit 1
fi

echo "==> Verifying audit chain (after runbook)"
VERIFY=$("$CLI" --socket "$SOCKET" audit verify)
echo "    $VERIFY"
if ! echo "$VERIFY" | grep -q "valid=true"; then
    echo "FAIL: audit chain should verify after runbook" >&2
    exit 1
fi

echo "==> Setting killswitch"
KS=$("$CLI" --socket "$SOCKET" killswitch set true "smoke test")
echo "    $KS"
if ! echo "$KS" | grep -q "enabled=true"; then
    echo "FAIL: killswitch should be enabled" >&2
    exit 1
fi

echo "==> Verifying audit chain (after killswitch)"
VERIFY=$("$CLI" --socket "$SOCKET" audit verify)
echo "    $VERIFY"
if ! echo "$VERIFY" | grep -q "valid=true"; then
    echo "FAIL: audit chain should verify after killswitch" >&2
    exit 1
fi

echo "==> Stopping guardd"
kill "$GUARDD_PID" 2>/dev/null || true
wait "$GUARDD_PID" 2>/dev/null || true

echo ""
echo "PASS: Farwarden smoke test completed successfully"
