#!/usr/bin/env bash
# Farwarden end-to-end smoke test.
#
# This test builds both binaries, starts guardd, and exercises the CLI against
# it. It verifies the core security invariants:
#   - guardd starts and listens on the UDS.
#   - The CLI can query the killswitch.
#   - The audit chain verifies (empty and after operations).
#   - A read-only runbook is allowed on tier2 and tier0.
#   - A HIGH runbook on tier0 needs approval.
#   - A FORBIDDEN action is denied.
#   - The `farwarden policy decide` subcommand works.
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

# Create inventory with tier0 and tier2 devices.
cat > "$TMPDIR/inventory.yaml" <<'EOF'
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

# Create runbooks directory with all test runbooks.
mkdir -p "$TMPDIR/runbooks"

# Read-only runbook (disk_usage)
cat > "$TMPDIR/runbooks/disk_usage.yaml" <<'EOF'
name: disk_usage
description: "Report disk usage"
risk: read_only
steps:
  - action: exec:disk_usage
    params:
      path: "/var"
EOF

# HIGH runbook (deploy_release)
cat > "$TMPDIR/runbooks/deploy_release.yaml" <<'EOF'
name: deploy_release
description: "Deploy a new release"
risk: high
steps:
  - action: exec:deploy_release
    params:
      release: "v1.2.3"
EOF

# MEDIUM runbook (restart_service) - for killswitch test
cat > "$TMPDIR/runbooks/restart_service.yaml" <<'EOF'
name: restart_service
description: "Restart a systemd service"
risk: medium
steps:
  - action: exec:restart_service
    params:
      service: "nginx"
EOF

# FORBIDDEN action test (we'll use policy decide directly)
# No runbook needed for FORBIDDEN test.

echo "==> Test 1: read-only runbook on tier2 (ephemeral) -> ALLOWED"
RUN=$("$CLI" \
    --socket "$SOCKET" \
    --inventory "$TMPDIR/inventory.yaml" \
    --runbooks "$TMPDIR/runbooks" \
    runbook run ephemeral-01 disk_usage)
echo "    $RUN"
if ! echo "$RUN" | grep -q "ALLOWED"; then
    echo "FAIL: read-only runbook on tier2 should be ALLOWED" >&2
    exit 1
fi
if ! echo "$RUN" | grep -q "dry-run"; then
    echo "FAIL: read-only runbook should execute in dry-run mode" >&2
    exit 1
fi

echo "==> Test 2: read-only runbook on tier0 (production) -> ALLOWED"
RUN=$("$CLI" \
    --socket "$SOCKET" \
    --inventory "$TMPDIR/inventory.yaml" \
    --runbooks "$TMPDIR/runbooks" \
    runbook run prod-01 disk_usage)
echo "    $RUN"
if ! echo "$RUN" | grep -q "ALLOWED"; then
    echo "FAIL: read-only runbook on tier0 should be ALLOWED" >&2
    exit 1
fi
if ! echo "$RUN" | grep -q "dry-run"; then
    echo "FAIL: read-only runbook should execute in dry-run mode" >&2
    exit 1
fi

echo "==> Test 3: HIGH runbook on tier0 (production) -> NEEDS_APPROVAL"
# Capture exit code; NEEDS_APPROVAL should exit 3
set +e
RUN=$("$CLI" \
    --socket "$SOCKET" \
    --inventory "$TMPDIR/inventory.yaml" \
    --runbooks "$TMPDIR/runbooks" \
    runbook run prod-01 deploy_release)
EXIT_CODE=$?
set -e
echo "    $RUN"
echo "    exit code: $EXIT_CODE"
if ! echo "$RUN" | grep -q "NEEDS_APPROVAL"; then
    echo "FAIL: HIGH runbook on tier0 should be NEEDS_APPROVAL" >&2
    exit 1
fi
if [ "$EXIT_CODE" -ne 3 ]; then
    echo "FAIL: NEEDS_APPROVAL should exit with code 3, got $EXIT_CODE" >&2
    exit 1
fi
# Verify no step execution output (no dry-run, no step)
if echo "$RUN" | grep -q "dry-run" || echo "$RUN" | grep -q "step"; then
    echo "FAIL: steps should not be executed on NEEDS_APPROVAL" >&2
    exit 1
fi

echo "==> Test 4: FORBIDDEN action via policy decide -> DENY"
DECIDE=$("$CLI" --socket "$SOCKET" policy decide "data:delete" tier0)
echo "    $DECIDE"
if ! echo "$DECIDE" | grep -q "VERDICT_DENY"; then
    echo "FAIL: FORBIDDEN action should be DENY" >&2
    exit 1
fi
if ! echo "$DECIDE" | grep -q "RISK_LEVEL_FORBIDDEN"; then
    echo "FAIL: FORBIDDEN action should have RISK_LEVEL_FORBIDDEN" >&2
    exit 1
fi

echo "==> Test 5: policy decide for read-only action on tier0 -> ALLOW"
DECIDE=$("$CLI" --socket "$SOCKET" policy decide "runbook:disk_usage" tier0)
echo "    $DECIDE"
if ! echo "$DECIDE" | grep -q "VERDICT_ALLOW"; then
    echo "FAIL: read-only action on tier0 should be ALLOW" >&2
    exit 1
fi
if ! echo "$DECIDE" | grep -q "RISK_LEVEL_READ_ONLY"; then
    echo "FAIL: read-only action should have RISK_LEVEL_READ_ONLY" >&2
    exit 1
fi

echo "==> Test 6: policy decide for HIGH action on tier0 -> NEEDS_APPROVAL"
DECIDE=$("$CLI" --socket "$SOCKET" policy decide "runbook:deploy_release" tier0)
echo "    $DECIDE"
if ! echo "$DECIDE" | grep -q "VERDICT_NEEDS_APPROVAL"; then
    echo "FAIL: HIGH action on tier0 should be NEEDS_APPROVAL" >&2
    exit 1
fi
if ! echo "$DECIDE" | grep -q "RISK_LEVEL_HIGH"; then
    echo "FAIL: HIGH action should have RISK_LEVEL_HIGH" >&2
    exit 1
fi

echo "==> Test 7: policy decide for MEDIUM action on tier0 -> NEEDS_APPROVAL"
DECIDE=$("$CLI" --socket "$SOCKET" policy decide "runbook:restart_service" tier0)
echo "    $DECIDE"
if ! echo "$DECIDE" | grep -q "VERDICT_NEEDS_APPROVAL"; then
    echo "FAIL: MEDIUM action on tier0 should be NEEDS_APPROVAL" >&2
    exit 1
fi
if ! echo "$DECIDE" | grep -q "RISK_LEVEL_MEDIUM"; then
    echo "FAIL: MEDIUM action should have RISK_LEVEL_MEDIUM" >&2
    exit 1
fi

echo "==> Test 8: policy decide for MEDIUM action on tier2 -> ALLOW"
DECIDE=$("$CLI" --socket "$SOCKET" policy decide "runbook:restart_service" tier2)
echo "    $DECIDE"
if ! echo "$DECIDE" | grep -q "VERDICT_ALLOW"; then
    echo "FAIL: MEDIUM action on tier2 should be ALLOW" >&2
    exit 1
fi

echo "==> Verifying audit chain (after runbooks and decisions)"
VERIFY=$("$CLI" --socket "$SOCKET" audit verify)
echo "    $VERIFY"
if ! echo "$VERIFY" | grep -q "valid=true"; then
    echo "FAIL: audit chain should verify after operations" >&2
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

echo "==> Test 9: killswitch blocks MEDIUM runbook on tier2 (restart_service)"
# Enable killswitch first (already enabled from previous test)
# Capture exit code; DENY should exit 4
set +e
RUN=$("$CLI" \
    --socket "$SOCKET" \
    --inventory "$TMPDIR/inventory.yaml" \
    --runbooks "$TMPDIR/runbooks" \
    runbook run ephemeral-01 restart_service)
EXIT_CODE=$?
set -e
echo "    $RUN"
echo "    exit code: $EXIT_CODE"
if ! echo "$RUN" | grep -q "DENY"; then
    echo "FAIL: killswitch should block MEDIUM runbook on tier2" >&2
    exit 1
fi
if ! echo "$RUN" | grep -q "killswitch is enabled"; then
    echo "FAIL: killswitch reason should be mentioned" >&2
    exit 1
fi
if [ "$EXIT_CODE" -ne 4 ]; then
    echo "FAIL: DENY should exit with code 4, got $EXIT_CODE" >&2
    exit 1
fi
# Verify no step execution output
if echo "$RUN" | grep -q "dry-run" || echo "$RUN" | grep -q "step"; then
    echo "FAIL: steps should not be executed when killswitch blocks" >&2
    exit 1
fi

echo "==> Stopping guardd"
kill "$GUARDD_PID" 2>/dev/null || true
wait "$GUARDD_PID" 2>/dev/null || true

echo ""
echo "PASS: Farwarden smoke test completed successfully"
