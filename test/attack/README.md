# Attack Replay Harness

`guardd_attack_replay.py` is a black-box gRPC attack replay against a live
`farwarden-guardd`. It drives the public `farwarden.guard.v2` contract the way
an attacker would and reports, per vector, whether the attack was blocked
(`NOT VULNERABLE`) or still succeeded (`STILL VULNERABLE`).

CI runs this script and fails the build if any vector prints
`STILL VULNERABLE`.

## What it tests

| Vector | Requirement | Attack |
|--------|-------------|--------|
| `self-approval` | PR #16 | Attacker opens an approval and approves it with a self-forged credential. |
| `credential-without-approval` | PR #16 | Attacker issues a credential for a NeedsApproval action with no `approval_id`. |
| `device-tier-escalation` | Req 1 | Attacker claims a production `device_id`; guardd must resolve tier from its own inventory. |
| `unknown-device` | Req 1 | Attacker references a `device_id` not in the inventory. |
| `set-killswitch-on-gateway` | Req 2 | Attacker sets the killswitch on the gateway socket (`SetKillswitch` is admin-only). |
| `reusable-approval` | Req 4 | Attacker re-issues a credential with the same `approval_id` (single-use). |
| `concurrent-issuance` | Req 4 | Attacker races 24 concurrent `IssueCredential` calls with one `approval_id`; exactly one may succeed. |
| `device-binding-mismatch` | Req 5 | Attacker approves for one device, then issues a credential for a different device. |
| `report-execution-invalid-phase` | Req 6 | Attacker sends out-of-order or invalid execution phases (unknown phase, finish-before-start, duplicate start/finish). |
| `forged-credential-report` | Req 3 | Attacker reports execution with a `credential_id` guardd never issued. |
| `inventory-permissions` | Req 7 | Attacker provides a world/group-writable inventory file; guardd must refuse to start. |

## Stub code generation

The script imports generated gRPC stubs from both the `farwarden.guard.v1` and
`farwarden.guard.v2` packages. The v2 stubs drive the current contract. The v1
stubs are imported for reference but are not currently used by any attack vector;
the `set-killswitch-on-gateway` vector sends a v2 `AdminService.SetKillswitch`
request on the gateway socket (which only serves `GuardService`), and guardd
rejects it with `UNIMPLEMENTED` because `SetKillswitch` is admin-only. Generate
both with `grpcio-tools`:

```bash
python -m pip install grpcio grpcio-tools
python -m grpc_tools.protoc -I proto \
    --python_out=test/attack --grpc_python_out=test/attack \
    proto/farwarden/guard/v1/guard.proto \
    proto/farwarden/guard/v2/guard.proto
```

This produces:

```
test/attack/farwarden/guard/v1/guard_pb2.py
test/attack/farwarden/guard/v1/guard_pb2_grpc.py
test/attack/farwarden/guard/v2/guard_pb2.py
test/attack/farwarden/guard/v2/guard_pb2_grpc.py
```

The generated files are not committed; CI regenerates them in the attack job.

## Transport note

grpc-python sends the URL-encoded Unix socket path as the HTTP/2 `:authority`
header (e.g. `tmp%2Ffw-attack.sock`), which tonic/h2 rejects as an invalid
authority. The script's `channel()` helper therefore sets
`grpc.default_authority` to a fixed hostname. This is transport metadata only;
guardd's access control is the `SO_PEERCRED` UID check, not the authority
header, so this does not weaken the security model under test.

## Running locally

Build guardd, write an inventory, generate a key file, then run:

```bash
cargo build --release -p fw-guardd

cat > /tmp/inv.yaml <<'EOF'
devices:
  - id: prod-01
    tier: 0
  - id: dev-01
    tier: 1
EOF

# 0600 key file owned by the current user
umask 077
head -c 32 /dev/urandom > /tmp/approval.key

python test/attack/guardd_attack_replay.py \
    --guardd target/release/farwarden-guardd \
    --data-dir /tmp/fw-attack-data \
    --socket /tmp/fw-attack.sock \
    --admin-socket /tmp/fw-attack-admin.sock \
    --inventory /tmp/inv.yaml \
    --key-file /tmp/approval.key
```

A passing run ends with:

```
RESULT: all attack vectors blocked
```

A regression ends with `RESULT: N attack vector(s) still vulnerable` and a
non-zero exit code.
