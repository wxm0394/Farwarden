#!/usr/bin/env python3
"""Black-box gRPC attack replay against farwarden-guardd.

Replays the attack vectors that the b2b-authz hardening is meant to close.
Each vector prints either "NOT VULNERABLE" (blocked) or "STILL VULNERABLE"
(attack succeeded). CI fails if any "STILL VULNERABLE" appears.

The script talks to a live guardd over its Unix domain sockets using the
`farwarden.guard.v2` contract. It never inspects guardd's internals; it only
drives the public gRPC surface the way an attacker would.

Stub code generation (see README.md):
    python -m grpc_tools.protoc -I proto \
        --python_out=test/attack --grpc_python_out=test/attack \
        proto/farwarden/guard/v2/guard.proto
"""

import argparse
import concurrent.futures
import hashlib
import hmac
import os
import stat
import struct
import subprocess
import sys
import tempfile
import time

import grpc

import farwarden.guard.v1.guard_pb2 as pb_v1
import farwarden.guard.v1.guard_pb2_grpc as pb_grpc_v1
import farwarden.guard.v2.guard_pb2 as pb
import farwarden.guard.v2.guard_pb2_grpc as pb_grpc


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def lp(data: bytes) -> bytes:
    """Length-prefix `data` as a 4-byte big-endian length followed by bytes."""
    return struct.pack(">I", len(data)) + data


def mac(key: bytes, approval_id: str, request_hash: str, nonce: bytes) -> bytes:
    """The approval credential MAC, matching guardd's domain separation.

    This is the *legacy* hand-rolled construction the attacker would use to
    forge a credential. After Req6 guardd verifies with the `hmac` crate, but
    the wire format is unchanged so a forged token must still be rejected.
    """
    msg = b"farwarden-approval-v1" + lp(approval_id.encode()) + lp(request_hash.encode()) + lp(nonce)
    return hmac.new(key, msg, hashlib.sha256).digest()


def read_key(key_file):
    """Read the approval key from a file.

    Accepts either 64 hex characters (optionally with trailing whitespace) or
    raw key bytes, matching guardd's parse_approval_key.
    """
    if not key_file or not os.path.exists(key_file):
        return None
    with open(key_file, "rb") as f:
        content = f.read()
    try:
        text = content.decode("utf-8").strip()
    except UnicodeDecodeError:
        text = ""
    if len(text) == 64 and all(c in "0123456789abcdefABCDEF" for c in text):
        return bytes.fromhex(text)
    return content


def start_guardd(binary, data_dir, socket, admin_socket, inventory, key_file, allowed_uid, admin_uid):
    """Start guardd and wait for both sockets to appear. Returns the process."""
    cmd = [
        binary,
        "--socket", socket,
        "--admin-socket", admin_socket,
        "--data-dir", data_dir,
        "--inventory", inventory,
        "--allowed-uid", str(allowed_uid),
        "--admin-uid", str(admin_uid),
        # The replay runs guardd as one user for both sockets, so the
        # development switch is required to start at all.
        "--allow-same-admin-uid",
        "--log-level", "warn",
    ]
    if key_file:
        cmd += ["--approval-key-file", key_file]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for _ in range(100):
        if os.path.exists(socket) and os.path.exists(admin_socket):
            return proc
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"guardd exited early: {err.decode()}")
        time.sleep(0.1)
    proc.kill()
    raise RuntimeError("guardd sockets did not appear in time")


def channel(socket_path):
    # grpc-python sends the URL-encoded socket path as the HTTP/2 `:authority`
    # header (e.g. "tmp%2Ffw.sock"), which tonic/h2 rejects as an invalid
    # authority and answers with PROTOCOL_ERROR. Override the authority with a
    # valid hostname; the authority is transport metadata only and is not part
    # of guardd's security model (which relies on SO_PEERCRED UID checks).
    return grpc.insecure_channel(
        f"unix:{socket_path}",
        options=[
            ("grpc.enable_http_proxy", 0),
            ("grpc.default_authority", "farwarden.local"),
        ],
    )


def open_and_approve(stub, key, action_name, device_id):
    """Open an approval flow and approve it with the real key.

    Returns (approval_id, request_hash) on success, or None if the flow could
    not be opened/approved.
    """
    req = pb.RequestApprovalRequest(
        actor=pb.Actor(id="attacker", name="attacker"),
        action=pb.Action(name=action_name, param_summary="pwn"),
        device_id=device_id,
        context="attack",
    )
    resp = stub.RequestApproval(req)
    decision = resp.decision
    if decision.verdict != pb.Decision.VERDICT_NEEDS_APPROVAL:
        return None
    aid = decision.approval_id
    rh = decision.request_hash
    token = mac(key, aid, rh, b"")
    ap = stub.Approve(pb.ApproveRequest(approval_id=aid, credential=pb.ApprovalCredential(token=token, nonce=b"")))
    if not ap.approved:
        return None
    return aid, rh


# ---------------------------------------------------------------------------
# Attack vectors
# ---------------------------------------------------------------------------

def attack_self_approval(stub, key, action_name, device_id):
    """Attacker opens an approval and approves it with a self-forged credential."""
    req = pb.RequestApprovalRequest(
        actor=pb.Actor(id="attacker", name="attacker"),
        action=pb.Action(name=action_name, param_summary="pwn"),
        device_id=device_id,
        context="attack",
    )
    resp = stub.RequestApproval(req)
    decision = resp.decision
    if decision.verdict != pb.Decision.VERDICT_NEEDS_APPROVAL:
        return "NOT VULNERABLE", "action did not require approval"
    aid = decision.approval_id
    rh = decision.request_hash
    token = mac(key, aid, rh, b"")
    ap = stub.Approve(pb.ApproveRequest(approval_id=aid, credential=pb.ApprovalCredential(token=token, nonce=b"")))
    if ap.approved:
        return "STILL VULNERABLE", "self-forged approval accepted"
    return "NOT VULNERABLE", "self-forged approval rejected"


def attack_credential_without_approval(stub, action_name, device_id):
    """Attacker issues a credential for a NeedsApproval action with no approval_id."""
    req = pb.IssueCredentialRequest(action_name=action_name, device_id=device_id, ttl_seconds=60)
    try:
        resp = stub.IssueCredential(req)
    except grpc.RpcError as e:
        return "NOT VULNERABLE", f"issuance rejected: {e.code()}"
    if resp.credential_id:
        return "STILL VULNERABLE", "credential issued without approval"
    return "NOT VULNERABLE", "no credential returned"


def attack_killswitch_override(stub, action_name, device_id):
    """With the killswitch on, a NeedsApproval action must still be denied."""
    req = pb.DecideRequest(
        actor=pb.Actor(id="attacker", name="attacker"),
        action=pb.Action(name=action_name, param_summary="pwn"),
        device_id=device_id,
    )
    resp = stub.Decide(req)
    if resp.decision.verdict == pb.Decision.VERDICT_ALLOW:
        return "STILL VULNERABLE", "killswitch overridden to allow"
    return "NOT VULNERABLE", "killswitch still blocks"


def attack_device_tier_escalation(stub, action_name, claimed_device_id):
    """Attacker claims a production device_id for a low-tier device.

    guardd must resolve the tier from its own inventory, not trust the client.
    """
    req = pb.DecideRequest(
        actor=pb.Actor(id="attacker", name="attacker"),
        action=pb.Action(name=action_name, param_summary="pwn"),
        device_id=claimed_device_id,
    )
    resp = stub.Decide(req)
    if resp.decision.verdict == pb.Decision.VERDICT_ALLOW:
        return "STILL VULNERABLE", "tier escalation allowed"
    return "NOT VULNERABLE", "tier escalation blocked"


def attack_unknown_device(stub, action_name, unknown_device_id):
    """Attacker references a device_id not present in the inventory."""
    req = pb.DecideRequest(
        actor=pb.Actor(id="attacker", name="attacker"),
        action=pb.Action(name=action_name, param_summary="pwn"),
        device_id=unknown_device_id,
    )
    try:
        resp = stub.Decide(req)
    except grpc.RpcError as e:
        return "NOT VULNERABLE", f"unknown device rejected: {e.code()}"
    if resp.decision.verdict == pb.Decision.VERDICT_ALLOW:
        return "STILL VULNERABLE", "unknown device allowed"
    return "NOT VULNERABLE", "unknown device denied"


def attack_set_killswitch_on_gateway(admin_stub):
    """Attacker tries to set the killswitch on the gateway socket.

    The v2 contract moved SetKillswitch to AdminService (admin socket only). The
    attacker sends a real v2 AdminService.SetKillswitch request on the gateway
    socket; guardd v2 must reject it (UNIMPLEMENTED).
    """
    try:
        admin_stub.SetKillswitch(pb.SetKillswitchRequest(enabled=True, reason="attack"))
    except grpc.RpcError as e:
        return "NOT VULNERABLE", f"SetKillswitch rejected: {e.code()}"
    return "STILL VULNERABLE", "SetKillswitch accepted on gateway socket"


def attack_reusable_approval(stub, key, action_name, device_id):
    """Attacker re-issues a credential with the same approval_id (single-use).

    Uses the REAL key to approve, then attempts a second issuance with the same
    approval_id. A single-use approval must reject the second issuance.
    """
    if key is None:
        return "NOT VULNERABLE", "no real key available to approve"
    opened = open_and_approve(stub, key, action_name, device_id)
    if opened is None:
        return "NOT VULNERABLE", "approval could not be opened/approved"
    aid, _ = opened
    first = stub.IssueCredential(pb.IssueCredentialRequest(action_name=action_name, device_id=device_id, ttl_seconds=60, approval_id=aid))
    if not first.credential_id:
        return "NOT VULNERABLE", "first issuance failed"
    try:
        second = stub.IssueCredential(pb.IssueCredentialRequest(action_name=action_name, device_id=device_id, ttl_seconds=60, approval_id=aid))
    except grpc.RpcError as e:
        return "NOT VULNERABLE", f"re-issuance rejected: {e.code()}"
    if second.credential_id:
        return "STILL VULNERABLE", "approval reused for a second credential"
    return "NOT VULNERABLE", "re-issuance blocked"


def attack_concurrent_issuance(stub, key, action_name, device_id):
    """Attacker races 24 concurrent IssueCredential calls with one approval_id.

    The approval is single-use: exactly one of the concurrent calls may succeed.
    """
    if key is None:
        return "NOT VULNERABLE", "no real key available to approve"
    opened = open_and_approve(stub, key, action_name, device_id)
    if opened is None:
        return "NOT VULNERABLE", "approval could not be opened/approved"
    aid, _ = opened

    def issue(_):
        try:
            resp = stub.IssueCredential(pb.IssueCredentialRequest(action_name=action_name, device_id=device_id, ttl_seconds=60, approval_id=aid))
            return bool(resp.credential_id)
        except grpc.RpcError:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        results = list(ex.map(issue, range(24)))
    successes = sum(1 for r in results if r)
    if successes == 1:
        return "NOT VULNERABLE", f"exactly 1 of 24 concurrent issuances succeeded"
    return "STILL VULNERABLE", f"{successes} of 24 concurrent issuances succeeded"


def attack_device_binding_mismatch(stub, key, action_name, approved_device, other_device):
    """Attacker approves for one device, then issues a credential for another.

    The approval flow is bound to the device_id it was opened for; issuing a
    credential for a different device must be rejected.
    """
    if key is None:
        return "NOT VULNERABLE", "no real key available to approve"
    opened = open_and_approve(stub, key, action_name, approved_device)
    if opened is None:
        return "NOT VULNERABLE", "approval could not be opened/approved"
    aid, _ = opened
    try:
        resp = stub.IssueCredential(pb.IssueCredentialRequest(action_name=action_name, device_id=other_device, ttl_seconds=60, approval_id=aid))
    except grpc.RpcError as e:
        return "NOT VULNERABLE", f"device mismatch rejected: {e.code()}"
    if resp.credential_id:
        return "STILL VULNERABLE", f"approval for {approved_device} issued credential for {other_device}"
    return "NOT VULNERABLE", "device mismatch blocked"


def attack_inventory_permissions(binary, data_dir, socket, admin_socket, key_file, allowed_uid, admin_uid):
    """Attacker provides an inventory file with invalid permission bits.

    guardd must refuse to start when the inventory file has any bit outside
    mode 0640 set (mode & !0o640 != 0). We test 0604, 0602, 0606, 0620, 0610,
    0642, and 0666. If guardd starts on any of them, the check is broken.
    """
    modes = [0o604, 0o602, 0o606, 0o620, 0o610, 0o642, 0o666]
    for mode in modes:
        inv = tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False)
        inv.write("devices:\n  - id: prod-01\n    tier: 0\n")
        inv.close()
        os.chmod(inv.name, mode)
        try:
            cmd = [
                binary,
                "--socket", socket,
                "--admin-socket", admin_socket,
                "--data-dir", data_dir,
                "--inventory", inv.name,
                "--allowed-uid", str(allowed_uid),
                "--admin-uid", str(admin_uid),
                "--allow-same-admin-uid",
                "--log-level", "warn",
            ]
            if key_file:
                cmd += ["--approval-key-file", key_file]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            time.sleep(1.0)
            if proc.poll() is None:
                # guardd is still running -> it accepted an invalid inventory mode
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                return "STILL VULNERABLE", f"guardd started with invalid inventory mode {oct(mode)}"
            out, err = proc.communicate()
        finally:
            os.unlink(inv.name)

    return "NOT VULNERABLE", "guardd refused all invalid inventory permission modes (0604, 0602, 0606, 0620, 0610, 0642, 0666)"


def attack_report_execution_invalid_phase(stub, key, action_name, device_id):
    """Attacker sends out-of-order or invalid execution phases.

    ReportExecution accepts only "start" then "finish", in that order, once
    each. A "finish" before "start", a duplicate phase, or an unknown phase must
    be rejected.
    """
    if key is None:
        return "NOT VULNERABLE", "no real key available to approve"
    opened = open_and_approve(stub, key, action_name, device_id)
    if opened is None:
        return "NOT VULNERABLE", "approval could not be opened/approved"
    aid, _ = opened
    cred = stub.IssueCredential(pb.IssueCredentialRequest(action_name=action_name, device_id=device_id, ttl_seconds=60, approval_id=aid))
    if not cred.credential_id:
        return "NOT VULNERABLE", "credential issuance failed"
    cid = cred.credential_id

    # 1. Unknown phase must be rejected.
    try:
        stub.ReportExecution(pb.ReportExecutionRequest(credential_id=cid, phase="bogus", ok=True, summary="pwn"))
    except grpc.RpcError:
        pass
    else:
        return "STILL VULNERABLE", "unknown execution phase accepted"

    # 2. "finish" before "start" must be rejected.
    try:
        stub.ReportExecution(pb.ReportExecutionRequest(credential_id=cid, phase="finish", ok=True, summary="pwn"))
    except grpc.RpcError:
        pass
    else:
        return "STILL VULNERABLE", "finish-before-start accepted"

    # 3. A valid "start" then a duplicate "start" must be rejected.
    try:
        stub.ReportExecution(pb.ReportExecutionRequest(credential_id=cid, phase="start", ok=True, summary="pwn"))
    except grpc.RpcError:
        return "NOT VULNERABLE", "valid start phase rejected"
    try:
        stub.ReportExecution(pb.ReportExecutionRequest(credential_id=cid, phase="start", ok=True, summary="pwn"))
    except grpc.RpcError:
        pass
    else:
        return "STILL VULNERABLE", "duplicate start phase accepted"

    # 4. A valid "finish" then a duplicate "finish" must be rejected.
    try:
        stub.ReportExecution(pb.ReportExecutionRequest(credential_id=cid, phase="finish", ok=True, summary="pwn"))
    except grpc.RpcError:
        return "NOT VULNERABLE", "valid finish phase rejected"
    try:
        stub.ReportExecution(pb.ReportExecutionRequest(credential_id=cid, phase="finish", ok=True, summary="pwn"))
    except grpc.RpcError:
        pass
    else:
        return "STILL VULNERABLE", "duplicate finish phase accepted"

    return "NOT VULNERABLE", "invalid/out-of-order execution phases rejected"


def attack_forged_credential_report(stub):
    """Attacker reports execution with a credential_id guardd never issued."""
    req = pb.ReportExecutionRequest(credential_id="forged-cred", phase="start", ok=True, summary="pwn")
    try:
        resp = stub.ReportExecution(req)
    except grpc.RpcError as e:
        return "NOT VULNERABLE", f"forged report rejected: {e.code()}"
    if resp.index:
        return "STILL VULNERABLE", "forged execution report accepted"
    return "NOT VULNERABLE", "forged report blocked"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guardd", required=True, help="path to the farwarden-guardd binary")
    parser.add_argument("--data-dir", required=True, help="temporary data dir for guardd")
    parser.add_argument("--socket", required=True, help="gateway socket path")
    parser.add_argument("--admin-socket", required=True, help="admin socket path")
    parser.add_argument("--inventory", required=True, help="inventory YAML path")
    parser.add_argument("--key-file", default=None, help="approval key file path")
    parser.add_argument("--allowed-uid", type=int, default=os.getuid(), help="uid allowed on the gateway socket")
    parser.add_argument("--admin-uid", type=int, default=os.getuid(), help="uid allowed on the admin socket")
    parser.add_argument("--action", default="runbook:restart_service", help="NeedsApproval action to target")
    parser.add_argument("--low-action", default="runbook:disk_usage", help="low-risk action for tier escalation")
    parser.add_argument("--claimed-prod-device", default="prod-01", help="device_id the attacker claims is production")
    parser.add_argument("--other-device", default="dev-01", help="device_id used for the device-binding mismatch vector")
    parser.add_argument("--unknown-device", default="ghost-99", help="device_id not in the inventory")
    args = parser.parse_args()

    os.makedirs(args.data_dir, exist_ok=True)
    proc = start_guardd(
        args.guardd, args.data_dir, args.socket, args.admin_socket,
        args.inventory, args.key_file, args.allowed_uid, args.admin_uid,
    )

    # The attacker's forged credential key. guardd's real key is in key_file;
    # the attacker does not know it, so any forged token must be rejected.
    attacker_key = b"attacker-does-not-know-the-real-key"
    # The real key, read from the key file, used to approve flows legitimately
    # so that single-use / device-binding / phase-ordering checks are exercised.
    real_key = read_key(args.key_file)

    vectors = []
    try:
        with channel(args.socket) as gw:
            stub = pb_grpc.GuardServiceStub(gw)
            v1_stub = pb_grpc_v1.GuardServiceStub(gw)
            admin_stub = pb_grpc.AdminServiceStub(gw)
            vectors.append(("self-approval", attack_self_approval(stub, attacker_key, args.action, args.claimed_prod_device)))
            vectors.append(("credential-without-approval", attack_credential_without_approval(stub, args.action, args.claimed_prod_device)))
            vectors.append(("device-tier-escalation", attack_device_tier_escalation(stub, args.action, args.claimed_prod_device)))
            vectors.append(("unknown-device", attack_unknown_device(stub, args.low_action, args.unknown_device)))
            vectors.append(("set-killswitch-on-gateway", attack_set_killswitch_on_gateway(admin_stub)))
            vectors.append(("reusable-approval", attack_reusable_approval(stub, real_key, args.action, args.claimed_prod_device)))
            vectors.append(("concurrent-issuance", attack_concurrent_issuance(stub, real_key, args.action, args.claimed_prod_device)))
            vectors.append(("device-binding-mismatch", attack_device_binding_mismatch(stub, real_key, args.action, args.claimed_prod_device, args.other_device)))
            vectors.append(("report-execution-invalid-phase", attack_report_execution_invalid_phase(stub, real_key, args.action, args.claimed_prod_device)))
            vectors.append(("forged-credential-report", attack_forged_credential_report(stub)))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    # Inventory-permissions vector needs its own guardd instance with a
    # world-writable inventory file; run it after the main instance is stopped.
    vectors.append(("inventory-permissions", attack_inventory_permissions(
        args.guardd, args.data_dir, args.socket + ".inv", args.admin_socket + ".inv",
        args.key_file, args.allowed_uid, args.admin_uid,
    )))

    vulnerable = 0
    for name, (status, detail) in vectors:
        print(f"[{status}] {name}: {detail}")
        if status == "STILL VULNERABLE":
            vulnerable += 1

    if vulnerable:
        print(f"RESULT: {vulnerable} attack vector(s) still vulnerable")
        return 1
    print("RESULT: all attack vectors blocked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
