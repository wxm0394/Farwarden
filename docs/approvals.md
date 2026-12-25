# Approval Credentials

When an action requires approval, guardd opens an approval flow and returns a
`NEEDS_APPROVAL` decision carrying an `approval_id` and a `request_hash`. The
operator computes a credential with `farwarden approval sign` and delivers it
to guardd via the `Approve` RPC. guardd is the sole verifier.

## Credential Scheme

The credential is an HMAC-SHA256 digest computed over a canonical message:

```
message = "farwarden-approval-v1"
        + len_prefixed(approval_id)      // 4-byte big-endian length + bytes
        + len_prefixed(request_hash)     // 4-byte big-endian length + bytes
        + len_prefixed(nonce)            // 4-byte big-endian length + bytes (may be empty)

credential = HMAC-SHA256(key, message)
```

The key is the approval verification key loaded by guardd at startup
(`--approval-key-file`). The key file must be a regular file owned by the
current effective user with no group or other permissions (`mode & 0o077 ==
0`), matching the same checks guardd performs at startup.

The `nonce` is optional. When present it provides replay resistance: a
credential computed for one nonce cannot be reused for another.

## Computing a Credential

```
farwarden approval sign \
    --key-file /etc/farwarden/approval.key \
    --approval-id ap-1234567890abcdef \
    --request-hash deadbeefcafebabe \
    [--nonce nonce-1]
```

The command prints the 64-character hex-encoded credential to stdout. The key
file is read with the same permission checks guardd uses: regular file, owner
== euid, `mode & 0o077 == 0`.

## Key File Format

The key file contains either:

- 64 hexadecimal characters (decoded into a 32-byte key), or
- raw key bytes of at least 32 bytes.

## Interop

The Go CLI, the Rust guardd, and the Python stdlib all produce the same
credential for the same inputs. The RFC 4231 test vector (test case 1) is
cross-checked in `internal/cli/approval_test.go` and
`crates/fw-guardd/src/approval.rs`.

## Security Properties

1. **Unforgeability**: Only the holder of the key file can produce a valid
   credential.
2. **Binding**: The credential is bound to the exact approval id and request
   hash.
3. **Replay resistance**: A credential for one approval id or nonce cannot be
   reused for another.
4. **Auditability**: guardd records every approval attempt in the audit chain.
5. **Channel agnostic**: The credential is opaque bytes; it works over Slack,
   PagerDuty, email, or any channel.
