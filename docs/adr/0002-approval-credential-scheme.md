# ADR 0002: Approval Credential Scheme (Placeholder)

- **Status**: Proposed
- **Date**: 2026-12-17
- **Deciders**: wxm0394

## Context

When an action requires approval, the gateway opens an approval flow with
guardd, delivers the request to a human operator via a channel (Slack,
PagerDuty, email), and forwards the operator's credential verbatim to guardd.
guardd is the sole verifier.

The proto contract defines `ApprovalCredential` as an opaque `bytes token` and
optional `bytes nonce`. The concrete cryptographic scheme is intentionally left
open (TODO 0001).

## Decision

We defer the concrete approval credential scheme to a future implementation.
The scaffold uses a placeholder: the credential is compared directly to the
request hash (see `crates/fw-guardd/src/approval.rs`).

## Requirements for the Real Scheme

The real scheme must satisfy:

1. **Unforgeability**: Only the authorized operator can produce a valid
   credential.
2. **Binding**: The credential must be bound to the exact request (action,
   params, device, actor).
3. **Replay resistance**: A credential for one request cannot be reused for
   another.
4. **Auditability**: The credential verification must be auditable.
5. **Channel agnostic**: The scheme must work over Slack, PagerDuty, email,
   etc.

## Candidate Schemes

### Option A: Signed JWT

- Operator has a private key (hardware-backed or in a secret manager).
- Credential is a JWT signed by the operator's key, containing the request
  hash, approval ID, and expiry.
- guardd verifies the signature against the operator's public key.

**Pros**: Standard, well-understood, supports expiry and claims.
**Cons**: Requires PKI for operator keys.

### Option B: Challenge-Response (HMAC)

- guardd generates a random challenge per approval flow.
- Operator computes HMAC(challenge, request_hash) with a shared secret.
- guardd verifies the HMAC.

**Pros**: Simple, no PKI.
**Cons**: Requires shared secret distribution; less audit-friendly.

### Option C: Hardware-Backed (WebAuthn / FIDO2)

- Operator uses a hardware security key (YubiKey, etc.).
- Credential is a WebAuthn assertion over the request hash.
- guardd verifies the assertion.

**Pros**: Strongest security; phishing-resistant.
**Cons**: Requires WebAuthn library; more complex integration.

### Option D: Signed Token from Approval Service

- A dedicated approval service (e.g., HashiCorp Vault, custom) issues a
  short-lived signed token after the operator authenticates.
- guardd verifies the token signature.

**Pros**: Centralized approval management; supports complex policies.
**Cons**: Additional infrastructure dependency.

## Recommendation

Start with **Option A (Signed JWT)** for the first production release. It
balances security, auditability, and implementation complexity. The operator
keys can be managed by a secret manager (e.g., Vault, AWS KMS).

## Migration Path

The `ApprovalCredential` proto message is extensible. We can add a `scheme`
field to support multiple schemes simultaneously during migration.

```proto
message ApprovalCredential {
  string scheme = 1;  // "jwt", "hmac", "webauthn", etc.
  bytes token = 2;
  bytes nonce = 3;
}
```

## Open Questions

- How are operator public keys distributed to guardd?
- What is the approval flow TTL? (Currently 30 minutes, configurable)
- Should we support multiple concurrent schemes?
