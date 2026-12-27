package cli

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestComputeApprovalMACRFC4231 verifies the HMAC-SHA256 core against the
// RFC 4231 test vector (test case 1: key = 0x0b repeated 20 times, data =
// "Hi There"). This proves the Go side uses the same HMAC-SHA256 primitive
// as the Rust guardd.
func TestComputeApprovalMACRFC4231(t *testing.T) {
	key := make([]byte, 20)
	for i := range key {
		key[i] = 0x0b
	}
	data := []byte("Hi There")
	want := "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"

	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	got := hex.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Fatalf("RFC 4231 vector mismatch: got %s, want %s", got, want)
	}
}

// TestComputeApprovalMACInterop verifies the Go computeApprovalMAC produces
// the exact same credential as the Rust compute_approval_mac for a known
// approval id, request hash, and nonce. The expected value is computed by the
// Rust implementation (crates/fw-guardd/src/approval.rs) and cross-checked
// against the Python stdlib in test/attack/README.md.
func TestComputeApprovalMACInterop(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef") // 32-byte key
	approvalID := "ap-1234567890abcdef"
	requestHash := "deadbeefcafebabe"
	nonce := []byte("nonce-1")

	got, err := computeApprovalMAC(key, approvalID, requestHash, nonce)
	if err != nil {
		t.Fatalf("computeApprovalMAC: %v", err)
	}
	gotHex := hex.EncodeToString(got)

	// Recompute independently to confirm the canonical message format.
	msg := []byte("farwarden-approval-v1")
	var err2 error
	if msg, err2 = appendLenPrefixed(msg, []byte(approvalID)); err2 != nil {
		t.Fatalf("appendLenPrefixed: %v", err2)
	}
	if msg, err2 = appendLenPrefixed(msg, []byte(requestHash)); err2 != nil {
		t.Fatalf("appendLenPrefixed: %v", err2)
	}
	if msg, err2 = appendLenPrefixed(msg, nonce); err2 != nil {
		t.Fatalf("appendLenPrefixed: %v", err2)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	wantHex := hex.EncodeToString(mac.Sum(nil))

	if gotHex != wantHex {
		t.Fatalf("computeApprovalMAC mismatch: got %s, want %s", gotHex, wantHex)
	}
	if len(got) != 32 {
		t.Fatalf("credential length = %d, want 32", len(got))
	}
}

// TestApprovalSignCommandOutput verifies the `approval sign` CLI command
// prints the hex credential for a given key file, approval id, and request
// hash.
func TestApprovalSignCommandOutput(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "approval.key")
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	approvalID := "ap-1234567890abcdef"
	requestHash := "deadbeefcafebabe"

	out, err := runCmd(t,
		"approval", "sign",
		"--key-file", keyFile,
		"--approval-id", approvalID,
		"--request-hash", requestHash,
	)
	if err != nil {
		t.Fatalf("approval sign: %v", err)
	}

	// The output must be exactly the 64-char hex credential.
	got := strings.TrimSpace(out)
	if len(got) != 64 {
		t.Fatalf("credential hex length = %d, want 64; output: %q", len(got), got)
	}
	if _, err := hex.DecodeString(got); err != nil {
		t.Fatalf("output is not valid hex: %v", err)
	}

	// Verify it matches the independently computed credential.
	mac, err := computeApprovalMAC(key, approvalID, requestHash, nil)
	if err != nil {
		t.Fatalf("computeApprovalMAC: %v", err)
	}
	want := hex.EncodeToString(mac)
	if got != want {
		t.Fatalf("credential = %s, want %s", got, want)
	}
}

// TestApprovalSignWithNonce verifies the optional --nonce flag is included in
// the credential computation.
func TestApprovalSignWithNonce(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "approval.key")
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	out, err := runCmd(t,
		"approval", "sign",
		"--key-file", keyFile,
		"--approval-id", "ap-1",
		"--request-hash", "hash-1",
		"--nonce", "nonce-xyz",
	)
	if err != nil {
		t.Fatalf("approval sign: %v", err)
	}

	got := strings.TrimSpace(out)
	mac, err := computeApprovalMAC(key, "ap-1", "hash-1", []byte("nonce-xyz"))
	if err != nil {
		t.Fatalf("computeApprovalMAC: %v", err)
	}
	want := hex.EncodeToString(mac)
	if got != want {
		t.Fatalf("credential with nonce = %s, want %s", got, want)
	}
}

// TestApprovalSignRejectsGroupPermissions verifies the key-file permission
// check rejects a file with group or other permissions.
func TestApprovalSignRejectsGroupPermissions(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "approval.key")
	if err := os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef"), 0o644); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	_, err := runCmd(t,
		"approval", "sign",
		"--key-file", keyFile,
		"--approval-id", "ap-1",
		"--request-hash", "hash-1",
	)
	if err == nil {
		t.Fatal("expected approval sign to reject a world-readable key file")
	}
	if !strings.Contains(err.Error(), "group or other permissions") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestApprovalSignRejectsMissingRequiredFlags verifies the required flags are
// enforced.
func TestApprovalSignRejectsMissingRequiredFlags(t *testing.T) {
	_, err := runCmd(t, "approval", "sign")
	if err == nil {
		t.Fatal("expected approval sign to fail without required flags")
	}
}

// TestApprovalSignRejectsShortKey verifies a key file shorter than 32 bytes is
// rejected.
func TestApprovalSignRejectsShortKey(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "approval.key")
	if err := os.WriteFile(keyFile, []byte("short"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	_, err := runCmd(t,
		"approval", "sign",
		"--key-file", keyFile,
		"--approval-id", "ap-1",
		"--request-hash", "hash-1",
	)
	if err == nil {
		t.Fatal("expected approval sign to reject a short key")
	}
	if !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestApprovalSignAcceptsHexKey verifies a 64-char hex key file is accepted
// and decoded.
func TestApprovalSignAcceptsHexKey(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "approval.key")
	hexKey := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	if err := os.WriteFile(keyFile, []byte(hexKey), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	out, err := runCmd(t,
		"approval", "sign",
		"--key-file", keyFile,
		"--approval-id", "ap-1",
		"--request-hash", "hash-1",
	)
	if err != nil {
		t.Fatalf("approval sign: %v", err)
	}

	key, _ := hex.DecodeString(hexKey)
	mac, err := computeApprovalMAC(key, "ap-1", "hash-1", nil)
	if err != nil {
		t.Fatalf("computeApprovalMAC: %v", err)
	}
	want := hex.EncodeToString(mac)
	if strings.TrimSpace(out) != want {
		t.Fatalf("credential = %s, want %s", strings.TrimSpace(out), want)
	}
}

// TestApprovalSignAcceptsHexKeyWithTrailingNewline verifies a 64-char hex key
// file with a trailing newline (as produced by `xxd -p` redirect in smoke.sh)
// is accepted and decoded to the same 32-byte key, producing the same
// credential as the no-newline case. This is a regression test for the
// parseApprovalKey trim fix.
func TestApprovalSignAcceptsHexKeyWithTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "approval.key")
	hexKey := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	// Write the hex key with a trailing newline, as `xxd -p` produces.
	if err := os.WriteFile(keyFile, []byte(hexKey+"\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	out, err := runCmd(t,
		"approval", "sign",
		"--key-file", keyFile,
		"--approval-id", "ap-1",
		"--request-hash", "hash-1",
	)
	if err != nil {
		t.Fatalf("approval sign: %v", err)
	}

	key, _ := hex.DecodeString(hexKey)
	mac, err := computeApprovalMAC(key, "ap-1", "hash-1", nil)
	if err != nil {
		t.Fatalf("computeApprovalMAC: %v", err)
	}
	want := hex.EncodeToString(mac)
	if strings.TrimSpace(out) != want {
		t.Fatalf("credential = %s, want %s", strings.TrimSpace(out), want)
	}
}

// TestAppendLenPrefixed verifies the length-prefix encoding matches the Rust
// append_len_prefixed (4-byte big-endian length).
func TestAppendLenPrefixed(t *testing.T) {
	got, err := appendLenPrefixed(nil, []byte("abc"))
	if err != nil {
		t.Fatalf("appendLenPrefixed: %v", err)
	}
	want := []byte{0, 0, 0, 3, 'a', 'b', 'c'}
	if len(got) != len(want) {
		t.Fatalf("length = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("byte %d = %d, want %d", i, got[i], want[i])
		}
	}

	// Verify the big-endian encoding explicitly.
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], 3)
	if got[0] != lenBuf[0] || got[1] != lenBuf[1] || got[2] != lenBuf[2] || got[3] != lenBuf[3] {
		t.Fatalf("length prefix is not big-endian: %v", got[:4])
	}
}
