package cli

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"
	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
)

// newApprovalCmd builds the approval subcommand.
func newApprovalCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "approval",
		Short: "Approval credential operations",
	}
	cmd.AddCommand(newApprovalRequestCmd(cfg))
	cmd.AddCommand(newApprovalApproveCmd(cfg))
	cmd.AddCommand(newApprovalSignCmd())
	return cmd
}

// newApprovalRequestCmd builds the `approval request` subcommand. It opens a
// real approval flow with guardd via the RequestApproval RPC and prints the
// approval_id and request_hash that the operator needs to compute a credential
// with `farwarden approval sign`.
func newApprovalRequestCmd(cfg *Config) *cobra.Command {
	var actionName string
	var deviceID string
	var contextMsg string

	cmd := &cobra.Command{
		Use:   "request --action NAME --device-id ID [--context MSG]",
		Short: "Open an approval flow with guardd",
		Long: `Open an approval flow with guardd for an action that needs approval.

guardd resolves the device tier from its own inventory and returns a
NEEDS_APPROVAL decision carrying an approval_id and request_hash. The
operator then computes a credential with:

  farwarden approval sign --key-file F --approval-id ID --request-hash H

and submits it with:

  farwarden approval approve --approval-id ID --credential HEX`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if actionName == "" {
				return fmt.Errorf("--action is required")
			}
			if deviceID == "" {
				return fmt.Errorf("--device-id is required")
			}

			ctx := context.Background()
			guard, err := connectGuard(ctx, cfg.SocketPath)
			if err != nil {
				return err
			}
			defer func() { _ = guard.Close() }()

			resp, err := guard.RequestApproval(ctx, &guardv2.RequestApprovalRequest{
				Actor:    &guardv2.Actor{Id: "cli-operator", Name: "CLI Operator"},
				Action:   &guardv2.Action{Name: actionName},
				DeviceId: deviceID,
				Context:  contextMsg,
			})
			if err != nil {
				return fmt.Errorf("approval request: guardd unreachable: %w", err)
			}

			dec := resp.GetDecision()
			if dec == nil || dec.GetVerdict() != guardv2.Decision_VERDICT_NEEDS_APPROVAL {
				verdict := "nil"
				if dec != nil {
					verdict = dec.GetVerdict().String()
				}
				return fmt.Errorf("guardd did not return NEEDS_APPROVAL (got %s): %s", verdict, dec.GetReason())
			}

			fmt.Printf("approval_id=%s request_hash=%s\n", dec.GetApprovalId(), dec.GetRequestHash())
			return nil
		},
	}

	cmd.Flags().StringVar(&actionName, "action", "", "canonical action name (e.g. runbook:deploy_release) (required)")
	cmd.Flags().StringVar(&deviceID, "device-id", "", "target device id (required)")
	cmd.Flags().StringVar(&contextMsg, "context", "", "human-readable context for the approver")

	_ = cmd.MarkFlagRequired("action")
	_ = cmd.MarkFlagRequired("device-id")

	return cmd
}

// newApprovalApproveCmd builds the `approval approve` subcommand. It submits
// a credential (hex-encoded) to guardd via the Approve RPC and reports
// whether guardd accepted it.
func newApprovalApproveCmd(cfg *Config) *cobra.Command {
	var approvalID string
	var credentialHex string

	cmd := &cobra.Command{
		Use:   "approve --approval-id ID --credential HEX",
		Short: "Submit an approval credential to guardd",
		Long: `Submit a hex-encoded approval credential to guardd for verification.

The credential must have been computed with:

  farwarden approval sign --key-file F --approval-id ID --request-hash H

guardd is the sole verifier; it checks the HMAC, the approval id, the
request hash, and single-use semantics.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if approvalID == "" {
				return fmt.Errorf("--approval-id is required")
			}
			if credentialHex == "" {
				return fmt.Errorf("--credential is required")
			}

			credBytes, err := hex.DecodeString(credentialHex)
			if err != nil {
				return fmt.Errorf("credential is not valid hex: %w", err)
			}

			ctx := context.Background()
			guard, err := connectGuard(ctx, cfg.SocketPath)
			if err != nil {
				return err
			}
			defer func() { _ = guard.Close() }()

			resp, err := guard.Approve(ctx, &guardv2.ApproveRequest{
				ApprovalId: approvalID,
				Credential: &guardv2.ApprovalCredential{Token: credBytes},
			})
			if err != nil {
				return fmt.Errorf("approval approve: guardd unreachable: %w", err)
			}

			if resp.GetApproved() {
				fmt.Println("approved=true")
				return nil
			}
			fmt.Printf("approved=false reason=%s\n", resp.GetReason())
			return &ExitError{Code: 1, Msg: resp.GetReason()}
		},
	}

	cmd.Flags().StringVar(&approvalID, "approval-id", "", "approval id from guardd (required)")
	cmd.Flags().StringVar(&credentialHex, "credential", "", "hex-encoded approval credential (required)")

	_ = cmd.MarkFlagRequired("approval-id")
	_ = cmd.MarkFlagRequired("credential")

	return cmd
}

// newApprovalSignCmd builds the `approval sign` subcommand. It reads the
// approval verification key from a file (with the same permission checks as
// guardd), computes the HMAC-SHA256 credential for the given approval id and
// request hash, and prints the hex credential. The operator can then deliver
// this credential to the gateway, which forwards it verbatim to guardd for
// verification.
func newApprovalSignCmd() *cobra.Command {
	var keyFile string
	var approvalID string
	var requestHash string
	var nonce string

	cmd := &cobra.Command{
		Use:   "sign --key-file F --approval-id ID --request-hash H [--nonce N]",
		Short: "Compute an approval credential from a key file",
		Long: `Compute an HMAC-SHA256 approval credential for a pending approval.

The key file must be a regular file owned by the current user with no
group or other permissions (mode & 0o077 == 0), matching the same
checks guardd performs at startup.

The credential is bound to the approval id and request hash, with an
optional nonce for replay resistance. Output is the hex-encoded 32-byte
HMAC-SHA256 digest.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			key, err := loadApprovalKey(keyFile)
			if err != nil {
				return err
			}

			var nonceBytes []byte
			if nonce != "" {
				nonceBytes = []byte(nonce)
			}

			credential, err := computeApprovalMAC(key, approvalID, requestHash, nonceBytes)
			if err != nil {
				return err
			}
			fmt.Println(hex.EncodeToString(credential))
			return nil
		},
	}

	cmd.Flags().StringVar(&keyFile, "key-file", "", "approval verification key file (required)")
	cmd.Flags().StringVar(&approvalID, "approval-id", "", "approval id from guardd (required)")
	cmd.Flags().StringVar(&requestHash, "request-hash", "", "request hash from guardd (required)")
	cmd.Flags().StringVar(&nonce, "nonce", "", "optional nonce for replay resistance")

	_ = cmd.MarkFlagRequired("key-file")
	_ = cmd.MarkFlagRequired("approval-id")
	_ = cmd.MarkFlagRequired("request-hash")

	return cmd
}

// loadApprovalKey reads and validates the approval verification key file.
// It enforces the same checks guardd does at startup: the file must be a
// regular file, owned by the current effective user, and have no group or
// other permissions (mode & 0o077 == 0).
func loadApprovalKey(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("key file is required (--key-file)")
	}

	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}

	if info.Mode()&os.ModeType != 0 {
		return nil, fmt.Errorf("key file %q is not a regular file", path)
	}

	uid := os.Getuid()
	if uid != -1 {
		// On Unix, stat the file owner. We use the raw Sys() to get the uid.
		// This is a best-effort check; guardd does the authoritative check.
		// Parse the uid through strconv so the int->uint32 conversion is
		// explicit and range-checked (gosec G115).
		uidUint, err := strconv.ParseUint(strconv.Itoa(uid), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("key file: invalid current uid %d: %w", uid, err)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			if stat.Uid != uint32(uidUint) {
				return nil, fmt.Errorf("key file %q is not owned by the current user", path)
			}
		}
	}

	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file %q has group or other permissions (mode %o), must be 0600 or stricter", path, info.Mode().Perm())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}

	return parseApprovalKey(data)
}

// parseApprovalKey parses the key file contents. It accepts either 64 hex
// characters (optionally followed by trailing whitespace/newline, decoded
// into a 32-byte key) or raw key bytes of at least 32 bytes, matching the
// Rust parse_approval_key function.
func parseApprovalKey(data []byte) ([]byte, error) {
	// Try hex first, trimming surrounding whitespace (e.g. a trailing newline
	// from a shell `xxd -p` redirect) exactly as the Rust parser does.
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 64 {
		isHex := true
		for _, b := range trimmed {
			if !isHexDigit(b) {
				isHex = false
				break
			}
		}
		if isHex {
			key, err := hex.DecodeString(string(trimmed))
			if err != nil {
				return nil, fmt.Errorf("key file: invalid hex: %w", err)
			}
			return key, nil
		}
	}

	if len(data) < 32 {
		return nil, fmt.Errorf("key file: key must be at least 32 bytes (got %d)", len(data))
	}

	return data, nil
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// computeApprovalMAC computes the HMAC-SHA256 approval credential using the
// same canonical message format as the Rust guardd:
//
//	message = "farwarden-approval-v1" + len_prefixed(approval_id) +
//	          len_prefixed(request_hash) + len_prefixed(nonce)
//	credential = HMAC-SHA256(key, message)
//
// Each field is prefixed with a 4-byte big-endian length.
func computeApprovalMAC(key []byte, approvalID, requestHash string, nonce []byte) ([]byte, error) {
	msg := make([]byte, 0, 21+4+len(approvalID)+4+len(requestHash)+4+len(nonce))
	msg = append(msg, []byte("farwarden-approval-v1")...)
	var err error
	if msg, err = appendLenPrefixed(msg, []byte(approvalID)); err != nil {
		return nil, err
	}
	if msg, err = appendLenPrefixed(msg, []byte(requestHash)); err != nil {
		return nil, err
	}
	if msg, err = appendLenPrefixed(msg, nonce); err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil), nil
}

// appendLenPrefixed appends a 4-byte big-endian length prefix followed by the
// data, matching the Rust append_len_prefixed function. It returns an error if
// the data is too long to fit in the 4-byte length prefix (gosec G115).
func appendLenPrefixed(buf, data []byte) ([]byte, error) {
	length := len(data)
	if length > math.MaxUint32 {
		return nil, fmt.Errorf("data length %d exceeds uint32 max", length)
	}
	var lenBuf [4]byte
	//nolint:gosec // range checked above
	binary.BigEndian.PutUint32(lenBuf[:], uint32(length))
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, data...)
	return buf, nil
}
