package executors

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHOptions configures the SSH execution path.
type SSHOptions struct {
	// HostKeyCallback verifies the target host's public key. Must be a real
	// callback that checks against a known-hosts set; InsecureIgnoreHostKey
	// is never used.
	HostKeyCallback ssh.HostKeyCallback
	// MaxOutputBytes caps the total stdout+stderr returned from a single
	// execution. Defaults to 64 KiB when zero.
	MaxOutputBytes int
	// Timeout bounds a single SSH execution. Defaults to 30s when zero.
	Timeout time.Duration
}

// SSHRunner executes read-only actions over SSH using short-lived user
// certificates issued by guardd. It is the real execution path that replaces
// dry-run for devices whose inventory entry carries an SSH host public key.
//
// Security invariants:
//   - The gateway generates an ephemeral ed25519 keypair per execution and
//     sends only the public key to guardd. The private key never leaves the
//     gateway process.
//   - guardd signs a short-lived (<=5 min) user certificate with a
//     force-command critical option and a principal bound to the device_id.
//     The gateway never constructs or modifies the force-command.
//   - Host key verification is mandatory: HostKeyCallback must verify the
//     target's public key against the inventory. InsecureIgnoreHostKey is
//     never used.
//   - Output is capped and execution is bounded by a timeout.
type SSHRunner struct {
	opts SSHOptions
}

// NewSSHRunner builds an SSHRunner with the given options. If
// HostKeyCallback is nil, the runner refuses to execute (fail-closed).
func NewSSHRunner(opts SSHOptions) *SSHRunner {
	if opts.MaxOutputBytes <= 0 {
		opts.MaxOutputBytes = 64 * 1024
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	return &SSHRunner{opts: opts}
}

// SSHCredential is the result of requesting an SSH certificate from guardd.
type SSHCredential struct {
	// CredentialID is the handle guardd issued for this execution.
	CredentialID string
	// SignedCert is the OpenSSH user certificate (binary wire format).
	SignedCert []byte
	// ForceCommand is the force-command critical option guardd enforced.
	ForceCommand string
}

// CredentialRequester requests an SSH certificate from guardd. The gateway
// implements this by calling guardd's IssueCredential RPC with the ephemeral
// public key and the whitelisted operation parameter (mount point, service
// name, or log path). guardd validates the parameter against the device's
// per-device whitelist and never trusts a raw command from the gateway.
type CredentialRequester interface {
	IssueCredential(ctx context.Context, actionName, deviceID, paramName string, sshPublicKey []byte, ttlSeconds uint32) (*SSHCredential, error)
	ReportExecution(ctx context.Context, credentialID, phase string, ok bool, summary string) error
}

// ExecuteSSH runs a single read-only action over SSH. It:
//  1. generates an ephemeral ed25519 keypair,
//  2. requests a signed certificate from guardd via the CredentialRequester,
//  3. connects to the target host, verifying the host key,
//  4. runs the force-command (which the wrapper script on the target
//     re-validates parameters for),
//  5. returns the captured output (capped) as the Result.
//
// The actionName must be one of the read-only actions guardd knows how to
// map to a force-command: "runbook:disk_usage", "runbook:service_status",
// "runbook:tail_logs". The paramName is the whitelisted operation parameter
// (mount point, service name, or log path) that guardd validates against the
// device's per-device whitelist.
func (r *SSHRunner) ExecuteSSH(
	ctx context.Context,
	requester CredentialRequester,
	actionName, deviceID, paramName, address string,
) (*Result, error) {
	if r.opts.HostKeyCallback == nil {
		return nil, errors.New("ssh: host key callback is required (fail-closed)")
	}
	if requester == nil {
		return nil, errors.New("ssh: nil credential requester")
	}

	ctx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()

	// 1. Generate ephemeral ed25519 keypair.
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ssh: generate ephemeral key: %w", err)
	}
	pubKeyBytes, err := ssh.NewPublicKey(privKey.Public())
	if err != nil {
		return nil, fmt.Errorf("ssh: marshal ephemeral public key: %w", err)
	}

	// 2. Request signed certificate from guardd.
	ttl := uint32(300) // 5 minutes; guardd caps this internally too.
	cred, err := requester.IssueCredential(ctx, actionName, deviceID, paramName, pubKeyBytes.Marshal(), ttl)
	if err != nil {
		return nil, fmt.Errorf("ssh: issue credential: %w", err)
	}
	if cred == nil || len(cred.SignedCert) == 0 {
		return nil, errors.New("ssh: guardd returned no signed certificate")
	}

	var (
		execOK      bool
		outputBytes int
	)
	if cred.CredentialID != "" {
		if err := requester.ReportExecution(ctx, cred.CredentialID, "start", true, "starting execution"); err != nil {
			return nil, fmt.Errorf("ssh: report start: %w", err)
		}
		defer func() {
			reportCtx, reportCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer reportCancel()
			// Audit summary contains only exit status and byte count, never raw output.
			auditSummary := fmt.Sprintf("exit=%t bytes=%d", execOK, outputBytes)
			_ = requester.ReportExecution(reportCtx, cred.CredentialID, "finish", execOK, auditSummary)
		}()
	}

	// 3. Build the SSH client config. The user certificate is presented as
	//    the user's public key; sshd on the target verifies it against the
	//    TrustedUserCAKeys and AuthorizedPrincipalsFile.
	signer, err := ssh.NewSignerFromKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("ssh: build signer: %w", err)
	}
	cert, err := ssh.ParsePublicKey(cred.SignedCert)
	if err != nil {
		return nil, fmt.Errorf("ssh: parse signed certificate: %w", err)
	}
	userCert, ok := cert.(*ssh.Certificate)
	if !ok || userCert.CertType != ssh.UserCert {
		return nil, errors.New("ssh: guardd did not return a user certificate")
	}
	command := userCert.CriticalOptions["force-command"]
	if command == "" || command != cred.ForceCommand || len(userCert.Extensions) != 0 ||
		len(userCert.ValidPrincipals) != 1 || userCert.ValidPrincipals[0] != deviceID ||
		userCert.ValidBefore <= userCert.ValidAfter || userCert.ValidBefore-userCert.ValidAfter > 300 {
		return nil, errors.New("ssh: certificate does not match the requested restrictions")
	}
	certSigner, err := ssh.NewCertSigner(userCert, signer)
	if err != nil {
		return nil, fmt.Errorf("ssh: bind certificate to ephemeral key: %w", err)
	}
	config := &ssh.ClientConfig{
		User: "fw-readonly",
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(certSigner),
		},
		HostKeyCallback: r.opts.HostKeyCallback,
	}

	// 4. Connect and run the force-command. The force-command is set by
	//    guardd; the gateway never constructs it. The wrapper script on
	//    the target re-validates parameters.
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("ssh: dial %s: %w", address, err)
	}
	defer func() { _ = raw.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("ssh: set connection deadline: %w", err)
	}
	transport, channels, requests, err := ssh.NewClientConn(raw, address, config)
	if err != nil {
		return nil, fmt.Errorf("ssh: handshake with %s: %w", address, err)
	}
	conn := ssh.NewClient(transport, channels, requests)
	defer func() { _ = conn.Close() }()

	session, err := conn.NewSession()
	if err != nil {
		return nil, fmt.Errorf("ssh: new session: %w", err)
	}
	defer func() { _ = session.Close() }()

	// Capture stdout and stderr into a capped buffer.
	var output strings.Builder
	capped := &cappedWriter{w: &output, limit: r.opts.MaxOutputBytes, byteCounter: &outputBytes}
	session.Stdout = capped
	session.Stderr = capped

	// The force-command is what guardd decided; we run it verbatim. The
	// wrapper script on the target parses its own arguments and re-validates
	// them against a whitelist.
	if err := session.Run(cred.ForceCommand); err != nil {
		// A non-zero exit from the wrapper script is a normal execution
		// result (e.g. "service not found"), not a transport error.
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("ssh: session closed unexpectedly")
		}
		// ssh.ExitError carries the remote exit status; we surface it as
		// a non-OK result rather than a hard error.
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			res := &Result{
				Action:  actionName,
				OK:      false,
				Summary: fmt.Sprintf("remote command exited with status %d", exitErr.ExitStatus()),
				Details: map[string]string{
					"output": output.String(),
					"mode":   "ssh",
				},
				DryRun: false,
			}
			execOK = false
			return res, nil
		}
		return nil, fmt.Errorf("ssh: run force-command: %w", err)
	}

	res := &Result{
		Action:  actionName,
		OK:      true,
		Summary: truncate(output.String(), 200),
		Details: map[string]string{
			"output": output.String(),
			"mode":   "ssh",
		},
		DryRun: false,
	}
	execOK = true
	return res, nil
}

// cappedWriter drains both streams while retaining at most limit bytes.
type cappedWriter struct {
	mu          sync.Mutex
	w           io.Writer
	limit       int
	n           int
	byteCounter *int
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byteCounter != nil {
		*c.byteCounter += len(p)
	}
	if keep := min(len(p), c.limit-c.n); keep > 0 {
		n, err := c.w.Write(p[:keep])
		c.n += n
		if err != nil {
			return n, err
		}
	}
	return len(p), nil
}

// truncate returns s truncated to maxRunes for use in Summary fields.
func truncate(s string, maxRunes int) string {
	if len(s) <= maxRunes {
		return s
	}
	return s[:maxRunes] + "..."
}

// ParseAuthorizedKey parses an OpenSSH authorized_keys-format public key
// string (e.g. "ssh-ed25519 AAAA... comment") into an ssh.PublicKey for
// host key verification. Returns an error for malformed input.
func ParseAuthorizedKey(keyStr string) (ssh.PublicKey, error) {
	pub, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(keyStr))
	if err != nil {
		return nil, fmt.Errorf("ssh: parse authorized key: %w", err)
	}
	if len(options) != 0 || len(strings.TrimSpace(string(rest))) != 0 ||
		!strings.HasPrefix(strings.TrimSpace(keyStr), pub.Type()+" ") {
		return nil, errors.New("ssh: expected one plain OpenSSH public key")
	}

	return pub, nil
}

// PEMBlockForCert returns a PEM-encoded block for a certificate, useful for
// debugging or writing known_hosts entries. Not used in the execution path.
func PEMBlockForCert(cert *ssh.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("ssh: nil certificate")
	}
	block := &pem.Block{Type: "CERTIFICATE", Bytes: cert.Marshal()}
	return string(pem.EncodeToMemory(block)), nil
}
