package executors

import (
	"context"
	"fmt"
	"strings"

	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
	"github.com/wxm0394/Farwarden/internal/inventory"
	"github.com/wxm0394/Farwarden/internal/runbooks"
	"golang.org/x/crypto/ssh"
)

// SSHGuard is the guardd credential RPC used by both entry points.
type SSHGuard interface {
	IssueCredential(context.Context, *guardv2.IssueCredentialRequest) (*guardv2.IssueCredentialResponse, error)
	ReportExecution(context.Context, *guardv2.ReportExecutionRequest) (*guardv2.ReportExecutionResponse, error)
}
type guardCredentialRequester struct{ guard SSHGuard }

func (r *guardCredentialRequester) IssueCredential(
	ctx context.Context,
	actionName, deviceID, paramName string,
	sshPublicKey []byte,
	ttlSeconds uint32,
) (*SSHCredential, error) {
	resp, err := r.guard.IssueCredential(ctx, &guardv2.IssueCredentialRequest{
		ActionName:   actionName,
		DeviceId:     deviceID,
		ParamName:    paramName,
		TtlSeconds:   ttlSeconds,
		SshPublicKey: sshPublicKey,
	})
	if err != nil {
		return nil, err
	}
	return &SSHCredential{
		CredentialID: resp.GetCredentialId(),
		SignedCert:   resp.GetSignedSshCert(),
		ForceCommand: resp.GetForceCommand(),
	}, nil
}

func (r *guardCredentialRequester) ReportExecution(
	ctx context.Context,
	credentialID, phase string,
	ok bool,
	summary string,
) error {
	_, err := r.guard.ReportExecution(ctx, &guardv2.ReportExecutionRequest{
		CredentialId: credentialID,
		Phase:        phase,
		Ok:           ok,
		Summary:      summary,
	})
	return err
}

var sshParams = map[string]string{
	"disk_usage":     "path",
	"service_status": "service",
	"tail_logs":      "path",
}

// SSHRunbook reports whether the runbook has a fixed M1 operation.
func SSHRunbook(name string) bool { return sshParams[name] != "" }

// MaxTailLogLines caps the number of log lines returned to the agent for a
// tail_logs runbook. Log output is untrusted data from the target host; it is
// never executed and is always truncated to this many lines.
const MaxTailLogLines = 50

// untrustedDataBegin and untrustedDataEnd delimit output that originates from
// the target host. Anything between these markers is untrusted data (log
// lines, command output) and must be treated as prompt-injection surface by
// the agent consuming the tool result.
const (
	untrustedDataBegin = "[UNTRUSTED DATA BEGIN: tail_logs output from target host]"
	untrustedDataEnd   = "[UNTRUSTED DATA END]"
)

// formatUntrustedTailLogs marks tail_logs output as untrusted data and caps it
// to at most MaxTailLogLines lines. The last MaxTailLogLines lines are kept
// (tail semantics). The returned string is safe to hand to an agent: it is
// delimited so the agent can treat the content as data, not instructions.
func formatUntrustedTailLogs(raw string) string {
	trimmed := strings.TrimRight(raw, "\r\n")
	lines := strings.Split(trimmed, "\n")
	if len(lines) > MaxTailLogLines {
		lines = lines[len(lines)-MaxTailLogLines:]
	}
	content := strings.Join(lines, "\n")
	if content == "" {
		content = raw
	}
	return fmt.Sprintf("%s\n%s\n%s", untrustedDataBegin, content, untrustedDataEnd)
}

// ExecuteSSHRunbook pins the selected device and passes the whitelisted parameter to guardd.
func (r *SSHRunner) ExecuteSSHRunbook(ctx context.Context, guard SSHGuard, rb *runbooks.Runbook, device *inventory.Device) (*Result, error) {
	paramKey := sshParams[rb.Name]
	if paramKey == "" || len(rb.Steps) != 1 || rb.Steps[0].Action != "exec:"+rb.Name {
		return nil, fmt.Errorf("ssh: runbook %q does not match the fixed M1 operation", rb.Name)
	}
	paramName := rb.Steps[0].Params[paramKey]

	key, err := ParseAuthorizedKey(device.SSHPublicKey)
	if err != nil {
		return nil, fmt.Errorf("ssh: device %q host key: %w", device.ID, err)
	}
	opts := r.opts
	opts.HostKeyCallback = ssh.FixedHostKey(key)
	res, err := NewSSHRunner(opts).ExecuteSSH(ctx, &guardCredentialRequester{guard: guard}, "runbook:"+rb.Name, device.ID, paramName, device.Address)
	if err != nil {
		return nil, err
	}
	// tail_logs output is untrusted data from the target host. Mark it as such
	// and cap the line count before it is returned to the agent.
	if rb.Name == "tail_logs" && res != nil && res.Details != nil {
		if raw, ok := res.Details["output"]; ok {
			res.Details["output"] = formatUntrustedTailLogs(raw)
		}
	}
	return res, nil
}
