package executors

import (
	"context"
	"fmt"
	"maps"

	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
	"github.com/wxm0394/Farwarden/internal/inventory"
	"github.com/wxm0394/Farwarden/internal/runbooks"
	"golang.org/x/crypto/ssh"
)

// SSHGuard is the guardd credential RPC used by both entry points.
type SSHGuard interface {
	IssueCredential(context.Context, *guardv2.IssueCredentialRequest) (*guardv2.IssueCredentialResponse, error)
}
type guardCredentialRequester struct{ guard SSHGuard }

func (r *guardCredentialRequester) IssueCredential(
	ctx context.Context,
	actionName, deviceID string,
	sshPublicKey []byte,
	ttlSeconds uint32,
) (*SSHCredential, error) {
	resp, err := r.guard.IssueCredential(ctx, &guardv2.IssueCredentialRequest{
		ActionName:   actionName,
		DeviceId:     deviceID,
		TtlSeconds:   ttlSeconds,
		SshPublicKey: sshPublicKey,
	})
	if err != nil {
		return nil, err
	}
	return &SSHCredential{
		SignedCert:   resp.GetSignedSshCert(),
		ForceCommand: resp.GetForceCommand(),
	}, nil
}

var sshParams = map[string]map[string]string{
	"disk_usage":     {"path": "/var"},
	"service_status": {"service": "nginx"},
	"tail_logs":      {"path": "/var/log/nginx/access.log", "lines": "50"},
}

// SSHRunbook reports whether the runbook has a fixed M1 operation.
func SSHRunbook(name string) bool { return sshParams[name] != nil }

// ExecuteSSHRunbook pins the selected device and rejects changes to the fixed operation.
func (r *SSHRunner) ExecuteSSHRunbook(ctx context.Context, guard SSHGuard, rb *runbooks.Runbook, device *inventory.Device) (*Result, error) {
	expected := sshParams[rb.Name]
	if expected == nil || len(rb.Steps) != 1 || rb.Steps[0].Action != "exec:"+rb.Name || !maps.Equal(rb.Steps[0].Params, expected) {
		return nil, fmt.Errorf("ssh: runbook %q does not match the fixed M1 operation", rb.Name)
	}
	key, err := ParseAuthorizedKey(device.SSHPublicKey)
	if err != nil {
		return nil, fmt.Errorf("ssh: device %q host key: %w", device.ID, err)
	}
	opts := r.opts
	opts.HostKeyCallback = ssh.FixedHostKey(key)
	return NewSSHRunner(opts).ExecuteSSH(ctx, &guardCredentialRequester{guard: guard}, "runbook:"+rb.Name, device.ID, device.Address)
}
