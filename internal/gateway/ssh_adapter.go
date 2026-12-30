package gateway

import (
	"context"

	guardv2 "github.com/wxm0394/Farwarden/gen/go/farwarden/guard/v2"
	"github.com/wxm0394/Farwarden/internal/executors"
)

// guardCredentialRequester adapts the Gateway's GuardClient to the
// executors.CredentialRequester interface. It calls guardd's IssueCredential
// RPC with the ephemeral SSH public key and returns the signed certificate
// and force-command.
type guardCredentialRequester struct {
	gateway *Gateway
}

// newCredentialRequester returns a CredentialRequester backed by the
// gateway's guard client.
func (g *Gateway) newCredentialRequester() executors.CredentialRequester {
	return &guardCredentialRequester{gateway: g}
}

// IssueCredential implements executors.CredentialRequester.
func (r *guardCredentialRequester) IssueCredential(
	ctx context.Context,
	actionName, deviceID string,
	sshPublicKey []byte,
	ttlSeconds uint32,
) (*executors.SSHCredential, error) {
	resp, err := r.gateway.guard.IssueCredential(ctx, &guardv2.IssueCredentialRequest{
		ActionName:   actionName,
		DeviceId:     deviceID,
		TtlSeconds:   ttlSeconds,
		SshPublicKey: sshPublicKey,
	})
	if err != nil {
		return nil, err
	}
	return &executors.SSHCredential{
		SignedCert:   resp.GetSignedSshCert(),
		ForceCommand: resp.GetForceCommand(),
	}, nil
}
