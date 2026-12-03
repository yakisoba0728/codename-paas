package bootstrap

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestConfiguredDockerSessionBindsSignedRetirement(t *testing.T) {
	public, signingKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	config := sessionConfig{
		InstallationID: work.ID{1}, OrganizationID: work.ID{2}, AgentID: work.ID{3}, TargetID: work.ID{4},
		SigningKeyID: "cp", SigningPublicKey: hex.EncodeToString(public),
	}
	session := config.session(nil, nil, nil, signingKey)
	retirement := workcodec.DockerRetirementInput{
		Application: work.ID{5}, Service: work.ID{6}, Revision: work.ID{7},
		RestartOrdinal: 2, DrainTimeout: 5 * time.Second,
	}
	for _, test := range []struct {
		name      string
		resource  work.ID
		badSigner bool
	}{
		{name: "approved retirement", resource: retirement.Service},
		{name: "different service", resource: work.ID{8}},
		{name: "untrusted signature", resource: retirement.Service, badSigner: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := signedRetirementEnvelope(t, config, signingKey, retirement, test.resource, test.badSigner)
			bound, err := session.Executor.(executor.Executor).Bind(t.Context(), message)
			if test.badSigner || test.resource != retirement.Service {
				if !errors.Is(err, workcodec.ErrWorkDenied) {
					t.Fatalf("unexpected authorization result: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			action := bound.Action().(runtime.DockerAction)
			placement := action.Placement()
			if action.Kind() != work.ActionRetireRevision || placement.RevisionID != retirement.Revision ||
				placement.RestartOrdinal != retirement.RestartOrdinal || placement.Docker.DrainTimeout != retirement.DrainTimeout {
				t.Fatalf("incorrect retirement: %+v", placement)
			}
		})
	}
}

func signedRetirementEnvelope(t *testing.T, config sessionConfig, signingKey ed25519.PrivateKey,
	retirement workcodec.DockerRetirementInput, resource work.ID, invalidSignature bool) *workcodec.SignedEnvelope {
	t.Helper()
	input, _, err := workcodec.PrepareDockerRetirement(retirement)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	envelope, err := workcodec.PrepareSignerEnvelope(workcodec.SignerEnvelope{
		InstallationID: config.InstallationID, OrganizationID: config.OrganizationID,
		ProjectID: work.ID{9}, EnvironmentID: work.ID{10}, ResourceID: resource,
		Role: work.RoleWorkload, Scope: work.ScopeEnvironment, IssuedAt: now, Input: input,
		WorkAuthorization: workcodec.WorkAuthorization{
			WorkAttempt: workcodec.WorkAttempt{
				OperationID: work.ID{11}, AgentID: config.AgentID, TargetID: config.TargetID,
				Step: 3, Sequence: 1, Attempt: 1, TrustGeneration: 1, EnrollmentGeneration: 1,
				ResourceGeneration: 2, ResourceFence: 3, LeaseFence: 1,
			},
			KeyID: config.SigningKeyID, PolicyGeneration: 1, InputDigest: input.Digest, ExpiresAt: now.Add(time.Minute),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce := [32]byte{1}
	body, err := envelope.SigningInput(nonce)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(signingKey, body)
	if invalidSignature {
		signature[0] ^= 1
	}
	raw, err := envelope.EncodeSigned(nonce, signature)
	if err != nil {
		t.Fatal(err)
	}
	message := new(workcodec.SignedEnvelope)
	if err := workcodec.Decode(raw, message); err != nil {
		t.Fatal(err)
	}
	return message
}
