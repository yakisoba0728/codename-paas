//go:build integration

package providers_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type materialIntake func(context.Context, ports.ApprovedStepRef, ports.SealedProviderMaterial) (ports.SecretVersionRef, error)

func (f materialIntake) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, payload ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	return f(ctx, step, payload)
}

func approval(purpose ports.SecretPurpose) ports.ApprovedProviderMaterial {
	scope := model.ScopeRef{InstallationID: installation, OrganizationID: ports.ID{5}}
	key := ports.StepKey{OrganizationID: scope.OrganizationID, OperationID: ports.OperationID{6},
		HolderID: ports.ID{7}, Step: 1, TrustGeneration: 1}
	return ports.ApprovedProviderMaterial{
		Target: ports.ID{8}, Previous: ports.ID{9}, Scope: scope, Account: account,
		Step: ports.ApprovedStepRef{Key: key, Fence: ports.LeaseFence{
			Key: key, Token: 1, Attempt: 1, WorkDigest: ports.Digest{1},
		}},
		Version: ports.SecretVersionRef{SecretID: ports.ID{10}, VersionID: ports.ID{11}, Purpose: purpose},
	}
}

func keysFor(t *testing.T, purpose ports.SecretPurpose) (*secrets.StorageKeyring, *age.HybridIdentity) {
	t.Helper()
	identity, err := age.GenerateHybridIdentity()
	requireOK(t, err)
	recipient := identity.Recipient().String()
	path := filepath.Join(t.TempDir(), "secret-recipients.json")
	data, err := json.Marshal(map[ports.SecretPurpose]string{purpose: recipient, "registry-pull": recipient})
	requireOK(t, err)
	requireOK(t, os.WriteFile(path, data, 0o400))
	t.Setenv("CODENAME_SECRET_RECIPIENTS_FILE", path)
	keys, err := bootstrap.LoadAPIRecipients()
	requireOK(t, err)
	ring := keys.ForProviderIssuance()
	if ring == nil {
		t.Fatal("shared recipient file cannot configure issuer intake")
	}
	unrelated := ports.SealedProviderMaterial{
		Version: ports.SecretVersionRef{Purpose: "registry-pull"},
		Sealed:  ports.SealedValue{KeyID: sha256.Sum256([]byte(recipient)), Ciphertext: make([]byte, 40)},
	}
	if ring.CheckIssuedKey(unrelated) {
		t.Fatal("provider path accepted the registry recipient in the shared file")
	}
	requireOK(t, os.Chmod(path, 0o600))
	if _, err := bootstrap.LoadAPIRecipients(); err == nil {
		t.Fatal("provider recipient file accepted a writable mode")
	}
	return ring, identity
}

// Decode the wire independently so dropping a scope or version from the
// authenticated header fails even when sealing and its product reader agree.
func checkOpened(t *testing.T, identity *age.HybridIdentity, approved ports.ApprovedProviderMaterial,
	payload ports.SealedProviderMaterial, want []byte,
) {
	t.Helper()
	if payload.Version != approved.Version {
		t.Fatal("intake got a different approved version")
	}
	reader, err := age.Decrypt(bytes.NewReader(payload.Sealed.Ciphertext), identity)
	requireOK(t, err)
	body, err := io.ReadAll(reader)
	requireOK(t, err)
	defer clear(body)
	n, prefix := binary.Uvarint(body)
	header := []byte("codename/secret-version/v1")
	for _, id := range []ports.ID{approved.Scope.InstallationID, approved.Scope.OrganizationID,
		approved.Scope.ProjectID, approved.Scope.EnvironmentID} {
		header = append(header, id[:]...)
	}
	header = binary.AppendUvarint(header, uint64(len(approved.Version.Purpose)))
	header = append(header, approved.Version.Purpose...)
	header = append(header, approved.Version.SecretID[:]...)
	header = append(header, approved.Version.VersionID[:]...)
	header = hex.AppendEncode(header, payload.Sealed.KeyID[:])
	if prefix <= 0 || n != uint64(len(header)) || !bytes.Equal(body[prefix:], append(header, want...)) {
		t.Fatal("ciphertext failed approved context or issued value verification")
	}
}

func connectorBinding() cloudflare.TunnelBinding {
	return cloudflare.TunnelBinding{Ref: cfTunnel, Group: group, Owner: ports.OwnerProof{InstallationID: installation, Marker: "fixture"}}
}

func cloudflareTunnel(t *testing.T) []exchange {
	t.Helper()
	return append(cfPolicy(t, "com.cloudflare.api.account."+cfAccount, "Cloudflare Tunnel Write"),
		cfReply(t, tunnelPath+"/"+cfTunnel, map[string]string{
			"id": cfTunnel, "account_tag": cfAccount, "config_src": "cloudflare",
			"name": "codename-" + installation.String() + "-" + ports.ID(group).String(),
		}))
}

func connectorToken(t *testing.T, tunnel string, value []byte) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"a": cfAccount, "t": tunnel, "s": value})
	requireOK(t, err)
	return base64.StdEncoding.EncodeToString(body)
}

const (
	oldTunnelSecret = "old-tunnel-secret-CANARY-1234567"
	newTunnelSecret = "new-tunnel-secret-CANARY-1234567"
)

func TestCloudflareRotationLostResponseAndIntakeReplay(t *testing.T) {
	approved := approval("connector")
	ring, identity := keysFor(t, approved.Version.Purpose)
	state := &rotationFixture{current: "initial remotely configured secret"}
	first := append(cloudflareTunnel(t), state.patch(t, true), state.token(t))
	second := append(cloudflareTunnel(t), state.patch(t, false), state.token(t))
	client := newCloudflare(t, replay(t, cfHost, append(first, second...)...))

	var accepted int
	effect := bootstrap.IssuedMaterial{Keys: ring,
		Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
			return approved, nil
		},
		Intake: materialIntake(func(_ context.Context, step ports.ApprovedStepRef, payload ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
			if step != approved.Step || !ring.CheckIssuedKey(payload) {
				t.Fatal("intake step or sealing recipient changed")
			}
			token := state.tokenValue(t, cfTunnel)
			checkOpened(t, identity, approved, payload, []byte(token))
			assertNoCanaries(t, []string{cfCredential, oldTunnelSecret, newTunnelSecret, token}, payload)
			if step.Fence.Attempt == 1 {
				return ports.SecretVersionRef{}, cpipc.UnconfirmedAcceptance{}
			}
			accepted++
			approved.Recorded = true
			return approved.Version, nil
		}),
	}
	rotate := func(raw string) error {
		return effect.RotateConnector(client, approved.Target, connectorBinding(), secret(t, raw))(t.Context(), approved.Step)
	}
	err := rotate(oldTunnelSecret)
	var retry interface{ RetryAfter() time.Duration }
	if !errors.As(err, &retry) || retry.RetryAfter() <= 0 || accepted != 0 {
		t.Fatal("lost pre-commit intake was reported as confirmed")
	}
	lostToken := state.tokenValue(t, cfTunnel)
	approved.Step.Fence.Attempt++
	approved.Step.Fence.Token++
	requireOK(t, rotate(oldTunnelSecret))
	if accepted != 1 || state.tokenValue(t, cfTunnel) == lostToken {
		t.Fatal("rotation failed to overwrite lost connector material in the same approved version")
	}
	approved.Step.Fence.Attempt++
	approved.Step.Fence.Token++
	requireOK(t, rotate(newTunnelSecret))
	if accepted != 1 {
		t.Fatal("an already committed version was accepted a second time")
	}
}

type rotationFixture struct {
	mu      sync.Mutex
	current string
}

func (f *rotationFixture) patch(t *testing.T, drop bool) exchange {
	t.Helper()
	return exchange{http.MethodPatch, tunnelPath + "/" + cfTunnel, func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, cfCredential)
		var req struct {
			Secret []byte `json:"tunnel_secret"`
		}
		decodeErr := json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		replacement := string(req.Secret)
		if decodeErr != nil || len(req.Secret) != 32 || replacement == f.current || (drop && replacement != oldTunnelSecret) {
			t.Error("rotation PATCH lacks a fresh replacement secret")
		}
		f.current = replacement
		f.mu.Unlock()
		if drop {
			loseResponse(t, w)
			return
		}
		reply(t, w, http.StatusOK, map[string]bool{"success": true})
	}}
}

func (f *rotationFixture) tokenValue(t *testing.T, tunnel string) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	return connectorToken(t, tunnel, []byte(f.current))
}

func (f *rotationFixture) token(t *testing.T) exchange {
	t.Helper()
	return exchange{http.MethodGet, tunnelPath + "/" + cfTunnel + "/token", func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, cfCredential)
		reply(t, w, http.StatusOK, map[string]any{"success": true, "result": f.tokenValue(t, cfTunnel)})
	}}
}

func TestProviderApprovalAndConnectorClaims(t *testing.T) {
	approved := approval("connector")
	foreignToken := connectorToken(t, "12345678-1234-4234-8234-123456789abd", []byte(newTunnelSecret))
	steps := append(cloudflareTunnel(t), cfReply(t, tunnelPath+"/"+cfTunnel+"/token", foreignToken))
	client := newCloudflare(t, replay(t, cfHost, steps...))
	tunnel, err := client.Tunnel(connectorBinding(), cloudflare.Rotation{})
	requireOK(t, err)
	ring, _ := keysFor(t, approved.Version.Purpose)
	effect := bootstrap.IssuedMaterial{Keys: ring,
		Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
			return approved, nil
		},
		Intake: materialIntake(func(context.Context, ports.ApprovedStepRef, ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
			t.Error("invalid material passed to intake")
			return ports.SecretVersionRef{}, errcode.SECRET001
		}),
	}.Connector(tunnel, approved.Target, cfTunnel)
	wrong := approved.Step
	wrong.Fence.Token++
	if !errors.Is(effect(t.Context(), wrong), errcode.SECRET001) {
		t.Fatal("stale fence was not rejected")
	}
	approved.Account[0]++
	if !errors.Is(effect(t.Context(), approved.Step), errcode.SECRET001) {
		t.Fatal("connector from another account was authorized")
	}
	approved.Account = account
	if !errors.Is(effect(t.Context(), approved.Step), errcode.SECRET001) {
		t.Fatal("connector token for a different tunnel was accepted")
	}
}

type attemptProbe struct {
	begun     bool
	uncertain bool
}

func (a *attemptProbe) Begin(context.Context) error {
	a.begun = true
	return nil
}

func (a *attemptProbe) Failed(_ context.Context, uncertain bool) error {
	a.uncertain = uncertain
	return nil
}

func TestTailscaleCommittedIntakeReplaysWithoutMinting(t *testing.T) {
	approved := approval("tailnet-join")
	approved.ExpiresAt = time.Now().Add(20 * time.Minute)
	attempt := &attemptProbe{}
	approved.TailnetAttempt = attempt
	ring, identity := keysFor(t, approved.Version.Purpose)
	client := newTailscale(t, replay(t, tsHost, oauth(t), listKeys(t), issueKey(t, false, nil)))
	var commits int
	newWorker := func() bootstrap.IssuedMaterial {
		return bootstrap.IssuedMaterial{Keys: ring,
			Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
				return approved, nil
			},
			Intake: materialIntake(func(_ context.Context, step ports.ApprovedStepRef, payload ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
				if !attempt.begun || step != approved.Step || !ring.CheckIssuedKey(payload) {
					t.Fatal("join intake did not receive the approved step and recipient")
				}
				checkOpened(t, identity, approved, payload, []byte(joinKey))
				assertNoCanaries(t, []string{oauthSecret, accessToken, joinKey}, payload)
				commits++
				approved.Recorded = true
				return ports.SecretVersionRef{}, cpipc.UnconfirmedAcceptance{}
			}),
		}
	}
	err := newWorker().Tailnet(client, approved.Target, tags)(t.Context(), approved.Step)
	if !errors.Is(err, cpipc.UnconfirmedAcceptance{}) || !attempt.uncertain {
		t.Fatal("lost commit response did not stay unconfirmed")
	}
	approved.Step.Fence.Attempt++
	approved.Step.Fence.Token++
	requireOK(t, newWorker().Tailnet(client, approved.Target, tags)(t.Context(), approved.Step))
	if commits != 1 {
		t.Fatal("retry minted another key after the version was already committed")
	}
}
