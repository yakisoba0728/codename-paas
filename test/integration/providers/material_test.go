//go:build integration

package providers_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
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
	ring, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{purpose: recipient})
	requireOK(t, err)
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
	approved.AttemptStartedAt = time.Now()
	approved.ExpiresAt = approved.AttemptStartedAt.Add(20 * time.Minute)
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
	rotate := func() error {
		return effect.RotateConnector(client, approved.Target, connectorBinding())(testkit.ProviderContext(t), approved.Step)
	}
	err := rotate()
	var retry interface{ RetryAfter() time.Duration }
	if !errors.As(err, &retry) || retry.RetryAfter() <= 0 || accepted != 0 {
		t.Fatal("lost pre-commit intake was reported as confirmed")
	}
	lostToken := state.tokenValue(t, cfTunnel)
	approved.Step.Fence.Attempt++
	approved.Step.Fence.Token++
	requireOK(t, rotate())
	if accepted != 1 || state.tokenValue(t, cfTunnel) == lostToken {
		t.Fatal("rotation failed to overwrite lost connector material in the same approved version")
	}
	approved.Step.Fence.Attempt++
	approved.Step.Fence.Token++
	requireOK(t, rotate())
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
		if decodeErr != nil || len(req.Secret) != 32 || replacement == f.current {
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
	if !errors.Is(effect(testkit.ProviderContext(t), wrong), errcode.SECRET001) {
		t.Fatal("stale fence was not rejected")
	}
	approved.Account[0]++
	if !errors.Is(effect(testkit.ProviderContext(t), approved.Step), errcode.SECRET001) {
		t.Fatal("connector from another account was authorized")
	}
	approved.Account = account
	if !errors.Is(effect(testkit.ProviderContext(t), approved.Step), errcode.SECRET001) {
		t.Fatal("connector token for a different tunnel was accepted")
	}
}

func TestTailscaleCommittedIntakeReplaysWithoutMinting(t *testing.T) {
	approved := approval("tailnet-join")
	approved.ExpiresAt = time.Now().Add(20 * time.Minute)
	approved.AttemptStartedAt = time.Now()
	ring, identity := keysFor(t, approved.Version.Purpose)
	client := newTailscale(t, replay(t, tsHost, oauth(t), listKeys(t), issueKey(t, false, nil)))
	var commits int
	newWorker := func() bootstrap.IssuedMaterial {
		return bootstrap.IssuedMaterial{Keys: ring,
			Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
				return approved, nil
			},
			Intake: materialIntake(func(_ context.Context, step ports.ApprovedStepRef, payload ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
				if step != approved.Step || !ring.CheckIssuedKey(payload) {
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
	err := newWorker().Tailnet(client, approved.Target, tags)(testkit.ProviderContext(t), approved.Step)
	if !errors.As(err, new(ports.ProviderMaterialRetry)) {
		t.Fatal("lost commit response did not stay unconfirmed")
	}
	approved.Step.Fence.Attempt++
	approved.Step.Fence.Token++
	requireOK(t, newWorker().Tailnet(client, approved.Target, tags)(testkit.ProviderContext(t), approved.Step))
	if commits != 1 {
		t.Fatal("retry minted another key after the version was already committed")
	}
}

func TestTailscaleUncertainMintSchedulesAutomaticHold(t *testing.T) {
	for _, reusable := range []bool{false, true} {
		t.Run(strconv.FormatBool(reusable), func(t *testing.T) {
			approved := approval("tailnet-join")
			approved.AttemptStartedAt = time.Now()
			approved.Step.Fence.ExpiresAt = time.Now().Add(time.Minute)
			mint := issueKey(t, reusable, func(w http.ResponseWriter) { loseResponse(t, w) })
			steps := []exchange{oauth(t), listKeys(t), mint}
			if reusable {
				steps[2] = issueKey(t, true, nil)
				steps = append(steps, exchange{http.MethodDelete, keysPath + "/" + joinKeyID, func(w http.ResponseWriter, _ *http.Request) {
					reply(t, w, http.StatusForbidden, nil)
				}})
			}
			client := newTailscale(t, replay(t, tsHost, steps...))
			ring, _ := keysFor(t, approved.Version.Purpose)
			material := bootstrap.IssuedMaterial{Keys: ring, Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
				return approved, nil
			}, Intake: materialIntake(func(context.Context, ports.ApprovedStepRef, ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
				t.Error("uncertain key reached intake")
				return ports.SecretVersionRef{}, errcode.SECRET001
			})}
			approved.ExpiresAt = approved.AttemptStartedAt.Add(20 * time.Minute)
			lease := &effectLease{fence: approved.Step.Fence}
			var held time.Time
			dispatch := providers.Dispatch{Holder: approved.Step.Key.HolderID, Leases: lease,
				Resolve: func(context.Context, ports.DispatchNotice) (providers.Effect, error) {
					effect := material.Tailnet(client, approved.Target, tags)
					return func(ctx context.Context, step ports.ApprovedStepRef) error {
						err := effect(ctx, step)
						var unknown interface{ OutcomeUnknown() bool }
						if errors.As(err, &unknown) && unknown.OutcomeUnknown() {
							t.Error("automatic hold retained the manual-hold cause")
						}
						return err
					}, nil
				},
				HoldRetry: func(_ context.Context, _ ports.LeaseFence, retry ports.ProviderMaterialRetry) error {
					held = retry.At
					return nil
				}}
			err := dispatch.Handle(testkit.ProviderContext(t), ports.DispatchNotice{})
			if !errors.As(err, new(ports.ProviderMaterialRetry)) || !held.Equal(approved.AttemptStartedAt.Add(11*time.Minute)) || lease.result != 0 {
				t.Fatalf("uncertain mint did not schedule the automatic hold: %v", err)
			}
		})
	}
}

func TestTailscaleKeyExpiryRespectsApproval(t *testing.T) {
	approved := approval("tailnet-join")
	approved.ExpiresAt = time.Now().Add(time.Minute)
	ring, _ := keysFor(t, approved.Version.Purpose)
	mint := issueKey(t, false, nil)
	original := mint.respond
	mint.respond = func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		var req joinRequest
		if json.Unmarshal(body, &req) != nil || req.ExpirySeconds > 60 {
			t.Error("key lifetime exceeds the approval")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		original(w, r)
	}
	client := newTailscale(t, replay(t, tsHost, oauth(t), listKeys(t), mint))
	material := bootstrap.IssuedMaterial{Keys: ring,
		Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
			return approved, nil
		},
		Intake: materialIntake(func(context.Context, ports.ApprovedStepRef, ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
			return approved.Version, nil
		}),
	}
	requireOK(t, material.Tailnet(client, approved.Target, tags)(testkit.ProviderContext(t), approved.Step))
}

func TestCloudflareRotationRetriesUnverifiableToken(t *testing.T) {
	approved := approval("connector")
	approved.AttemptStartedAt = time.Now()
	approved.ExpiresAt = approved.AttemptStartedAt.Add(20 * time.Minute)
	ring, _ := keysFor(t, approved.Version.Purpose)
	state := &rotationFixture{current: "initial remotely configured secret"}
	wrong := cfReply(t, tunnelPath+"/"+cfTunnel+"/token", connectorToken(t, cfTunnel, []byte(newTunnelSecret)))
	steps := append(cloudflareTunnel(t), state.patch(t, false), wrong)
	client := newCloudflare(t, replay(t, cfHost, steps...))
	material := bootstrap.IssuedMaterial{Keys: ring,
		Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
			return approved, nil
		},
		Intake: materialIntake(func(context.Context, ports.ApprovedStepRef, ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
			t.Error("unverifiable token reached intake")
			return ports.SecretVersionRef{}, errcode.SECRET001
		}),
	}
	err := material.RotateConnector(client, approved.Target, connectorBinding())(testkit.ProviderContext(t), approved.Step)
	if !errors.As(err, new(ports.ProviderMaterialRetry)) {
		t.Fatalf("unverifiable token was not scheduled for overwrite: %v", err)
	}
}

func TestCloudflareRotationStopsAtRetryLimit(t *testing.T) {
	approved := approval("connector")
	approved.Step.Fence.Attempt = 6
	approved.AttemptStartedAt = time.Now()
	approved.ExpiresAt = approved.AttemptStartedAt.Add(20 * time.Minute)
	ring, _ := keysFor(t, approved.Version.Purpose)
	client := newCloudflare(t, replay(t, cfHost))
	material := bootstrap.IssuedMaterial{Keys: ring,
		Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
			return approved, nil
		},
		Intake: materialIntake(func(context.Context, ports.ApprovedStepRef, ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
			t.Error("exhausted rotation reached intake")
			return ports.SecretVersionRef{}, errcode.SECRET001
		}),
	}
	rotate := material.RotateConnector(client, approved.Target, connectorBinding())
	var unknown interface{ OutcomeUnknown() bool }
	if err := rotate(testkit.ProviderContext(t), approved.Step); !errors.As(err, &unknown) || !unknown.OutcomeUnknown() {
		t.Fatalf("exhausted rotation was not held for operator review: %v", err)
	}
	approved.Recorded = true
	requireOK(t, rotate(testkit.ProviderContext(t), approved.Step))
}

func TestCloudflareRotationDoesNotPatchAfterApprovalIsBlocked(t *testing.T) {
	approved := approval("connector")
	approved.CheckSend = func(context.Context) (time.Time, error) {
		return time.Time{}, ports.ProviderSendBlocked{}
	}
	ring, _ := keysFor(t, approved.Version.Purpose)
	client := newCloudflare(t, replay(t, cfHost, cloudflareTunnel(t)...))
	material := bootstrap.IssuedMaterial{Keys: ring,
		Approval: func(context.Context, ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
			return approved, nil
		},
		Intake: materialIntake(func(context.Context, ports.ApprovedStepRef, ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
			t.Error("blocked rotation reached intake")
			return ports.SecretVersionRef{}, errcode.SECRET001
		}),
	}
	err := material.RotateConnector(client, approved.Target, connectorBinding())(testkit.ProviderContext(t), approved.Step)
	if !errors.Is(err, ports.ProviderSendBlocked{}) {
		t.Fatalf("blocked rotation did not report an unsent attempt: %v", err)
	}
}

func TestConnectorRetryBackoff(t *testing.T) {
	for i, want := range []time.Duration{30, 60, 120, 240} {
		if delay := ports.ConnectorRetryDelay(uint32(i + 1)); delay != want*time.Second {
			t.Fatalf("connector retry %d waits %s, want %s", i+1, delay, want*time.Second)
		}
	}
}
