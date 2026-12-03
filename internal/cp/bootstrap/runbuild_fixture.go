//go:build integration

package bootstrap

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// RunBuildFixture wires the production SQL, work signer and receipt processor
// to fixture credentials and a scoped GitHub transport.
type RunBuildFixture struct {
	SignerStore, WorkerStore *postgres.Store
	Keys                     *secrets.StorageKeyring
	Key                      signer.SigningKey
	KeyID                    string
	NodeCA                   []byte
	Gateway                  GatewayConfig
	Worker                   work.ID
	GitHub                   *github.Client
	JWT                      func() secretvalue.Value
}

type fixtureSessionCall func(context.Context, cpipc.SessionVerb, cpipc.AgentRequest) ([]byte, error)

func (c fixtureSessionCall) Call(ctx context.Context, verb cpipc.SessionVerb, request cpipc.AgentRequest) ([]byte, error) {
	return c(ctx, verb, request)
}

func (f RunBuildFixture) Start(ctx context.Context) (*Gateway, error) {
	authority := agentAuthority{store: f.SignerStore, installation: f.Gateway.Installation, key: f.Key, keyID: f.KeyID, nodeCA: f.NodeCA}
	sessions := gatewaySessions{client: fixtureSessionCall(authority.handle), installation: f.Gateway.Installation}
	return StartGateway(ctx, f.Gateway, GatewayDependencies{Authority: sessions, Relay: sessions, Quarantine: authority})
}

func (f RunBuildFixture) Build(ctx context.Context, job ports.SupplyJob) (work.ID, error) {
	evidence := workEvidenceStore{store: f.SignerStore, installation: f.Gateway.Installation, keyID: f.KeyID}
	signer, err := newApprovedSigner(evidence, f.Key)
	if err != nil {
		return work.ID{}, err
	}
	i := buildIssuer{store: f.WorkerStore, signer: signer, holder: f.Worker,
		keys: func() *secrets.StorageKeyring { return f.Keys }, github: f.GitHub,
		appJWT: func(context.Context, ports.SupplyJob) (secretvalue.Value, error) { return f.JWT(), nil }}
	var result work.ID
	err = f.WorkerStore.WithBuildPoolSlot(ctx, job, func() error {
		var err error
		result, err = i.build(ctx, job)
		return err
	})
	return result, err
}

func (f RunBuildFixture) ProcessReceipts(ctx context.Context, org work.ID) error {
	actor, err := model.NewSubject(model.SubjectID(f.Worker), model.SubjectSystem)
	if err != nil {
		return err
	}
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{InstallationID: f.Gateway.Installation, OrganizationID: org})
	if err != nil {
		return err
	}
	p := operations.ReceiptProcessor{Inbox: f.WorkerStore, VerifyInTx: verifyNodeReceipt}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		handled, err := p.Process(ctx, scope)
		if err != nil {
			return err
		}
		if !handled {
			select {
			case <-ctx.Done():
			case <-tick.C:
			}
		}
	}
	return ctx.Err()
}

func BuilderGatewayActions() map[work.ActionKind]agentwire.ActionRequirement {
	actions := agentwire.DockerActions()
	actions[work.ActionRunBuild] = agentwire.ActionRequirement{Version: "0.1.0"}
	actions[work.ActionDeliverSecret] = agentwire.ActionRequirement{Version: "0.1.0"}
	return actions
}
