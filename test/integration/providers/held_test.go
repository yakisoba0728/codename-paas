//go:build integration

package providers_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
)

type effectLease struct {
	fence  ports.LeaseFence
	result runtime.Outcome
}

func (l *effectLease) Acquire(context.Context, ports.StepKey) (ports.LeaseFence, error) {
	return l.fence, nil
}

func (*effectLease) Renew(context.Context, ports.LeaseFence) (ports.LeaseFence, error) {
	return ports.LeaseFence{}, errcode.WORK001
}

func (l *effectLease) Complete(_ context.Context, _ ports.LeaseFence, receipt ports.StepReceipt) error {
	l.result = receipt.Result.Outcome
	return nil
}

func TestUnconfirmedTunnelCreationRequiresOperator(t *testing.T) {
	binding := connectorBinding()
	binding.Ref = ""
	steps := append(cfPolicy(t, "com.cloudflare.api.account."+cfAccount, "Cloudflare Tunnel Write"),
		cfReply(t, tunnelPath+"?is_deleted=false&name=codename-"+installation.String()+"-"+ports.ID(group).String(), []any{}),
		exchange{http.MethodPost, tunnelPath, func(w http.ResponseWriter, r *http.Request) {
			checkBearer(t, r, cfCredential)
			loseResponse(t, w)
		}})
	client := newCloudflare(t, replay(t, cfHost, steps...))
	tunnel, err := client.Tunnel(binding, cloudflare.Rotation{})
	requireOK(t, err)
	fence := approval("connector").Step.Fence
	fence.ExpiresAt = time.Now().Add(time.Minute)
	lease := &effectLease{fence: fence}
	dispatch := providers.Dispatch{Holder: fence.Key.HolderID, Leases: lease,
		Resolve: func(context.Context, ports.DispatchNotice) (providers.Effect, error) {
			return func(ctx context.Context, _ ports.ApprovedStepRef) error {
				_, err := tunnel.EnsureBound(ctx, group, ports.OwnedTunnelIntent{Account: account, Owner: binding.Owner})
				return err
			}, nil
		},
	}
	requireOK(t, dispatch.Handle(testkit.ProviderContext(t), ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: fence.Key.OrganizationID},
		OperationID: fence.Key.OperationID, Step: fence.Key.Step, TrustGeneration: fence.Key.TrustGeneration,
	}))
	if lease.result != runtime.OutcomeUnknown {
		t.Fatal("unconfirmed creation was not handed off for operator review")
	}
}

type auditSink struct{ records []ports.DeniedAudit }

func (*auditSink) AppendInTx(context.Context, ports.TenantTx, ports.AuditRecord) error {
	return errcode.REQ006
}

func (sink *auditSink) AppendDenied(_ context.Context, record ports.DeniedAudit) error {
	sink.records = append(sink.records, record)
	return nil
}

func TestProviderDenialCanaries(t *testing.T) {
	denied := exchange{http.MethodGet, zonePath, func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, cfCredential)
		reply(t, w, http.StatusForbidden, map[string]any{"success": false, "errors": []string{cfCredential}})
	}}
	client := newCloudflare(t, replay(t, cfHost, denied))
	_, err := client.DNS().CheckAccess(testkit.ProviderContext(t), account, zone)
	if !errors.Is(err, errcode.PROVIDER001) {
		t.Fatal("provider denial lost its safe error kind")
	}
	request := ports.RequestID{1}
	problem, problemErr := errcode.ToProblem(err, "10000000-0000-4000-8000-000000000001")
	requireOK(t, problemErr)
	sink := &auditSink{}
	service := audit.New(sink, func(action model.Action) bool { return action == "verifyProvider" })
	requireOK(t, service.AppendDenied(testkit.ProviderContext(t), ports.DeniedAudit{
		AuditRecord: ports.AuditRecord{RequestID: request, Action: "verifyProvider", Code: string(errcode.Of(err))},
	}))
	raw := ports.DeniedAudit{AuditRecord: ports.AuditRecord{RequestID: request, Action: "verifyProvider", Code: cfCredential}}
	if !errors.Is(service.AppendDenied(testkit.ProviderContext(t), raw), errcode.REQ006) {
		t.Fatal("provider text was accepted as an audit decision")
	}
	if len(sink.records) != 1 {
		t.Fatal("expected one sanitized denial record")
	}
	assertNoCanaries(t, []string{cfCredential}, err, problem, sink.records)
}
