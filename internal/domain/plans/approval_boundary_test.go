package plans

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestBatchApprovalRejectsSensitiveAndIrreversiblePlans(t *testing.T) {
	service := Service{clock: clock.Real{}}
	item := ApprovalItem{ID: work.ID{1}, PlanID: model.PlanID{2}, Digest: work.Digest{3}}
	deadline := time.Now().Add(time.Hour)
	approval := Approval{ID: item.ID, PlanID: item.PlanID, Digest: item.Digest, ExpiresAt: deadline}
	for _, tt := range []struct {
		risk         model.Risk
		irreversible bool
		want         error
	}{
		{model.RiskChange, false, nil},
		{model.RiskSensitive, false, errcode.APPROVAL001},
		{model.RiskChange, true, errcode.APPROVAL001},
	} {
		plan := model.ChangePlan{ID: item.PlanID, Digest: item.Digest, Risk: tt.risk, Irreversible: tt.irreversible,
			Phase: model.PlanAwaitingApproval, ExpiresAt: deadline}
		if err := service.checkPending(plan, approval, item, true); !errors.Is(err, tt.want) {
			t.Fatalf("batch risk %s irreversible %t: %v, want %v", tt.risk, tt.irreversible, err, tt.want)
		}
	}
}

func TestBatchApprovalIntentRejectsDuplicateAndEleventhItem(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	items := make([]ApprovalItem, 11)
	for i := range items {
		items[i] = ApprovalItem{ID: work.ID{byte(i + 1)}, PlanID: model.PlanID{byte(i + 1)}, Digest: work.Digest{1}}
	}
	if _, err := ApprovalBatchIntent(scope, items[:10]); err != nil {
		t.Fatalf("10 distinct approvals: %v", err)
	}
	if _, err := ApprovalBatchIntent(scope, items); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("11 approvals: %v", err)
	}
	items[1].ID = items[0].ID
	if _, err := ApprovalBatchIntent(scope, items[:2]); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("duplicate approval IDs: %v", err)
	}
}
