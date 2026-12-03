package rest

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type branchPlanReader struct {
	ports.SupplyReader
	entered bool
}

func (r *branchPlanReader) NamedSupplyID(context.Context, ports.TenantScope, model.Action, string) (work.ID, error) {
	r.entered = true
	return work.ID{}, errors.New("plan reader reached")
}

func TestSourcePlanRejectsInvalidBranchBeforePlanning(t *testing.T) {
	actor, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(t.Context(), principalKey{}, actor)
	for _, branch := range []string{"--upload-pack", "refs/heads/--upload-pack", strings.Repeat("a", 245)} {
		t.Run(branch, func(t *testing.T) {
			reader := new(branchPlanReader)
			s := strictServer{deps: Dependencies{Supply: &SupplyDependencies{Reader: reader, Installation: work.ID{2}}}}
			_, err := s.planSourceConnect(ctx, server.PlanSourceConnectRequestObject{OrgId: server.UID{3},
				Body: &server.GitHubSourcePlan{ApprovedBranch: branch}})
			if !errors.Is(err, errcode.REQ006) || reader.entered {
				t.Fatalf("invalid branch reached planner or missed E-REQ-006: entered=%v, err=%v", reader.entered, err)
			}
		})
	}
}
