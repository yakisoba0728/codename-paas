package rest

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var errSupplyReached = errors.New("registry plan reached the store")

type reachedSupply struct{ ports.SupplyReader }

func (reachedSupply) NamedSupplyID(context.Context, ports.TenantScope, model.Action, string) (work.ID, error) {
	return work.ID{}, errSupplyReached
}

// The API refuses an internal registry origin before planning, apart from the store's own check.
func TestRegistryPlanRefusesInternalOrigins(t *testing.T) {
	actor, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(t.Context(), principalKey{}, actor)
	s := strictServer{deps: Dependencies{Supply: &SupplyDependencies{Reader: reachedSupply{}, Installation: work.ID{2}}}}
	plan := func(origin string) error {
		_, err := s.planRegistrySet(ctx, server.PlanRegistrySetRequestObject{OrgId: server.UID{3},
			Params: server.PlanRegistrySetParams{IdempotencyKey: "registry-origin"},
			Body:   &server.RegistryPlan{Name: "registry", Origin: origin, Repository: "fixture/app"}})
		return err
	}
	if err := plan("https://registry.example.test"); !errors.Is(err, errSupplyReached) {
		t.Fatalf("public registry origin was not planned: %v", err)
	}
	for _, origin := range []string{"https://169.254.169.254", "https://127.0.0.1:5000", "https://[::1]", "https://10.0.0.1"} {
		if err := plan(origin); !errors.Is(err, errcode.REQ006) {
			t.Errorf("%s: error = %v, want E-REQ-006", origin, err)
		}
	}
}
