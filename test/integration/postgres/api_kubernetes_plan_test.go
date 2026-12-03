//go:build integration

package postgres_test

import (
	"crypto/rand"
	"net/http"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func (f fleetFixture) checkKubernetesPlanConstraints(t *testing.T, cluster, group work.ID, env string, explain server.PlacementExplain) {
	t.Helper()
	// Use the validated connector snapshot from the fleet inventory test.
	_, err := f.admin.Exec(f.ctx, `UPDATE codename.kubernetes_node_inventory i
		SET observed_at=now(), nodes='[{"Name":"cordoned","Ready":true,"Unschedulable":true,"Labels":{"zone":"east"}}]'
		FROM codename.targets t WHERE t.org_id=i.org_id AND t.id=i.target_id AND i.org_id=$1 AND t.cluster_id=$2`,
		f.org.String(), cluster.String())
	require(t, err)
	t.Run("CT-SCALE-01-KubernetesPlanConstraints", func(t *testing.T) {
		before := f.placementRuntimeCounts(t)
		for _, tc := range []struct {
			name       string
			replicas   int
			scheduling map[string]any
			code       errcode.Code
		}{
			{"no_matching_labels", 1, map[string]any{"require": map[string]string{"zone": "west"}}, errcode.RUN002},
			{"zero_replicas_no_matching_labels", 0, map[string]any{"require": map[string]string{"zone": "west"}}, errcode.RUN002},
			{"unsupported_operator", 1, map[string]any{"require": map[string]any{"zone": map[string]any{"operator": "In", "values": []string{"east"}}}}, errcode.REQ006},
			{"unsupported_spread", 1, map[string]any{"require": map[string]string{"zone": "east"}, "spread": "server"}, errcode.RUN001},
			{"labels_match_cordoned_node", 1, map[string]any{"require": map[string]string{"zone": "east"}}, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				request := kubernetesPlanInput(group, tc.replicas, tc.scheduling)
				headers := map[string]string{"Idempotency-Key": rand.Text()}
				if tc.code == "" {
					f.callHeaders(t, false, "POST", env+"/spec/plan", f.human, request, headers, http.StatusCreated, &server.ChangePlan{})
				} else {
					var problem errcode.Problem
					f.callHeaders(t, false, "POST", env+"/spec/plan", f.human, request, headers, http.StatusUnprocessableEntity, &problem)
					if problem.Code != tc.code {
						t.Fatalf("error code = %s, want %s", problem.Code, tc.code)
					}
				}
				if after := f.placementRuntimeCounts(t); after != before {
					t.Fatalf("planning changed runtime rows: before=%v after=%v", before, after)
				}
			})
		}
		var result server.PlacementExplanation
		f.call(t, false, "POST", env+"/placement/explain", f.human, explain, http.StatusOK, &result)
		if result.Available != 0 || result.Delegation == nil || result.Delegation.EligibleNodeCount != 0 || result.Delegation.Nodes == nil {
			t.Fatalf("cordoned placement explanation: %+v", result)
		}
		nodes := *result.Delegation.Nodes
		if len(nodes) != 1 || nodes[0].Eligible || !slices.Equal(nodes[0].Reasons, []string{"node-unschedulable"}) {
			t.Fatalf("cordoned node decision: %+v", nodes)
		}
	})
}

func kubernetesPlanInput(group work.ID, replicas int, scheduling map[string]any) map[string]any {
	return map[string]any{
		"baseGenerations": map[string]int{"Application/k-plan-check": 0},
		"documents": []any{map[string]any{
			"apiVersion": "codename.example/v1alpha1", "kind": "Application", "metadata": map[string]string{"name": "k-plan-check"},
			"spec": map[string]any{
				"services": map[string]any{"web": map[string]string{"type": "web", "availability": "replicated"}},
				"placements": []any{map[string]any{
					"name": "web", "service": "web", "groupRef": group, "replicas": replicas, "scheduling": scheduling,
				}},
			},
		}},
	}
}

func (f fleetFixture) placementRuntimeCounts(t *testing.T) (counts [5]int) {
	t.Helper()
	require(t, f.admin.QueryRow(f.ctx, `SELECT
		(SELECT count(*) FROM codename.operations WHERE org_id=$1),
		(SELECT count(*) FROM codename.releases WHERE org_id=$1),
		(SELECT count(*) FROM codename.placements WHERE org_id=$1),
		(SELECT count(*) FROM codename.operation_steps WHERE org_id=$1),
		(SELECT count(*) FROM codename.step_signing_intents WHERE org_id=$1)`,
		f.org.String()).Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4]))
	return counts
}
