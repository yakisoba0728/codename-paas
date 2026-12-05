//go:build linux && deploy && integration

package e2e

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
)

type approvedAITunnel struct {
	token string
	reply apiReply
	plan  server.ChangePlan
}

func (s *fullStack) prepareProviderControls(provider *ch17Provider, account work.ID) func() approvedAITunnel {
	t := s.t
	t.Helper()
	org := "/api/v1/organizations/" + s.org
	token := s.ownerToken(map[string]any{"kind": "ai", "scopes": []string{"providers:write"}, "toolsets": []string{"routes"},
		"risk": "sensitive", "ipAllowlist": []string{"127.0.0.0/8"}, "ttlSeconds": tokenTTL})
	plan := func(name string) (approvedAITunnel, work.ID, work.ID) {
		t.Helper()
		edge, _ := s.addServer(t, name+"-edge", "edge")
		groupName := name + "-group"
		s.planApply(t, org+"/placement-groups/plan", withSpec(groupPlan(groupName, edge.String()), map[string]any{"edgeServerRef": edge}))
		group := s.namedUID(t, org+"/placement-groups", groupName)
		reply := s.api.call(t, http.MethodPost, org+"/tunnels/connect/plan", token, map[string]any{
			"name": name, "baseGeneration": 0, "spec": map[string]any{"groupRef": group, "providerAccountRef": account},
		}, idempotent())
		var reviewed server.ChangePlan
		decode(t, reply, http.StatusCreated, "plan the tunnel as AI", &reviewed)
		s.approveRuntimeAIPlan(org, "", "", reviewed, reply.etag)
		return approvedAITunnel{token: token, reply: reply, plan: reviewed}, edge, group
	}
	control, edge, group := plan("e2e25-control")
	s.stopRole("worker")
	s.own(os.Geteuid(), "worker")
	require(t, os.Remove(filepath.Join(s.dir, "worker", "server.json")))
	s.writeTunnelEdge(edge, group)
	s.roleOptions["worker"] = append(s.roleOptions["worker"],
		"-e", "CODENAME_TUNNEL_CONNECTOR_EDGE_FILE=/etc/codename/worker/tunnel-edge.json",
		"-e", "CODENAME_EDGE_WORK_SOCKET=/run/codename/edge/work.sock",
		"-e", "CODENAME_EDGE_WORK_GATEWAY_UID="+strconv.Itoa(gatewayUID))
	s.startWorker()

	before := len(provider.calls(t))
	s.stopProviderWorker()
	op := s.applyRuntimeAIPlan(control.reply, control.plan, control.token)
	acceptedAt := time.Now()
	s.restartRole("worker")
	s.wait("the provider to accept the approved AI tunnel", "worker", func() bool {
		var persisted bool
		require(t, s.admin.QueryRow(s.ctx, `
SELECT t.remote_id IS NOT NULL FROM codename.tunnels t
JOIN codename.operations o ON (t.org_id,t.id)=(o.org_id,o.subject_id)
JOIN codename.api_tokens k ON (k.org_id,k.id)=(o.org_id,o.actor_id)
WHERE o.org_id=$1 AND o.id=$2 AND o.plan_id=$3 AND k.kind='ai'`,
			s.org, op.Metadata.Uid, control.plan.Metadata.Uid).Scan(&persisted))
		return persisted
	})
	creates := 0
	for _, call := range provider.calls(t)[before:] {
		if call.Kind == "tunnel-create" && call.Method == http.MethodPost && call.Status == http.StatusOK &&
			call.Credential && !call.At.Before(acceptedAt) && !call.At.After(acceptedAt.Add(time.Minute)) {
			creates++
		}
	}
	if creates != 1 || time.Since(acceptedAt) > time.Minute {
		t.Fatalf("the active AI tunnel recorded %d successful provider writes within 60 seconds", creates)
	}
	t.Log("사람이 승인한 AI 터널 작업이 Cloudflare HTTPS POST 한 건을 보냈고, 응답의 원격 ID가 저장됐다")

	return func() approvedAITunnel {
		treatment, edge, group := plan("e2e25-stopped")
		// The OCI fixture restarts the same worker and loads the second test group's edge.
		s.own(os.Geteuid(), "worker")
		require(t, os.Remove(filepath.Join(s.dir, "worker", "tunnel-edge.json")))
		s.writeTunnelEdge(edge, group)
		s.own(workerUID, "worker")
		return treatment
	}
}

func (s *fullStack) stopProviderWorker() {
	s.t.Helper()
	s.stopRole("worker")
	s.wait("the provider worker's PostgreSQL connections to close", "", func() bool {
		return s.sessions("worker") == 0
	})
}

func (s *fullStack) writeTunnelEdge(edge, group work.ID) {
	s.t.Helper()
	s.write("worker/tunnel-edge.json", marshalDeploy(s.t, map[string]any{
		"organization": s.org, "group": group, "server": edge, "origin": "192.0.2.10",
	}), 0o400)
}

func (s *fullStack) checkDisabledProvider(provider *ch17Provider, operation server.Operation, acceptedAt time.Time, credential work.ID) {
	t := s.t
	t.Helper()
	var phase, reason string
	var persisted bool
	require(t, s.admin.QueryRow(s.ctx, `
SELECT o.phase::text,coalesce(o.reason,o.cancellation_reason,''),t.remote_id IS NOT NULL
FROM codename.operations o
JOIN codename.tunnels t ON (t.org_id,t.id)=(o.org_id,o.subject_id)
JOIN codename.api_tokens k ON (k.org_id,k.id)=(o.org_id,o.actor_id)
WHERE o.org_id=$1 AND o.id=$2 AND k.kind='ai'`, s.org, operation.Metadata.Uid).Scan(&phase, &reason, &persisted))
	if phase != "Cancelled" || reason != "ai-disabled" || persisted {
		t.Fatalf("the queued AI tunnel settled as %s (%s), remote ID persisted=%t", phase, reason, persisted)
	}
	beforeProbe := len(provider.calls(t))
	controlAccount, control := provider.connect(t, "e2e25-provider-control", credential)
	provider.requireReady(t, controlAccount, provider.waitOperation(t, control))
	calls := provider.calls(t)
	if len(calls) <= beforeProbe || time.Since(acceptedAt) < time.Minute {
		t.Fatal("the HTTPS endpoint did not receive the live provider probe after 60 seconds")
	}
	var writes int
	for _, call := range calls {
		if !call.At.Before(acceptedAt) && call.Method != http.MethodGet && call.Method != http.MethodHead {
			writes++
		}
	}
	if writes != 0 {
		t.Fatalf("the provider received %d writes after the kill switch was accepted", writes)
	}
	t.Logf("중지 수락 %s 뒤 공급자 HTTPS 쓰기 0건, 승인된 AI 터널은 Cancelled(ai-disabled)",
		time.Since(acceptedAt).Round(time.Second))
}
