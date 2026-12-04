//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

func (f fleetFixture) checkFleetNodeInventory(t *testing.T, cluster work.ID, path string, input server.PlacementExplain) func(*testing.T) {
	t.Helper()
	private, hello, serial := f.seedFleetConnector(t, cluster)
	org := f.org.String()
	ref := f.scope.Ref()
	gateway, err := postgres.Open(f.ctx, f.gatewayDSN, postgres.Gateway, 1)
	require(t, err)
	t.Cleanup(gateway.Close)
	worker, err := postgres.OpenWorker(f.ctx, f.workerDSN, ref.InstallationID, 1, postgres.DefaultLeaseTTL)
	require(t, err)
	t.Cleanup(worker.Close)
	scope, err := model.NewTenantScope(f.scope.Subject(), work.ScopeOrganization, model.ScopeRef{
		InstallationID: ref.InstallationID, OrganizationID: f.org,
	})
	require(t, err)

	observed := time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond)
	manyLabels := make(map[string]string, 257)
	for i := range 257 {
		manyLabels[fmt.Sprintf("feature.node.kubernetes.io/f%03d", i)] = "true"
	}
	report := agentwire.InventoryObservation(hello, observed, []runtime.KubernetesNode{
		{Name: "unlabeled", Ready: true},
		{Name: "labelled", Ready: true, Labels: map[string]string{"zone": "east"}},
		{Name: "over-label-limit", Ready: true, Labels: manyLabels},
	})
	report.Sequence, report.ObservedGeneration = 7, 7
	report.ReportProof = &agentv1.ReportProof{SessionId: newFixtureID(t).String(), AgentId: hello.AgentId,
		KeyId: "test-key", ReportSequence: 7, SessionChallenge: make([]byte, 32)}

	auditHour := observed.Truncate(time.Hour).Add(-time.Hour)
	receivedAt := auditHour
	process := func(t *testing.T, frame []byte, want error) {
		t.Helper()
		require(t, gateway.InsertReceipt(f.ctx, f.org, frame))
		_, err := f.admin.Exec(f.ctx, `UPDATE codename.receipt_inbox SET received_at=$2
			WHERE org_id=$1 AND processed_at IS NULL`, org, receivedAt)
		require(t, err)
		done, err := worker.WithReceipt(f.ctx, scope, func(ctx context.Context, tx ports.TenantTx, raw []byte) error {
			handled, err := bootstrap.ProcessKubernetesInventoryFrame(ctx, tx, raw)
			if !handled || !errors.Is(err, want) {
				t.Fatalf("inventory frame handled=%v error=%v, want %v", handled, err, want)
			}
			return err
		})
		require(t, err)
		if !done {
			t.Fatal("inventory inbox frame was not processed")
		}
	}
	t.Run("InventoryRejectionAudit", func(t *testing.T) {
		agent, err := work.ParseID(hello.AgentId)
		require(t, err)
		initial := agentwire.InventoryRejectionFrame(runtime.InventoryRejection{Agent: agent, Reason: runtime.InventoryObservationTime})
		for range 5 {
			process(t, initial, errcode.AGENT003)
		}
		summary := agentwire.InventoryRejectionFrame(runtime.InventoryRejection{
			Agent: agent, Reason: runtime.InventoryObservationTime, Suppressed: 239,
		})
		process(t, summary, errcode.AGENT003)
		receivedAt = auditHour.Add(time.Hour)
		process(t, initial, errcode.AGENT003)
		receivedAt = auditHour
		var rows, suppressed int
		require(t, f.admin.QueryRow(f.ctx, `SELECT count(*), sum((safe_fields->>'suppressed')::int)
			FROM codename.audit_events WHERE org_id=$1 AND action='agent.inventory' AND result='denied' AND subject_actor=$2
			  AND safe_fields @> '{"reason":"observation-time","source":"gateway"}'`,
			org, hello.AgentId).Scan(&rows, &suppressed))
		if rows != 3 || suppressed != 239 {
			t.Fatalf("inventory audits across two hours: %d rows, %d suppressed; want 3 and 239", rows, suppressed)
		}
	})
	resign := func(t *testing.T, report *agentwire.Observation) {
		t.Helper()
		preimage, err := workcodec.SigningInput(report)
		require(t, err)
		report.ReportProof.Signature = ed25519.Sign(private, preimage)
	}
	resign(t, report)
	report.ReportProof.Signature[0] ^= 1
	t.Run("InventoryWorkerDuplicateCount", func(t *testing.T) {
		logs := new(bytes.Buffer)
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
		t.Cleanup(func() { slog.SetDefault(previous) })
		frame := fleetInventoryFrame(t, serial, report)
		for range 5 {
			process(t, frame, errcode.AGENT003)
		}
		var rows int
		require(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.audit_events
			WHERE org_id=$1 AND subject_actor=$2 AND action='agent.inventory'
			AND safe_fields @> '{"reason":"worker-signature","source":"worker","count":1}'`, org, hello.AgentId).Scan(&rows))
		if rows != 1 || strings.Count(logs.String(), "reason=worker-signature count=1") != 4 {
			t.Fatalf("five worker denials: %d audit rows and logs %s", rows, logs)
		}
	})
	report.ReportProof.Signature[0] ^= 1
	process(t, fleetInventoryFrame(t, serial, report), nil)

	var savedGeneration int64
	var savedTime time.Time
	var zone string
	var hasCapacity bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT generation,observed_at,nodes->0->'Labels'->>'zone', nodes->0 ? 'Allocatable'
		FROM codename.kubernetes_node_inventory WHERE org_id=$1 AND target_id=$2`, org, hello.TargetId).Scan(&savedGeneration, &savedTime, &zone, &hasCapacity))
	if savedGeneration != 7 || !savedTime.Equal(observed) || zone != "east" || hasCapacity {
		t.Fatalf("stored inventory generation=%d observed_at=%v zone=%s allocatable=%v", savedGeneration, savedTime, zone, hasCapacity)
	}
	var result server.PlacementExplanation
	f.call(t, false, "POST", path, f.human, input, 200, &result)
	if result.Available != 1 || result.Delegation == nil || result.Delegation.EligibleNodeCount != 1 || result.Delegation.Nodes == nil {
		t.Fatalf("expected one eligible node: available=%d delegation=%+v", result.Available, result.Delegation)
	}
	nodes := *result.Delegation.Nodes
	if len(nodes) != 3 || nodes[0].Name != "labelled" || !nodes[0].Eligible ||
		nodes[1].Name != "over-label-limit" || nodes[1].Eligible || !slices.Equal(nodes[1].Reasons, []string{"inventory-limit"}) ||
		nodes[2].Name != "unlabeled" || nodes[2].Eligible || !slices.Equal(nodes[2].Reasons, []string{"labels-mismatch"}) {
		t.Fatalf("unexpected node verdicts: %+v", nodes)
	}

	// A late retry cannot replace a newer snapshot for the same target.
	report.ObservedAt = workcodec.Timestamp(observed.Add(-time.Second))
	resign(t, report)
	process(t, fleetInventoryFrame(t, serial, report), nil)
	require(t, f.admin.QueryRow(f.ctx, `SELECT observed_at FROM codename.kubernetes_node_inventory WHERE org_id=$1 AND target_id=$2`, org, hello.TargetId).Scan(&savedTime))
	if !savedTime.Equal(observed) {
		t.Fatal("late observation replaced the latest snapshot")
	}
	t.Run("InventoryAuthority", func(t *testing.T) {
		fresh := workcodec.Clone(report)
		fresh.ObservedAt = workcodec.Timestamp(observed.Add(time.Second))
		var otherTarget string
		require(t, f.admin.QueryRow(f.ctx, `SELECT t.id::text FROM codename.targets t
			WHERE t.org_id=$1 AND t.id::text <> $2 AND NOT EXISTS (
				SELECT FROM codename.kubernetes_node_inventory i WHERE i.org_id=t.org_id AND i.target_id=t.id
			) ORDER BY t.id LIMIT 1`, org, hello.TargetId).Scan(&otherTarget))
		misbound := workcodec.Clone(fresh)
		misbound.KubernetesInventory.TargetId = otherTarget
		resign(t, misbound)
		process(t, fleetInventoryFrame(t, serial, misbound), errcode.AGENT003)
		var injected int
		require(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.kubernetes_node_inventory
			WHERE org_id=$1 AND target_id=$2`, org, otherTarget).Scan(&injected))
		if injected != 0 {
			t.Fatalf("misbound report stored %d rows for another target", injected)
		}

		wrongTrust := workcodec.Clone(fresh)
		wrongTrust.KubernetesInventory.TrustGeneration++
		resign(t, wrongTrust)
		process(t, fleetInventoryFrame(t, serial, wrongTrust), errcode.AGENT003)
		process(t, fleetInventoryFrame(t, []byte{99}, fresh), errcode.AGENT003)
	})
	t.Run("InventoryAuditSeparatesReasons", func(t *testing.T) {
		f.checkInventoryAuditReasons(t, org, hello.AgentId)
	})
	t.Run("InventoryMalformedFramesAudited", func(t *testing.T) {
		f.checkMalformedInventoryAudits(t, org, report, serial, process)
	})
	_, err = f.admin.Exec(f.ctx, `UPDATE codename.agents SET last_seen_at=now() WHERE org_id=$1 AND id=$2`, org, hello.AgentId)
	require(t, err)
	_, err = f.admin.Exec(f.ctx, `UPDATE codename.kubernetes_node_inventory SET observed_at=now()-interval '3 minutes' WHERE org_id=$1 AND target_id=$2`, org, hello.TargetId)
	require(t, err)
	result = server.PlacementExplanation{}
	f.call(t, false, "POST", path, f.human, input, 200, &result)
	assertInventoryUnverified(t, result)
	if len(result.Candidates) != 1 || !result.Candidates[0].Eligible {
		t.Fatal("stale node inventory must be informational")
	}

	return func(t *testing.T) {
		fresh := workcodec.Clone(report)
		explain := func() server.PlacementExplanation {
			var explanation server.PlacementExplanation
			f.call(t, false, "POST", path, f.human, input, 200, &explanation)
			return explanation
		}
		storeFresh := func(serial []byte) {
			var at time.Time
			require(t, f.admin.QueryRow(f.ctx, `SELECT greatest(clock_timestamp(), observed_at + interval '1 microsecond')
				FROM codename.kubernetes_node_inventory WHERE org_id=$1 AND target_id=$2`, org, hello.TargetId).Scan(&at))
			fresh.ObservedAt = workcodec.Timestamp(at)
			resign(t, fresh)
			process(t, fleetInventoryFrame(t, serial, fresh), nil)
			if explanation := explain(); explanation.Available != 1 {
				t.Fatalf("valid inventory from the current certificate: %+v", explanation)
			}
		}
		storeFresh(serial)

		_, err := f.admin.Exec(f.ctx, `UPDATE codename.agent_certificates SET revoked_at=now()
			WHERE org_id=$1 AND agent_id=$2 AND serial=$3`, org, hello.AgentId, serial)
		require(t, err)
		process(t, fleetInventoryFrame(t, serial, fresh), errcode.AGENT003)
		assertInventoryUnverified(t, explain())

		replacement := f.seedFleetInventoryCertificate(t, hello.AgentId, private, 24)
		storeFresh(replacement)
		_, err = f.admin.Exec(f.ctx, `UPDATE codename.agents SET revoked_at=now() WHERE org_id=$1 AND id=$2`, org, hello.AgentId)
		require(t, err)
		process(t, fleetInventoryFrame(t, replacement, fresh), errcode.AGENT003)
		assertInventoryUnverified(t, explain())
	}
}

func (f fleetFixture) checkInventoryAuditReasons(t *testing.T, org, agent string) {
	t.Helper()
	var reasons []string
	require(t, f.admin.QueryRow(f.ctx, `SELECT array_agg(safe_fields->>'reason' ORDER BY safe_fields->>'reason')
		FROM codename.audit_events WHERE org_id=$1 AND subject_actor=$2 AND action='agent.inventory'
		AND safe_fields->>'source'='worker'`, org, agent).Scan(&reasons))
	want := []string{"worker-certificate", "worker-generation", "worker-signature", "worker-target"}
	if !slices.Equal(reasons, want) {
		t.Fatalf("worker inventory audit reasons = %v, want %v", reasons, want)
	}
}

func (f fleetFixture) checkMalformedInventoryAudits(t *testing.T, org string, report *agentwire.Observation, serial []byte,
	process func(*testing.T, []byte, error)) {
	t.Helper()
	agent, err := work.ParseID(report.ReportProof.AgentId)
	require(t, err)
	noProof := workcodec.Clone(report)
	noProof.ReportProof = nil
	for _, frame := range [][]byte{
		append([]byte{0, 0, 99}, agent[:]...),
		append([]byte{0, 0, 1}, make([]byte, 16)...),
		{0, 0, 1, 2},
		append([]byte{0, 255}, make([]byte, 300)...),
		{0, 1, 7, 0xff, 0xff},
		fleetInventoryFrame(t, serial, noProof),
		agentwire.InventoryRejectionFrame(runtime.InventoryRejection{Agent: agent, Reason: runtime.InventoryWorkerAuthority}),
	} {
		process(t, frame, errcode.AGENT003)
	}
	var malformed int
	require(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.audit_events
		WHERE org_id=$1 AND subject_actor IS NULL AND action='agent.inventory'
		AND safe_fields @> '{"reason":"malformed-frame","source":"worker"}'`, org).Scan(&malformed))
	if malformed != 7 {
		t.Fatalf("malformed inventory audit count = %d, want 7", malformed)
	}
	unknown := newFixtureID(t)
	unregistered := workcodec.Clone(report)
	unregistered.ReportProof.AgentId = unknown.String()
	process(t, fleetInventoryFrame(t, serial, unregistered), errcode.AGENT003)
	var recorded bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT EXISTS (SELECT FROM codename.audit_events
		WHERE org_id=$1 AND subject_actor=$2 AND action='agent.inventory'
		AND safe_fields @> '{"reason":"worker-authority","source":"worker","agent_registered":false}')`,
		org, unknown.String()).Scan(&recorded))
	if !recorded {
		t.Fatal("unregistered agent claim was not audited")
	}
}

func (f fleetFixture) seedFleetConnector(t *testing.T, cluster work.ID) (ed25519.PrivateKey, *agentwire.Hello, []byte) {
	t.Helper()
	agent := newFixtureID(t).String()
	org := f.org.String()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	var target string
	require(t, f.admin.QueryRow(f.ctx, `UPDATE codename.targets SET capabilities='{"Runtime":2,"Version":"1.35","RoutingProfile":"gateway"}'
		WHERE org_id=$1 AND cluster_id=$2 RETURNING id::text`, org, cluster.String()).Scan(&target))
	_, err = f.admin.Exec(f.ctx, `UPDATE codename.cluster_bindings SET verified_at=now() WHERE org_id=$1 AND cluster_id=$2`, org, cluster.String())
	require(t, err)
	_, err = f.admin.Exec(f.ctx, `INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,
		delivery_public_key,enrollment_generation,trust_generation,approved_at,last_seen_at)
		VALUES($1,$2,$3,'{cluster-connector}',sha256('inventory-agent'),sha256('inventory-delivery'),1,1,now(),NULL)`, org, agent, target)
	require(t, err)
	serial := f.seedFleetInventoryCertificate(t, agent, private, 23)
	return private, &agentwire.Hello{AgentId: agent, TargetId: target, EnrollmentGeneration: 1, TrustGeneration: 1}, serial
}

func (f fleetFixture) seedFleetInventoryCertificate(t *testing.T, agent string, private ed25519.PrivateKey, number int64) []byte {
	t.Helper()
	clock := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(number), NotBefore: clock.Add(-time.Minute), NotAfter: clock.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	require(t, err)
	serial := template.SerialNumber.Bytes()
	_, err = f.admin.Exec(f.ctx, `INSERT INTO codename.agent_certificates(org_id,agent_id,serial,trust_generation,enrollment_generation,
		certificate_chain_der,issued_at,expires_at) VALUES($1,$2,$3,1,1,$4,$5,$6)`,
		f.org.String(), agent, serial, der, template.NotBefore, template.NotAfter)
	require(t, err)
	return serial
}

func fleetInventoryFrame(t *testing.T, serial []byte, report *agentwire.Observation) []byte {
	t.Helper()
	payload, err := agentwire.Encode(report)
	require(t, err)
	frame, err := agentwire.InventoryInboxFrame(serial, payload)
	require(t, err)
	return frame
}

func assertInventoryUnverified(t *testing.T, result server.PlacementExplanation) {
	t.Helper()
	if result.Available != 0 || result.Delegation == nil || result.Delegation.EligibleNodeCount != 0 || result.Delegation.Nodes != nil ||
		len(result.Candidates) != 1 || !slices.Contains(result.Candidates[0].Reasons, "node-inventory-unverified") {
		t.Fatalf("missing node inventory status: %+v", result)
	}
}
