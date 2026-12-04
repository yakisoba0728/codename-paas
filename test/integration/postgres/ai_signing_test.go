//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func TestSignerRejectsAIWorkWhenOrganizationDisablesWrites(t *testing.T) {
	lab := newConnectorLedger(t)
	issuer := mustID(t, "00000000-0000-4000-8000-0000000000a1")
	token := newFixtureID(t)
	lab.exec(`INSERT INTO codename.api_tokens (org_id,id,issued_by,kind,scope_names,max_risk,toolsets,credential_generation,trust_generation,expires_at)
VALUES ($1,$2,$3,'ai','{plans:apply}','change','{deploy}',1,1,now()+interval '1 hour')`, lab.org, token, issuer)
	lab.exec("UPDATE codename.change_plans SET actor_id=$1, actor_kind='ai' WHERE org_id=$2 AND id=$3", token, lab.org, ledgerPlan)
	lab.exec("UPDATE codename.operations SET actor_id=$1, authority_ref=$1 WHERE org_id=$2 AND id=$3", token, lab.org, ledgerOperation)
	lab.exec(`UPDATE codename.operation_authorizations SET principal_session_id=NULL, principal_token_id=$1
WHERE org_id=$2 AND operation_id=$3`, token, lab.org, ledgerOperation)

	const keyID = "ai-write-disable-test"
	seed := sha256.Sum256([]byte(keyID))
	key, err := signing.NewEd25519(seed[:])
	require(t, err)
	public := key.PublicKey()
	lab.exec(`INSERT INTO codename.trust_keys (installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
VALUES ($1,$2,'work-signing',1,$3,now()-interval '1 minute',now()+interval '1 hour')`, lab.installation, keyID, public[:])

	input, raw, err := agentwire.PrepareKubernetesRevision(runtime.KubernetesRevisionSpec{
		Stage: runtime.KubernetesPrepare, Ref: work.ResourceRef{ID: mustID(t, connectorService)},
		RevisionID: mustID(t, ledgerRevision), Repository: "docker.io/traefik/whoami", Digest: lab.image, Port: 80, Replicas: 1,
	}, "ledger-workload")
	require(t, err)
	fence := lab.proposeConnectorInput(t, 0, input, raw)
	ref := ports.ApprovedStepRef{Key: fence.Key, Fence: fence}

	// Toggle only the persisted switch, bypassing the API's cancellation fan-out.
	lab.exec("UPDATE codename.organizations SET ai_write_disabled=true WHERE id=$1", lab.org)
	signed, err := bootstrap.SignWorkFixture(lab.ctx, lab.signer, lab.installation, keyID, key, ref)
	readState := func() (bool, int) {
		t.Helper()
		var count int
		var uncancelled bool
		require(t, lab.admin.QueryRow(lab.ctx, `
SELECT o.cancel_requested_at IS NULL,
       (SELECT count(*) FROM codename.signed_envelopes s WHERE (s.org_id,s.operation_id,s.step_no)=(o.org_id,o.id,$3))
FROM codename.operations o WHERE (o.org_id,o.id)=($1,$2)`, lab.org, ledgerOperation, fence.Key.Step).Scan(&uncancelled, &count))
		return uncancelled, count
	}
	uncancelled, count := readState()
	if !uncancelled || count != 0 || len(ports.WirePayload(signed).Bytes()) != 0 || !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("AI 쓰기 중지 상태: 취소 요청 없음=%t, 저장된 서명=%d, 오류=%v", uncancelled, count, err)
	}

	lab.exec("UPDATE codename.organizations SET ai_write_disabled=false WHERE id=$1", lab.org)
	signed, err = bootstrap.SignWorkFixture(lab.ctx, lab.signer, lab.installation, keyID, key, ref)
	require(t, err)
	uncancelled, count = readState()
	if !uncancelled || count != 1 || len(ports.WirePayload(signed).Bytes()) == 0 {
		t.Fatalf("AI 쓰기 허용 상태: 취소 요청 없음=%t, 저장된 서명=%d", uncancelled, count)
	}
}
