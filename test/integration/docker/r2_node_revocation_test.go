//go:build integration

package docker_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestR2NodeRevocationClosesProductStream(t *testing.T) {
	f := r2RecoveryFixture(t)
	human := f.restApprover(1)
	ctx, cancel := context.WithTimeout(f.ctx, 3*time.Minute)
	defer cancel()
	wire, _, _ := f.authenticatedStream(ctx)
	defer func() { _ = wire.CloseRequest(); _ = wire.CloseResponse() }()
	f.waitSession("agent is connected before its revocation", r2ID(r2Agent), 2)
	status, payload := human.send(human.sessions[0], http.MethodPost,
		"/api/v1/organizations/"+r2Org+"/agents/"+r2Agent+"/revoke/plan",
		server.AgentRevokePlan{BaseGeneration: 2, Compromised: true, Reason: "fixture identity retirement"},
		map[string]string{"Idempotency-Key": rand.Text()})
	if status != http.StatusCreated {
		t.Fatalf("could not plan agent revocation: %d %s", status, payload)
	}
	var plan server.ChangePlan
	check(t, json.Unmarshal(payload, &plan))
	if plan.Status == nil {
		t.Fatal("revoke plan did not have status")
	}
	digest := must(requestproof.ApplyDigest(plan.Status.Digest, ""))
	session, proof := human.stepUpAction("applyChangePlan", r2Org, r2Agent, digest)
	status, payload = human.send(session, http.MethodPost, "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply",
		server.ApplyInput{}, map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": proof, "If-Match": `"` + plan.Status.Digest + `"`})
	if status != http.StatusAccepted {
		t.Fatalf("could not apply agent revocation: %d %s", status, payload)
	}
	closed := make(chan error, 1)
	go func() {
		for {
			message, err := wire.Receive()
			if err != nil {
				closed <- err
				return
			}
			if _, signed := message.(*agentwire.SignedEnvelope); signed {
				closed <- nil
				return
			}
		}
	}()
	select {
	case err := <-closed:
		if err == nil || ctx.Err() != nil {
			t.Fatal("revoked agent received work or the test cancelled its stream")
		}
	case <-time.After(time.Minute):
		t.Fatal("active product stream survived the revocation deadline")
	}
	retry, stopRetry := context.WithTimeout(f.ctx, 5*time.Second)
	defer stopRetry()
	reopened := f.openHello(retry)
	defer func() { _ = reopened.CloseRequest(); _ = reopened.CloseResponse() }()
	for {
		message, err := reopened.Receive()
		if err != nil {
			if retry.Err() != nil {
				t.Fatal("gateway did not deny the revoked connection")
			}
			break
		}
		if _, ok := message.(*agentwire.HelloResult); ok {
			t.Fatal("revoked agent received a new signer checkpoint")
		}
	}
	f.publish()
	f.wait("worker attempted the queued operation after revocation", func() bool {
		var attempted bool
		f.query(`SELECT EXISTS (SELECT FROM codename_queue.river_job
WHERE args->>'operation_id'=$1 AND attempt>0 AND state IN ('retryable','completed','discarded','cancelled'))`,
			&attempted, r2Operation)
		return attempted
	})
	var signed int
	f.query("SELECT count(*) FROM signed_envelopes WHERE operation_id=$1", &signed, r2Operation)
	if signed != 0 {
		t.Fatal("signer still signed work for the revoked agent")
	}
}
