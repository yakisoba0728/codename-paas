//go:build integration

package docker_test

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (f *r2Fixture) assertS3RolloutWaitsForRouteSigner(api r4REST, appPath, operation string, revision work.ID) {
	t := f.t
	t.Helper()
	var app server.Application
	api.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	plan := api.plan(appPath+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "revisionRef": revision.String(),
	})
	var generation uint64
	var step work.StepNumber
	var target string
	check(t, f.admin.QueryRow(f.ctx, `SELECT r.route_generation,i.step_no,i.target_id::text
FROM routes r JOIN step_signing_intents i ON (i.org_id,i.resource_id,i.resource_generation)=(r.org_id,r.id,r.route_generation)
WHERE r.id=$1 AND i.operation_id=$2 AND i.authorized_action='ApplyRoute'`, r4EdgeRoute, operation).
		Scan(&generation, &step, &target))
	// Keep the fixture intent live for the final fence check regardless of
	// how long the previous rollout took to drain.
	f.sql(`UPDATE step_signing_intents SET issued_at=clock_timestamp(),expires_at=clock_timestamp()+interval '20 seconds'
WHERE operation_id=$1 AND step_no=$2`, operation, step)
	shift := postgres.DockerRouteShift{ID: r2ID(r4EdgeRoute), Target: r2ID(target), Generation: generation, Step: step}
	key := ports.StepKey{OrganizationID: r2ID(r2Org), OperationID: ports.OperationID(r2ID(operation)), Step: step, TrustGeneration: 1}
	// A signer that inherits the login default would pin its snapshot before
	// the release commits. The production signing transaction overrides it.
	f.sql(`ALTER ROLE cn_r2i_signer IN DATABASE codename_test SET default_transaction_isolation TO 'repeatable read'`)
	store := must(postgres.Open(f.ctx, f.dsns["signer"], postgres.Signer, 2))
	defer store.Close()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	install := r2ID(r2Installation)
	checked, finish, signed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		signed <- store.InSigningStep(ctx, install, key, func(tx *postgres.SigningStepTx) error {
			if err := tx.LockCurrentRouteTransition(ctx, shift); err != nil {
				return err
			}
			close(checked)
			select {
			case <-finish:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-checked:
	case err := <-signed:
		t.Fatalf("signer did not reach the final fence check: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// The second signer starts before apply and waits on the first signer's
	// step lock. Once inside the callback, it waits for the release commit.
	releaseCommitted, stale := make(chan struct{}), make(chan error, 1)
	go func() {
		stale <- store.InSigningStep(ctx, install, key, func(tx *postgres.SigningStepTx) error {
			select {
			case <-releaseCommitted:
				return tx.LockCurrentRouteTransition(ctx, shift)
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	f.waitS3AdvisoryLock("codename.sign-step:"+r2Org+"/"+operation+"/"+strconv.FormatUint(uint64(step), 10),
		"second signer starts before release apply")

	request := must(http.NewRequestWithContext(ctx, http.MethodPost, api.address+s3ApplyPath(plan), strings.NewReader("{}")))
	request.Header.Set("Authorization", "Bearer "+api.bearer)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", rand.Text())
	request.Header.Set("If-Match", strconv.Quote(plan.Status.Digest))
	type applyResult struct {
		response *http.Response
		err      error
	}
	applied := make(chan applyResult)
	go func() {
		response, err := api.client.Do(request)
		select {
		case applied <- applyResult{response: response, err: err}:
		case <-ctx.Done():
			if response != nil {
				response.Body.Close()
			}
		}
	}()
	f.waitS3AdvisoryLock("codename/route-generation/"+r2Org+"/"+r4EdgeRoute,
		"release apply waits for the signer on the route generation lock")
	var current uint64
	f.query("SELECT route_generation FROM routes WHERE id=$1", &current, r4EdgeRoute)
	if current != generation {
		t.Fatalf("release advanced the route to %d while the signer held generation %d", current, generation)
	}
	close(finish)
	check(t, <-signed)
	select {
	case result := <-applied:
		check(t, result.err)
		defer result.response.Body.Close()
		body := must(io.ReadAll(io.LimitReader(result.response.Body, 1<<20)))
		if result.response.StatusCode != http.StatusAccepted {
			t.Fatalf("release apply after signing committed returned %d: %s", result.response.StatusCode, body)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	f.query("SELECT route_generation FROM routes WHERE id=$1", &current, r4EdgeRoute)
	if current != generation+1 {
		t.Fatalf("release did not advance route generation %d: got %d", generation, current)
	}
	close(releaseCommitted)
	if err := <-stale; !errors.Is(err, errcode.RUN002) {
		t.Fatalf("signer did not reject the old generation after release commit: %v", err)
	}
}

func (f *r2Fixture) waitS3AdvisoryLock(key, reason string) {
	f.t.Helper()
	f.waitWithin(3*time.Second, reason, func() bool {
		var waiting bool
		f.query(`WITH lock_key AS (SELECT hashtextextended($1,0) AS id)
SELECT EXISTS (SELECT FROM pg_locks l,lock_key k WHERE l.locktype='advisory' AND NOT l.granted
  AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND l.objsubid=1
  AND l.classid::bigint=((k.id>>32)&4294967295) AND l.objid::bigint=(k.id&4294967295))`, &waiting, key)
		return waiting
	})
}
