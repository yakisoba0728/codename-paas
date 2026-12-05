//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The k3s product seed (test/integration/docker) names one cluster connector,
// its target and the Service of one replicated placement.
const (
	connectorTarget    = "00000000-0000-4000-8000-0000000001c1"
	connectorAgent     = "00000000-0000-4000-8000-0000000001c2"
	connectorService   = "00000000-0000-4000-8000-0000000001c4"
	connectorPlacement = "00000000-0000-4000-8000-0000000001c5"
	connectorRegistry  = "00000000-0000-4000-8000-0000000001c6"
	connectorApp       = "00000000-0000-4000-8000-0000000001d0"
	ledgerPlan         = "00000000-0000-4000-8000-0000000002e0"
	ledgerOperation    = "00000000-0000-4000-8000-0000000002e1"
	ledgerRevision     = "00000000-0000-4000-8000-0000000002e2"
	strangerRegistry   = "00000000-0000-4000-8000-0000000002e3"
	strangerAgent      = "00000000-0000-4000-8000-0000000002e4"
)

// stranger approves another cluster connector on the connector's target,
// revoked at revokedAt or live when it is NULL.
func stranger(revokedAt string) string {
	return `INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,
delivery_public_key,enrollment_generation,trust_generation,approved_at,revoked_at)
VALUES ('` + observationOrg + `','` + strangerAgent + `','` + connectorTarget + `','{cluster-connector}',
sha256('stranger'::bytea),sha256('stranger key'::bytea),2,1,now(),` + revokedAt + `)`
}

var errLedgerProbe = errors.New("read only")

// connectorLedger is the k3s product seed on a migrated database, read
// through the worker and signer logins of the connector rollout.
type connectorLedger struct {
	t                         *testing.T
	ctx                       context.Context
	admin                     *pgx.Conn
	worker, signer            *postgres.Store
	installation, org, holder work.ID
	image                     work.Digest
	public                    ed25519.PublicKey
	authority                 *pki.Authority
	dsns                      map[string]string
}

// TestConnectorLedger runs the connector step SQL against a migrated
// database. The worker proposes only what the API approved for the connector,
// and the signer reads only its own ledger: the approved evidence, the work it
// signed with the node reports stored for it, the keys it certified, the
// session it admitted and the stored observations of the Service by the
// step's connector.
func TestConnectorLedger(t *testing.T) {
	lab := newConnectorLedger(t)
	lab.exec(`UPDATE codename.applications SET spec=jsonb_set(spec, '{placements,0,rollout}',
    '{"minReadySeconds":12,"drainTimeout":21}'::jsonb) WHERE id='` + connectorApp + `'`)
	service, revision := mustID(t, connectorService), mustID(t, ledgerRevision)
	target, agent := mustID(t, connectorTarget), mustID(t, connectorAgent)
	want := postgres.KubernetesStep{
		Project: mustID(t, "00000000-0000-4000-8000-0000000000a2"), Environment: mustID(t, "00000000-0000-4000-8000-0000000000a3"),
		Application: mustID(t, connectorApp), Service: service, Revision: revision, Placement: mustID(t, connectorPlacement),
		Target: target, Agent: agent, Namespace: "ledger-workload", Repository: "docker.io/traefik/whoami", Port: 80,
		ImageDigest: lab.image, Policy: 1, Generation: 1, Enrollment: 2,
		Limits: releases.Limits{MinReady: 12 * time.Second, DrainTimeout: 21 * time.Second},
	}
	if step, err := lab.probe(); err != nil || !reflect.DeepEqual(step, want) {
		t.Fatalf("worker reading = %+v, %v; want %+v", step, err, want)
	}
	lab.exec("UPDATE codename.change_plans SET typed_input=typed_input-'placementRefs' WHERE id='" + ledgerPlan + "'")
	if step, err := lab.probe(); err != nil || !reflect.DeepEqual(step, want) {
		t.Fatalf("worker reading without explicit placements = %+v, %v; want %+v", step, err, want)
	}
	if _, err := lab.propose(0, work.ActionApplyRoute, []byte("route")); !errors.Is(err, errcode.WORK001) {
		t.Fatalf("a connector step proposed an edge action: %v", err)
	}

	prepare := []byte("connector prepare")
	fence, err := lab.propose(0, work.ActionEnsureRevision, prepare)
	require(t, err)
	var evidence postgres.KubernetesStepEvidence
	lab.sign(0, func(tx *postgres.SigningStepTx) error {
		if role, err := tx.IntentRole(lab.ctx); err != nil || role != "cluster-connector" {
			return errors.Join(err, errors.New("the intent addresses role "+role))
		}
		// This cold read runs under the agent receipt lock during a gateway poll.
		read, cancel := context.WithTimeout(lab.ctx, 2*time.Second)
		defer cancel()
		started := time.Now()
		evidence, err = tx.KubernetesEvidence(read)
		t.Logf("first connector evidence read: %v", time.Since(started))
		return err
	})
	if evidence.Namespace != want.Namespace || evidence.Retire || evidence.Service != service || evidence.Resource != service ||
		evidence.Revision != revision || evidence.Target != target || evidence.Agent != agent ||
		evidence.Repository != want.Repository || evidence.Port != 80 || evidence.ImageDigest != lab.image || evidence.Limits != want.Limits ||
		evidence.Fence != 1 || evidence.Enrollment != 2 || !bytes.Equal(evidence.Input, prepare) || len(evidence.Signature) != 0 ||
		evidence.Lease.Token != fence.Token || evidence.Lease.Key.HolderID != lab.holder || evidence.Lease.WorkDigest != sha256.Sum256(prepare) {
		t.Fatalf("signer evidence = %+v", evidence)
	}
	lab.exec("UPDATE codename.change_plans SET typed_input=typed_input || jsonb_build_object('placementRefs',jsonb_build_array('" +
		connectorPlacement + "')) WHERE id='" + ledgerPlan + "'")

	// The gateway hands the connector only work the signer signed for it.
	if _, err := lab.pending(); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("unsigned work was pending for the connector: %v", err)
	}
	signature := bytes.Repeat([]byte{7}, ed25519.SignatureSize)
	lab.sign(0, func(tx *postgres.SigningStepTx) error { return tx.StoreSignature(lab.ctx, 1, "work-test", signature) })
	if pending, err := lab.pending(); err != nil || pending.Lease.Key.OperationID != ports.OperationID(mustID(t, ledgerOperation)) ||
		pending.Lease.Key.Step != 0 || !bytes.Equal(pending.Signature, signature) {
		t.Fatalf("the connector was not handed its signed work: %+v, %v", pending, err)
	}

	plan := func(set string) string {
		return "UPDATE codename.change_plans SET typed_input = " + set + " WHERE id = '" + ledgerPlan + "'"
	}
	registryRef := func(id string) string {
		return plan("jsonb_set(typed_input, '{oci,registryRef}', to_jsonb('" + id + "'::text))")
	}
	image := func(digest string) string {
		return plan("jsonb_set(typed_input, '{oci,digest}', to_jsonb('sha256:" + digest + "'::text))")
	}
	for _, change := range []struct {
		name           string
		apply, revert  string
		worker, signer error
	}{
		{"an OCI input without a registry uses the application's", plan("typed_input #- '{oci,registryRef}'"),
			registryRef(connectorRegistry), nil, nil},
		{"an OCI input naming another registry", registryRef(strangerRegistry), registryRef(connectorRegistry),
			errcode.WORK001, postgres.ErrNotFound},
		{"an OCI input naming another image", image(strings.Repeat("0", 64)), image(hex.EncodeToString(lab.image[:])),
			errcode.WORK001, postgres.ErrNotFound},
		{"a registry that no longer holds the revision's repository",
			"UPDATE codename.registry_accounts SET repository = 'traefik/other' WHERE id = '" + connectorRegistry + "'",
			"UPDATE codename.registry_accounts SET repository = 'traefik/whoami' WHERE id = '" + connectorRegistry + "'",
			errcode.WORK001, postgres.ErrNotFound},
		{"a placement with more than one replica",
			"UPDATE codename.placements SET desired_replicas = 2 WHERE id = '" + connectorPlacement + "'",
			"UPDATE codename.placements SET desired_replicas = 1 WHERE id = '" + connectorPlacement + "'",
			errcode.WORK001, postgres.ErrNotFound},
		{"issuance locked after the proposal",
			"UPDATE codename.installations SET issuance_locked = true", "UPDATE codename.installations SET issuance_locked = false",
			nil, postgres.ErrNotFound},
		{"an approving session naturally expired after acceptance",
			"UPDATE codename.human_sessions SET authenticated_at = least(authenticated_at, now() - interval '2 seconds'), expires_at = now() - interval '1 second' WHERE id = '00000000-0000-4000-8000-0000000000df'",
			"UPDATE codename.human_sessions SET expires_at = now() + interval '1 hour' WHERE id = '00000000-0000-4000-8000-0000000000df'",
			nil, nil},
		{"an approving session was revoked after acceptance",
			"UPDATE codename.human_sessions SET revoked_at = now() WHERE id = '00000000-0000-4000-8000-0000000000df'",
			"UPDATE codename.human_sessions SET revoked_at = NULL WHERE id = '00000000-0000-4000-8000-0000000000df'",
			nil, postgres.ErrNotFound},
		{"a resource fence another work took",
			"UPDATE codename.resource_fences SET fence_token = fence_token + 1 WHERE resource_id = '" + connectorService + "'",
			"UPDATE codename.resource_fences SET fence_token = fence_token - 1 WHERE resource_id = '" + connectorService + "'",
			nil, postgres.ErrNotFound},
		{"an application generation after the proposal",
			"UPDATE codename.applications SET generation = generation + 1 WHERE id = '" + connectorApp + "'",
			"UPDATE codename.applications SET generation = generation - 1 WHERE id = '" + connectorApp + "'",
			errcode.WORK001, postgres.ErrNotFound},
	} {
		lab.exec(change.apply)
		_, proposed := lab.probe()
		signed := lab.signable(0)
		lab.exec(change.revert)
		if !errors.Is(proposed, change.worker) || !errors.Is(signed, change.signer) {
			t.Fatalf("%s: worker %v, signer %v; want %v, %v", change.name, proposed, signed, change.worker, change.signer)
		}
	}
	t.Run("ApprovedRollback", func(t *testing.T) { lab.checkApprovedRollback(t) })

	t.Run("ConnectorReplacement", testConnectorReplacement)

	// The labels a placement requires come from the revision the API approved,
	// in key order, to the worker and the signer alike. A require that is not
	// an object of label values stops both.
	scheduling := func(value string) {
		lab.exec(`UPDATE codename.revisions SET immutable_spec = jsonb_set(immutable_spec, '{placements,0,scheduling}', $1::jsonb)
WHERE id = $2`, value, ledgerRevision)
	}
	// The application's current specification no longer decides the labels of
	// a revision deployed before it changed.
	lab.exec(`UPDATE codename.applications SET spec = jsonb_set(revision.immutable_spec, '{placements,0,scheduling}',
	'{"require":{"kubernetes.io/os":"windows"}}') FROM codename.revisions AS revision
WHERE revision.id = $1 AND applications.id = revision.application_id`, ledgerRevision)
	scheduling(`{"require":{"kubernetes.io/os":"linux","example.test/zone":"edge"}}`)
	labels := []runtime.KubernetesNodeLabel{{Key: "example.test/zone", Value: "edge"}, {Key: "kubernetes.io/os", Value: "linux"}}
	labelled, err := lab.probe()
	var approved postgres.KubernetesStepEvidence
	lab.sign(0, func(tx *postgres.SigningStepTx) error {
		var err error
		approved, err = tx.KubernetesEvidence(lab.ctx)
		return err
	})
	if err != nil || !slices.Equal(labelled.RequiredNodeLabels, labels) || !slices.Equal(approved.RequiredNodeLabels, labels) {
		t.Fatalf("required node labels: worker %+v, %v; signer %+v", labelled.RequiredNodeLabels, err, approved.RequiredNodeLabels)
	}
	for _, malformed := range []string{`{"require":"kubernetes.io/os=linux"}`, `{"require":{"kubernetes.io/os":1}}`, `{"require":null}`} {
		scheduling(malformed)
		_, proposed := lab.probe()
		signed := lab.signable(0)
		if !errors.Is(proposed, errcode.RUN001) || !errors.Is(signed, errcode.RUN001) {
			t.Fatalf("scheduling %s: worker %v, signer %v", malformed, proposed, signed)
		}
	}
	lab.exec(`UPDATE codename.revisions SET immutable_spec = immutable_spec #- '{placements,0,scheduling}' WHERE id = $1`, ledgerRevision)

	// A return of the selector describes the revision it returns to as an
	// earlier release approved that revision, to the worker and the signer
	// alike, under the guards of an approved revision.
	previous, previousArtifact := newFixtureID(t), newFixtureID(t)
	previousImage := sha256.Sum256([]byte("previous connector image"))
	execute(t, lab.ctx, lab.admin, strings.NewReplacer("RELEASE_PLAN", newFixtureID(t).String(), "RELEASE_OPERATION", newFixtureID(t).String(),
		"RELEASE_REVISION", previous.String(), "RELEASE_GENERATION", "1", "IMG_HEX", hex.EncodeToString(previousImage[:])).
		Replace(read(t, "../docker/k3s_product_release.sql")))
	lab.exec(`INSERT INTO codename.artifact_submissions (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
SELECT org_id,project_id,environment_id,application_id,$1,registry_id,$2,platforms FROM codename.artifact_submissions
WHERE id = '00000000-0000-4000-8000-0000000001c7'`, previousArtifact, previousImage[:])
	lab.exec(`UPDATE codename.revision_artifacts SET artifact_id = $1 WHERE revision_id = $2`, previousArtifact, previous)
	lab.exec(`UPDATE codename.revisions SET immutable_spec = jsonb_set(immutable_spec, '{placements,0,scheduling}',
	'{"require":{"example.test/zone":"edge"}}') WHERE id = $1`, previous)
	placedBySigner := func(revision ports.ID) (postgres.PlacedRevision, error) {
		var placed postgres.PlacedRevision
		err := lab.signer.InSigningStep(lab.ctx, lab.installation, lab.step(0), func(tx *postgres.SigningStepTx) error {
			var err error
			placed, err = tx.PlacedRevision(lab.ctx, evidence, revision)
			return err
		})
		return placed, err
	}
	edge := []runtime.KubernetesNodeLabel{{Key: "example.test/zone", Value: "edge"}}
	step, proposed := lab.returning(previous)
	placed, signed := placedBySigner(previous)
	if proposed != nil || signed != nil || step.Revision != previous || step.ImageDigest != previousImage || step.Port != 80 ||
		step.Repository != want.Repository || !slices.Equal(step.RequiredNodeLabels, edge) || step.Generation != want.Generation ||
		placed.ID != previous || placed.ImageDigest != previousImage || placed.Port != 80 || placed.Repository != want.Repository ||
		!slices.Equal(placed.RequiredNodeLabels, edge) {
		t.Fatalf("return of the selector: worker %+v, %v; signer %+v, %v", step, proposed, placed, signed)
	}
	pinned := `UPDATE codename.revisions SET immutable_spec = jsonb_set(immutable_spec, '{source,image}', to_jsonb($1::text)) WHERE id = $2`
	lab.exec(pinned, want.Repository+"@sha256:"+strings.Repeat("0", 64), previous)
	_, proposed = lab.returning(previous)
	_, signed = placedBySigner(previous)
	lab.exec(pinned, want.Repository+"@sha256:"+hex.EncodeToString(previousImage[:]), previous)
	if !errors.Is(proposed, errcode.WORK001) || !errors.Is(signed, postgres.ErrNotFound) {
		t.Fatalf("a revision pinned to another image: worker %v, signer %v", proposed, signed)
	}
	unknown := newFixtureID(t)
	_, proposed = lab.returning(unknown)
	if _, signed = placedBySigner(unknown); !errors.Is(proposed, errcode.WORK001) || !errors.Is(signed, postgres.ErrNotFound) {
		t.Fatalf("an unknown revision: worker %v, signer %v", proposed, signed)
	}

	history := func(before uint64, operation ports.ID) []postgres.ConnectorIntent {
		var rows []postgres.ConnectorIntent
		lab.sign(0, func(tx *postgres.SigningStepTx) error {
			var err error
			rows, err = tx.ConnectorIntents(lab.ctx, evidence, operation, before, 10)
			return err
		})
		return rows
	}
	if rows := history(evidence.Fence+1, ports.ID{}); len(rows) != 1 || rows[0].Operation != mustID(t, ledgerOperation) ||
		rows[0].Agent != agent || rows[0].Step != 0 || rows[0].Fence != 1 || rows[0].Trust != 1 || rows[0].Enrollment != 2 ||
		!bytes.Equal(rows[0].Input, prepare) || rows[0].Phase != "" || rows[0].SigningBytes != nil {
		t.Fatalf("signed connector work without a report = %+v", rows)
	}
	if rows := history(evidence.Fence, ports.ID{}); len(rows) != 0 {
		t.Fatalf("history includes the fence it pages before: %+v", rows)
	}
	if rows := history(evidence.Fence+1, newFixtureID(t)); len(rows) != 0 {
		t.Fatalf("history of another operation lists this one: %+v", rows)
	}
	lab.receipt(prepare, "Accepted", 1, 0, []byte("accepted report"))
	if _, err := lab.pending(); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("answered work is still pending for the connector: %v", err)
	}
	if rows := history(evidence.Fence+1, ports.ID{}); len(rows) != 1 || rows[0].Phase != "" {
		t.Fatalf("an accepted report settled the work: %+v", rows)
	}
	completed := []byte("completed report")
	lab.receipt(prepare, "Completed", 2, 1, completed)
	if rows := history(evidence.Fence+1, ports.ID{}); len(rows) != 1 || rows[0].Phase != "Completed" ||
		!bytes.Equal(rows[0].SigningBytes, completed) || len(rows[0].Signature) != ed25519.SignatureSize {
		t.Fatalf("connector history after the completed report = %+v", rows)
	}

	// A retirement takes the next fence once the node settled the work before
	// it, and is not a selector work of the history.
	retire := []byte("connector retirement")
	_, err = lab.propose(1, work.ActionRetireRevision, retire)
	require(t, err)
	var retirement postgres.KubernetesStepEvidence
	lab.sign(1, func(tx *postgres.SigningStepTx) error {
		var err error
		if retirement, err = tx.KubernetesEvidence(lab.ctx); err != nil {
			return err
		}
		return tx.StoreSignature(lab.ctx, 1, "work-test", signature)
	})
	if !retirement.Retire || retirement.Fence != 2 || !bytes.Equal(retirement.Input, retire) {
		t.Fatalf("retirement evidence = %+v", retirement)
	}
	if rows := history(retirement.Fence+1, ports.ID{}); len(rows) != 1 || rows[0].Fence != 1 {
		t.Fatalf("connector history lists the retirement: %+v", rows)
	}

	observed := func(limit int32) []string {
		var reports []string
		lab.sign(1, func(tx *postgres.SigningStepTx) error {
			stored, err := tx.ConnectorObservations(lab.ctx, evidence, limit)
			for _, row := range stored {
				if len(row.Signature) != ed25519.SignatureSize {
					t.Fatalf("connector observation %q has a %d byte signature", row.SigningBytes, len(row.Signature))
				}
				reports = append(reports, string(row.SigningBytes))
			}
			return err
		})
		slices.Sort(reports)
		return reports
	}
	if reports := observed(9); len(reports) != 0 {
		t.Fatalf("observations before any report: %q", reports)
	}
	lab.exec(stranger("now()"))
	now := time.Now().UTC()
	lab.observe(connectorAgent, connectorService, 1, now.Add(-2*time.Minute), []byte("older report"))
	lab.observe(connectorAgent, connectorService, 2, now.Add(-time.Minute), []byte("latest report"))
	lab.observe(connectorAgent, ledgerRevision, 3, now, []byte("report of another resource"))
	lab.observe(strangerAgent, connectorService, 1, now, []byte("report of the target's former connector"))
	if reports := observed(9); !slices.Equal(reports, []string{"latest report", "older report"}) {
		t.Fatalf("connector observations = %q", reports)
	}
	if reports := observed(1); len(reports) != 1 {
		t.Fatalf("connector observations past the limit = %q", reports)
	}

	// The session is the one the signer admitted for the identity's current
	// trust and enrollment generations, with the journal counter it last
	// acknowledged in them.
	session := func(enrollment uint64) (ports.ID, uint64, uint64, error) {
		var active ports.ID
		var counter, floor uint64
		err := lab.signer.InSigningStep(lab.ctx, lab.installation, lab.step(1), func(tx *postgres.SigningStepTx) error {
			var err error
			candidate := evidence
			candidate.Enrollment = enrollment
			active, counter, floor, err = tx.ObservationFloor(lab.ctx, candidate)
			return err
		})
		return active, counter, floor, err
	}
	if _, _, _, err := session(2); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("session before admission: %v", err)
	}
	admitted := newFixtureID(t)
	lab.exec(`INSERT INTO codename.agent_progress_checkpoints (org_id,agent_id,enrollment_generation,trust_generation,
journal_instance,counter,journal_digest,active_session_id,observed_at) VALUES ($1,$2,2,1,$3,7,sha256(''::bytea),$4,now())`,
		observationOrg, connectorAgent, newFixtureID(t).String(), admitted.String())
	if active, counter, floor, err := session(2); err != nil || active != admitted || counter != 7 || floor != 0 {
		t.Fatalf("admitted session = %s at %d, %v; want %s at 7", active, counter, err, admitted)
	}
	if _, _, _, err := session(1); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("session of an earlier enrollment: %v", err)
	}
	lab.exec("UPDATE codename.agent_progress_checkpoints SET observation_heartbeat_sequence=20 WHERE agent_id=$1", connectorAgent)
	const watermark = `INSERT INTO codename.agent_observation_watermarks
(org_id,agent_id,session_id,heartbeat_sequence,resource_id,observation_sequence,validated_at)
VALUES ($1,$2,$3,20,$4,$5,now())`
	lab.exec(watermark, observationOrg, connectorAgent, admitted, service, 18)
	if _, _, floor, err := session(2); err != nil || floor != 18 {
		t.Fatalf("legacy connector readiness floor = %d, %v", floor, err)
	}
	lab.exec(watermark, observationOrg, connectorAgent, admitted, work.ConnectorCandidateWatermark(service, revision), 16)
	if _, _, floor, err := session(2); err != nil || floor != 16 {
		t.Fatalf("prepared revision readiness floor = %d, %v", floor, err)
	}

	revoked, unactivated, earlier := lab.newKey(), lab.newKey(), lab.newKey()
	lab.certify(lab.public, 2, true, false)
	lab.certify(revoked, 2, true, true)
	lab.certify(unactivated, 2, false, false)
	lab.certify(earlier, 1, true, false)
	var keys [][ed25519.PublicKeySize]byte
	lab.sign(1, func(tx *postgres.SigningStepTx) error {
		var err error
		keys, err = tx.CertifiedKeys(lab.ctx, agent, 1, 2)
		return err
	})
	if len(keys) != 1 || keys[0] != [ed25519.PublicKeySize]byte(lab.public) {
		t.Fatalf("certified keys = %x", keys)
	}
}

func testConnectorReplacement(t *testing.T) {
	lab := newConnectorLedger(t)
	_, err := lab.propose(0, work.ActionEnsureRevision, []byte("connector prepare"))
	require(t, err)
	require(t, lab.signable(0))

	var unique *pgconn.PgError
	if _, err := lab.admin.Exec(lab.ctx, stranger("NULL")); !errors.As(err, &unique) || unique.Code != "23505" ||
		unique.ConstraintName != "agents_one_live_connector_per_target" {
		t.Fatalf("a second live connector on the target was stored: %v", err)
	}
	lab.exec("UPDATE codename.agents SET revoked_at = now() WHERE id = '" + connectorAgent + "'")
	_, proposed := lab.probe()
	signed := lab.signable(0)
	if !errors.Is(proposed, errcode.WORK001) || !errors.Is(signed, postgres.ErrNotFound) {
		t.Fatalf("a revoked connector: worker %v, signer %v", proposed, signed)
	}
	lab.exec(stranger("NULL"))
	replacement, proposed := lab.probe()
	signed = lab.signable(0)
	if proposed != nil || replacement.Agent != mustID(t, strangerAgent) || !errors.Is(signed, postgres.ErrNotFound) {
		t.Fatalf("a replaced connector: worker %+v, %v; signer %v", replacement, proposed, signed)
	}
}

func newConnectorLedger(t *testing.T) *connectorLedger {
	t.Helper()
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	dsns := provision(t, ctx, admin, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	rootDER, rootKey, err := pki.CreateRoot(time.Now().UTC().Add(-time.Hour), 4*time.Hour)
	require(t, err)
	lab := &connectorLedger{t: t, ctx: ctx, admin: admin, installation: mustID(t, observationInstallation),
		org: mustID(t, observationOrg), holder: newFixtureID(t), image: sha256.Sum256([]byte("connector image")), dsns: dsns}
	lab.authority, err = pki.New(rootDER, rootKey)
	require(t, err)
	lab.public = lab.newKey()
	image := hex.EncodeToString(lab.image[:])
	execute(t, ctx, admin, strings.NewReplacer("KEY_HEX", hex.EncodeToString(lab.public), "WORKLOAD_NS", "ledger-workload",
		"GATEWAY_NS", "ledger-gateway", "REPO", "docker.io/traefik/whoami", "IMG_HEX", image).Replace(read(t, "../docker/k3s_product_seed.sql")))
	execute(t, ctx, admin, `
INSERT INTO codename.human_sessions (id,user_id,session_mac,credential_generation,trust_generation,authenticated_at,recent_mfa_at,last_seen_at,expires_at)
VALUES ('00000000-0000-4000-8000-0000000000df','00000000-0000-4000-8000-0000000000a1',sha256('session'::bytea),1,1,
        now()-interval '2 seconds',now()-interval '2 seconds',now()-interval '2 seconds',now()+interval '1 hour');
UPDATE codename.installations SET issuance_locked = false, bootstrapped_at = now();
INSERT INTO codename.registry_accounts (org_id,id,name,origin,repository)
VALUES ('`+observationOrg+`','`+strangerRegistry+`','stranger-registry','https://docker.io','traefik/stranger');`)
	execute(t, ctx, admin, strings.NewReplacer("RELEASE_PLAN", ledgerPlan, "RELEASE_OPERATION", ledgerOperation,
		"RELEASE_REVISION", ledgerRevision, "RELEASE_GENERATION", "1", "IMG_HEX", image).Replace(read(t, "../docker/k3s_product_release.sql")))
	lab.certify(lab.public, 2, true, false)
	lab.worker, err = postgres.OpenWorker(ctx, dsns["worker"], lab.installation, 1, postgres.DefaultLeaseTTL)
	require(t, err)
	t.Cleanup(lab.worker.Close)
	lab.signer, err = postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	t.Cleanup(lab.signer.Close)
	return lab
}

func (lab *connectorLedger) step(n work.StepNumber) ports.StepKey {
	return ports.StepKey{OrganizationID: lab.org, OperationID: ports.OperationID(mustID(lab.t, ledgerOperation)), Step: n,
		HolderID: lab.holder, TrustGeneration: 1}
}

// probe reads the connector step the worker would propose, without recording it.
func (lab *connectorLedger) checkApprovedRollback(t *testing.T) {
	t.Helper()
	prefix := "UPDATE codename.change_plans SET action='planReleaseRollback', typed_input="
	plan := func(fields string) {
		lab.exec(prefix + fields + " WHERE id='" + ledgerPlan + "'")
	}
	op := "UPDATE codename.operations SET action="
	lab.exec(op + "'planReleaseRollback' WHERE id='" + ledgerOperation + "'")
	defer lab.exec(op + "'planAppDeploy' WHERE id='" + ledgerOperation + "'")
	defer lab.exec("UPDATE codename.change_plans SET action='planAppDeploy', typed_input=" +
		"jsonb_build_object('placementRefs',jsonb_build_array('" + connectorPlacement + "'),'revisionRef','" + ledgerRevision + "') WHERE id='" + ledgerPlan + "'")
	for _, tc := range []struct {
		name, placement, revision string
		allowed                   bool
	}{
		{"selected revision", connectorPlacement, ledgerRevision, true},
		{"default release revision", connectorPlacement, "", true},
		{"different placement", connectorApp, ledgerRevision, false},
		{"different revision", connectorPlacement, connectorApp, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := "jsonb_build_object('placementRef','" + tc.placement + "')"
			if tc.revision != "" {
				fields += " || jsonb_build_object('revisionRef','" + tc.revision + "')"
			}
			plan(fields)
			proposed, workerErr := lab.probe()
			signerErr := lab.signable(0)
			if tc.allowed {
				require(t, errors.Join(workerErr, signerErr))
				if proposed.Revision != mustID(t, ledgerRevision) {
					t.Fatalf("worker loaded the wrong rollback revision: %s", proposed.Revision)
				}
			} else if !errors.Is(workerErr, errcode.WORK001) || !errors.Is(signerErr, postgres.ErrNotFound) {
				t.Fatalf("unapproved rollback: worker=%v signer=%v", workerErr, signerErr)
			}
		})
	}
}

func (lab *connectorLedger) probe() (postgres.KubernetesStep, error) {
	return lab.returning(ports.ID{})
}

// returning reads the step the worker would propose to return the selector to
// revision, without recording it.
func (lab *connectorLedger) returning(revision ports.ID) (postgres.KubernetesStep, error) {
	var seen postgres.KubernetesStep
	_, err := lab.worker.PrepareKubernetesStep(lab.ctx, lab.step(0), mustID(lab.t, connectorPlacement), revision, work.ActionEnsureRevision,
		func(step postgres.KubernetesStep) ([]byte, work.Digest, error) {
			seen = step
			return nil, work.Digest{}, errLedgerProbe
		})
	if errors.Is(err, errLedgerProbe) {
		return seen, nil
	}
	return postgres.KubernetesStep{}, err
}

func (lab *connectorLedger) propose(step work.StepNumber, action work.ActionKind, input []byte) (ports.LeaseFence, error) {
	return lab.worker.PrepareKubernetesStep(lab.ctx, lab.step(step), mustID(lab.t, connectorPlacement), ports.ID{}, action,
		func(postgres.KubernetesStep) ([]byte, work.Digest, error) { return input, sha256.Sum256(input), nil })
}

func (lab *connectorLedger) sign(step work.StepNumber, run func(*postgres.SigningStepTx) error) {
	lab.t.Helper()
	require(lab.t, lab.signer.InSigningStep(lab.ctx, lab.installation, lab.step(step), run))
}

// signable reads what the signer needs before it signs a connector step: the
// approved evidence and the connector's live identity.
func (lab *connectorLedger) signable(step work.StepNumber) error {
	return lab.signer.InSigningStep(lab.ctx, lab.installation, lab.step(step), func(tx *postgres.SigningStepTx) error {
		evidence, err := tx.KubernetesEvidence(lab.ctx)
		if err != nil {
			return err
		}
		_, err = tx.Agent(evidence.Agent).Identity(lab.ctx)
		return err
	})
}

// pending reads the signed work the gateway would hand to the connector session.
func (lab *connectorLedger) pending() (postgres.KubernetesStepEvidence, error) {
	var evidence postgres.KubernetesStepEvidence
	scope := postgres.AgentScope{Installation: lab.installation, Org: lab.org, Agent: mustID(lab.t, connectorAgent)}
	err := lab.signer.InAgentTx(lab.ctx, scope, false, func(tx *postgres.AgentTx) error {
		identity, err := tx.Identity(lab.ctx)
		if err != nil {
			return err
		}
		step, err := tx.PendingWork(lab.ctx, identity)
		if err != nil {
			return err
		}
		evidence, err = step.KubernetesEvidence(lab.ctx)
		return err
	})
	return evidence, err
}

// receipt stores a node report for the first attempt of the PREPARE step.
func (lab *connectorLedger) receipt(input []byte, phase string, counter, observed uint64, report []byte) {
	digest := sha256.Sum256(input)
	lab.exec(`INSERT INTO codename.work_receipts (org_id, operation_id, step_no, work_digest, sequence_no, attempt, agent_id, target_id,
phase, observed_generation, report_counter, report_content_digest, report_digest, report_signing_bytes, report_key_id, report_signature)
VALUES ($1,$2,0,$3,1,1,$4,$5,$6,$7,$8,sha256($9::bytea),sha256($9::bytea),$9,'connector-key',$10)`,
		observationOrg, ledgerOperation, digest[:], connectorAgent, connectorTarget, phase, int64(observed), int64(counter), report,
		bytes.Repeat([]byte{9}, ed25519.SignatureSize))
}

func (lab *connectorLedger) observe(agent, resource string, sequence int64, at time.Time, report []byte) {
	lab.exec(`INSERT INTO codename.resource_observations (org_id, target_id, agent_id, observation_seq, observed_at, trust_generation,
observation, report_counter, report_content_digest, report_digest, report_signing_bytes, report_key_id, report_signature)
VALUES ($1,$2,$3,$4::bigint,$5,1,jsonb_build_object('resource_id', $6::text),$4::bigint,sha256($7::bytea),sha256($7::bytea),$7,'connector-key',$8)`,
		observationOrg, connectorTarget, agent, sequence, at, resource, report, bytes.Repeat([]byte{9}, ed25519.SignatureSize))
}

// certify stores a certificate the installation issued for a connector key.
func (lab *connectorLedger) certify(key ed25519.PublicKey, enrollment work.Generation, activated, revoked bool) {
	lab.t.Helper()
	lab.certifyAgent(connectorAgent, key, enrollment, activated, revoked)
}

func (lab *connectorLedger) certifyAgent(agent string, key ed25519.PublicKey, enrollment work.Generation, activated, revoked bool) {
	lab.t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	issued, _, err := lab.authority.Issue(ports.PeerIdentity{InstallationID: lab.installation, OrganizationID: lab.org,
		AgentID: mustID(lab.t, agent), TargetID: mustID(lab.t, connectorTarget)}, enrollment, 1,
		[ed25519.PublicKeySize]byte(key), now.Add(-time.Minute), now.Add(time.Hour))
	require(lab.t, err)
	chain, err := x509.ParseCertificates(issued.ChainDER)
	require(lab.t, err)
	lab.exec(`INSERT INTO codename.agent_certificates (org_id, agent_id, serial, trust_generation, enrollment_generation,
certificate_chain_der, issued_at, expires_at, activated_at, revoked_at)
VALUES ($1,$2,$3,1,$4,$5,$6,$7,CASE WHEN $8::boolean THEN now() END,CASE WHEN $9::boolean THEN now() END)`,
		observationOrg, agent, chain[0].SerialNumber.Bytes(), int64(enrollment), issued.ChainDER,
		chain[0].NotBefore, chain[0].NotAfter, activated, revoked)
}

func (lab *connectorLedger) newKey() ed25519.PublicKey {
	lab.t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require(lab.t, err)
	return public
}

func (lab *connectorLedger) exec(sql string, args ...any) {
	lab.t.Helper()
	_, err := lab.admin.Exec(lab.ctx, sql, args...)
	require(lab.t, err)
}
