package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const edgeSigningWindow = 45 * time.Second

func (store *Store) PrepareEdgeWork(ctx context.Context, fence ports.LeaseFence, proposed EdgeWork, encode DirectRouteEncoder) error {
	if !validEdgeFence(fence) {
		return errcode.REQ006
	}
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		step, err := store.lockStep(ctx, q, fence.Key)
		if err != nil {
			return err
		}
		if !sameLease(step, fence) || step.AgentID.Bytes != proposed.Binding.Agent || step.TargetID.Bytes != proposed.Binding.Target {
			return ErrFenceLost
		}
		source, err := loadEdgeWorkSource(ctx, tx, store.installation, fence.Key)
		if err != nil {
			return err
		}
		fresh, err := source.proposedWork(ctx, tx, store.installation, fence.Key, encode)
		if err != nil || fresh.Binding != proposed.Binding || !bytes.Equal(fresh.CanonicalInput, proposed.CanonicalInput) {
			return errcode.ROUTE002
		}
		return insertEdgeIntent(ctx, tx, fresh, fence, source.credentialExpiry)
	})
}

func insertEdgeIntent(ctx context.Context, tx pgx.Tx, fresh EdgeWork, fence ports.LeaseFence, credentialExpiry time.Time) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	expires := earliestEdgeTime(now.Add(edgeSigningWindow), fence.ExpiresAt, credentialExpiry).Truncate(time.Microsecond)
	if !expires.After(now) {
		return ErrFenceLost
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	e := fresh.Binding
	if err := lockTransitionResource(ctx, tx, e.Organization, e.Target, e.Route); err != nil {
		return err
	}
	org, target, route := postgresID(e.Organization), postgresID(e.Target), postgresID(e.Route)
	result, err := tx.Exec(ctx, `INSERT INTO resource_fences
		(org_id,target_id,resource_id,resource_generation,fence_token,work_digest)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (org_id,target_id,resource_id) DO UPDATE SET resource_generation=excluded.resource_generation,
			fence_token=excluded.fence_token,work_digest=excluded.work_digest
		WHERE resource_fences.resource_generation < excluded.resource_generation
		   OR (resource_fences.resource_generation=excluded.resource_generation
		       AND (resource_fences.fence_token<excluded.fence_token OR
		            (resource_fences.fence_token=excluded.fence_token AND resource_fences.work_digest=excluded.work_digest)))`,
		org, target, route, signedStepGeneration(uint64(e.Generation)), signedStepGeneration(uint64(e.Fence)), fence.WorkDigest[:])
	if err != nil {
		return databaseError("could not fence edge route", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.ROUTE002
	}
	_, err = tx.Exec(ctx, `INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,
		resource_id,resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
		policy_generation,enrollment_generation,trust_generation,lease_fence)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'edge',$8,$9,$10,$11,$12,$20,$13,$14,$15,$16,$17,$18,$19)
		ON CONFLICT (org_id,operation_id,step_no,sequence_no) DO NOTHING`,
		org, postgresID(e.Operation), signedStepNumber(uint32(e.Step)), signedStepNumber(fence.Attempt), signedStepNumber(fence.Attempt),
		target, postgresID(e.Agent), route, signedStepGeneration(uint64(e.Generation)), signedStepGeneration(uint64(e.Fence)), fence.WorkDigest[:], nonce[:],
		fresh.CanonicalInput, now, expires, signedStepGeneration(uint64(e.Policy)), signedStepGeneration(uint64(e.Enrollment)),
		signedStepGeneration(uint64(e.Trust)), signedStepGeneration(uint64(fence.Token)), fresh.authorizedAction())
	return databaseError("could not prepare signed edge intent", err)
}

func earliestEdgeTime(times ...time.Time) time.Time {
	value := times[0]
	for _, other := range times[1:] {
		if other.Before(value) {
			value = other
		}
	}
	return value
}

type EdgeSigningIntent struct {
	Work                EdgeWork
	Fence               ports.LeaseFence
	IssuedAt, ExpiresAt time.Time
	Nonce               [32]byte
	KeyID               string
	Signature           []byte
}

type EdgeSignedIntent struct {
	Envelope  ports.SignedEnvelope
	Signature []byte
}

// SignEdgeWork provides a signer-role transaction with independent API evidence.
func (store *Store) SignEdgeWork(ctx context.Context, installation work.ID, step ports.ApprovedStepRef,
	public [ed25519.PublicKeySize]byte, encode DirectRouteEncoder, verify func(DirectRouteBackend, time.Time) error,
	checkBaseline func(context.Context, *SigningStepTx, ManagedStepEvidence) (work.Digest, error), sign func(EdgeSigningIntent) (EdgeSignedIntent, error)) (ports.SignedEnvelope, error) {
	if store.role != Signer || installation == (work.ID{}) || sign == nil || encode == nil || verify == nil || checkBaseline == nil || step.Key != step.Fence.Key || !validEdgeFence(step.Fence) {
		return ports.SignedEnvelope{}, errcode.AGENT003
	}
	var result ports.SignedEnvelope
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(step.Key.OrganizationID), InstallationID: postgresID(installation),
		}); err != nil {
			return databaseError("could not bind edge signing scope", err)
		}
		if err := q.ShareTrustLock(ctx, postgresID(installation)); err != nil {
			return databaseError("could not lock edge signing trust", err)
		}
		if err := lockNodeRevocation(ctx, tx, step.Key.OrganizationID, false); err != nil {
			return err
		}
		source, err := loadEdgeWorkSource(ctx, tx, installation, step.Key)
		if err != nil {
			return err
		}
		approved, err := source.work(installation, step.Key)
		if err != nil {
			return errcode.AGENT003
		}
		stepTx := &SigningStepTx{tx: tx, installation: installation, key: step.Key}
		intent, err := verifyDirectRouteIntent(ctx, stepTx, source, approved, step.Fence, encode, verify, checkBaseline)
		if err != nil {
			return err
		}
		result, err = signEdgeIntent(ctx, tx, intent, public, sign)
		if err != nil || len(intent.Signature) != 0 {
			return err
		}
		return stepTx.recordTransitionUse(ctx, uint64(step.Fence.Attempt))
	})
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	return result, nil
}

func verifyDirectRouteIntent(ctx context.Context, tx *SigningStepTx, source edgeWorkSource, approved EdgeWork,
	lease ports.LeaseFence, encode DirectRouteEncoder, verify func(DirectRouteBackend, time.Time) error,
	checkBaseline func(context.Context, *SigningStepTx, ManagedStepEvidence) (work.Digest, error),
) (EdgeSigningIntent, error) {
	binding := approved.Binding
	if err := lockAgentReceipts(ctx, tx.tx, binding.Organization, binding.Agent); err != nil {
		return EdgeSigningIntent{}, err
	}
	// A persisted envelope is already authorized. Revalidation only grants a new signature.
	stored := approved
	stored.CanonicalInput = nil
	intent, err := loadEdgeSigningIntent(ctx, tx.tx, stored, lease, source.credentialExpiry)
	if err != nil || len(intent.Signature) != 0 {
		return intent, err
	}
	expected, err := directRouteBaseline(ctx, tx, source, binding, lease, checkBaseline)
	if err != nil {
		return EdgeSigningIntent{}, err
	}
	approved, err = bindDirectRouteBackends(ctx, tx.tx, tx.key, approved, expected, encode, verify)
	if err != nil {
		return EdgeSigningIntent{}, err
	}
	if err := lockTransitionResource(ctx, tx.tx, binding.Organization, binding.Target, binding.Route); err != nil {
		return EdgeSigningIntent{}, err
	}
	proposed, err := adoptedRouteDigest(ctx, tx.tx, binding.Organization, directRouteShift(binding))
	if err != nil || proposed != expected {
		return EdgeSigningIntent{}, errcode.RUN002
	}
	return loadEdgeSigningIntent(ctx, tx.tx, approved, lease, source.credentialExpiry)
}

func directRouteBaseline(ctx context.Context, tx *SigningStepTx, source edgeWorkSource, binding ports.EdgeWorkBinding,
	lease ports.LeaseFence, check func(context.Context, *SigningStepTx, ManagedStepEvidence) (work.Digest, error),
) (work.Digest, error) {
	var adopted bool
	err := tx.tx.QueryRow(ctx, `SELECT EXISTS (
	SELECT FROM transition_adoptions WHERE (org_id,target_id,resource_id)=($1,$2,$3) AND previous_fence<$4
)`, postgresID(binding.Organization), postgresID(binding.Target), postgresID(binding.Route),
		signedStepGeneration(uint64(binding.Fence))).Scan(&adopted)
	if err != nil || !adopted {
		return work.Digest{}, databaseError("could not check direct route adoption", err)
	}
	digest, err := check(ctx, tx, ManagedStepEvidence{Project: binding.Project, Environment: binding.Environment,
		Application: source.app.Bytes, Lease: lease, Fence: uint64(binding.Fence), Shift: directRouteShift(binding)})
	if err == nil && binding.Profile != source.from {
		err = unavailableAdoption(digest)
	}
	return digest, err
}

func loadEdgeSigningIntent(ctx context.Context, tx pgx.Tx, approved EdgeWork, f ports.LeaseFence, credentialExpiry time.Time) (EdgeSigningIntent, error) {
	e := approved.Binding
	var issued, expires time.Time
	var raw, nonce, signature []byte
	var previousKey string
	err := tx.QueryRow(ctx, `
		SELECT p.issued_at,p.expires_at,p.canonical_input,p.nonce,coalesce(s.key_id,''),s.signature
		FROM step_signing_intents p
		JOIN operation_steps l USING (org_id,operation_id,step_no)
		JOIN resource_fences r ON (r.org_id,r.target_id,r.resource_id,r.resource_generation,r.fence_token,r.work_digest)
			=(p.org_id,p.target_id,p.resource_id,p.resource_generation,p.resource_fence,p.work_digest)
		LEFT JOIN signed_envelopes s ON (s.org_id,s.operation_id,s.step_no,s.sequence_no)
			=(p.org_id,p.operation_id,p.step_no,p.sequence_no)
		WHERE p.org_id=$1 AND p.operation_id=$2 AND p.step_no=$3 AND p.attempt=$4 AND p.lease_fence=$5
		  AND l.lease_holder=$6 AND l.attempt=p.attempt AND l.lease_fence=p.lease_fence AND l.lease_expires_at=$7
		  AND p.target_id=$8 AND p.agent_id=$9 AND p.resource_id=$10 AND p.resource_generation=$11 AND p.resource_fence=$12
		  AND p.work_digest=$13 AND p.policy_generation=$14 AND p.enrollment_generation=$15 AND p.trust_generation=$16
		  AND p.sequence_no=p.attempt AND l.completed_at IS NULL AND p.authorized_action=$18 AND p.role='edge'
		  AND p.issued_at<=clock_timestamp() AND p.expires_at<=l.lease_expires_at AND p.expires_at>clock_timestamp()
		  AND p.expires_at<=$17 AND p.expires_at<=p.issued_at+interval '45 seconds'`,
		postgresID(e.Organization), postgresID(e.Operation), signedStepNumber(uint32(e.Step)), signedStepNumber(f.Attempt),
		signedStepGeneration(uint64(f.Token)), postgresID(f.Key.HolderID), f.ExpiresAt, postgresID(e.Target), postgresID(e.Agent),
		postgresID(e.Route), signedStepGeneration(uint64(e.Generation)), signedStepGeneration(uint64(e.Fence)),
		f.WorkDigest[:], signedStepGeneration(uint64(e.Policy)), signedStepGeneration(uint64(e.Enrollment)),
		signedStepGeneration(uint64(e.Trust)), credentialExpiry, approved.authorizedAction()).Scan(&issued, &expires, &raw, &nonce, &previousKey, &signature)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (len(nonce) != 32 || (approved.CanonicalInput != nil && !bytes.Equal(raw, approved.CanonicalInput))) {
		return EdgeSigningIntent{}, errcode.AGENT003
	}
	if err != nil {
		return EdgeSigningIntent{}, databaseError("could not read route signing intent", err)
	}
	approved.CanonicalInput = raw
	return EdgeSigningIntent{Work: approved, Fence: f, IssuedAt: issued, ExpiresAt: expires,
		Nonce: [32]byte(nonce), KeyID: previousKey, Signature: signature}, nil
}

func signEdgeIntent(ctx context.Context, tx pgx.Tx, intent EdgeSigningIntent, public [ed25519.PublicKeySize]byte,
	sign func(EdgeSigningIntent) (EdgeSignedIntent, error)) (ports.SignedEnvelope, error) {
	e := intent.Work.Binding
	if err := selectEdgeSigningKey(ctx, tx, &intent, public); err != nil {
		return ports.SignedEnvelope{}, err
	}
	result, err := sign(intent)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	if len(intent.Signature) == 0 {
		_, err = tx.Exec(ctx, `INSERT INTO signed_envelopes (org_id,operation_id,step_no,sequence_no,key_id,signature)
			VALUES ($1,$2,$3,$4,$5,$6)`, postgresID(e.Organization), postgresID(e.Operation),
			signedStepNumber(uint32(e.Step)), signedStepNumber(intent.Fence.Attempt), intent.KeyID, result.Signature)
		if err != nil {
			return ports.SignedEnvelope{}, databaseError("could not record signed edge work", err)
		}
	}
	return result.Envelope, nil
}

func selectEdgeSigningKey(ctx context.Context, tx pgx.Tx, intent *EdgeSigningIntent, public [ed25519.PublicKeySize]byte) error {
	if !intent.ExpiresAt.After(intent.IssuedAt) {
		return errcode.AGENT003
	}
	e := intent.Work.Binding
	err := tx.QueryRow(ctx, `SELECT key_id FROM trust_keys WHERE installation_id=$1 AND purpose='work-signing'
		AND public_key=$2 AND trust_generation=$3 AND revoked_at IS NULL
		AND not_before<=$4 AND expires_at>=$5 AND ($6='' OR key_id=$6) ORDER BY not_before DESC,key_id LIMIT 1`,
		postgresID(e.Installation), public[:], signedStepGeneration(uint64(e.Trust)),
		intent.IssuedAt, intent.ExpiresAt, intent.KeyID).Scan(&intent.KeyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.AGENT003
	}
	if err != nil {
		return databaseError("could not read work signing key", err)
	}
	return nil
}

func (store *Store) ResumeEdgeLease(ctx context.Context, key ports.StepKey, digest work.Digest) (ports.LeaseFence, error) {
	var fence ports.LeaseFence
	err := store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		step, err := store.lockStep(ctx, q, key)
		if err != nil {
			return err
		}
		if !step.LeaseLive || step.LeaseHolder.Bytes != key.HolderID || work.Digest(step.WorkDigest) != digest {
			return ErrLeaseBusy
		}
		if step.Attempt < 1 || step.LeaseFence < 1 {
			return ErrFenceLost
		}
		fence = ports.LeaseFence{
			Key: key, Token: work.ResourceFence(step.LeaseFence), Attempt: uint32(step.Attempt),
			ExpiresAt: step.LeaseExpiresAt.Time, WorkDigest: digest,
		}
		return nil
	})
	return fence, err
}
