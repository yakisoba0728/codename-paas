package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const enrollmentApproval = "approveEnrollment"

func (s *IdentityStore) ApproveEnrollment(ctx context.Context, scope ports.TenantScope, stepUp ports.StepUpAuthenticator,
	input ports.EnrollmentDecision) (ports.FleetEnrollment, error) {
	var result ports.FleetEnrollment
	if scope.Kind() != work.ScopeOrganization || scope.Subject().Kind() != model.SubjectHuman ||
		scope.Subject().ID() != input.Session.Subject {
		return result, errcode.AUTH002
	}
	if stepUp == nil || input.ID == (work.ID{}) || input.BaseGeneration < 1 ||
		input.Fingerprint == (work.Digest{}) || input.RequestDigest == (work.Digest{}) {
		return result, errcode.REQ006
	}
	intent := ports.ActionIntent{Action: enrollmentApproval, Digest: input.RequestDigest,
		Resource: ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: input.ID}}}
	replayDigest := scopedEnrollmentDigest(input.ID, input.RequestDigest)
	err := s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		if err := lockQuarantineOrganization(ctx, tx.(*tenantTx)); err != nil {
			return err
		}
		rows, err := NewPlanStore(s, nil).InTenant(tx)
		if err != nil {
			return err
		}
		bound := rows.(*planRows)
		access, trust, err := bound.access(ctx, scope.Subject(), intent.Resource)
		if err != nil {
			return err
		}
		if !access.MFA {
			return errcode.AUTH003
		}
		if err := s.approveEnrollmentOnce(ctx, tx, bound, stepUp, intent, input, trust, access.Generation, replayDigest); err != nil {
			return err
		}
		values, err := bound.queries.ReadFleetEnrollments(ctx, sqlgen.ReadFleetEnrollmentsParams{
			OrgID: bound.org(), ID: postgresID(input.ID), PageLimit: 1,
		})
		if err != nil {
			return databaseError("could not read approved enrollment", err)
		}
		if len(values) != 1 {
			return errcode.RES001
		}
		result = fleetEnrollment(values[0])
		return nil
	})
	return result, s.auditEnrollmentFailure(ctx, scope, enrollmentApproval, err)
}

func (s *IdentityStore) auditEnrollmentFailure(ctx context.Context, scope ports.TenantScope, action ports.Action, err error) error {
	code := errcode.Of(err)
	if err != nil && code != errcode.PLATFORM001 && code != errcode.PLATFORM002 {
		auditErr := s.AppendDenied(ctx, ports.DeniedAudit{
			AuditRecord: ports.AuditRecord{Action: action, SubjectID: scope.Subject().ID(),
				RequestID: ports.RequestIDFromContext(ctx), Code: string(code)}, AttemptedScope: scope.Ref(),
		})
		if auditErr != nil {
			return errcode.New(errcode.PLATFORM001, auditErr)
		}
	}
	return err
}

func scopedEnrollmentDigest(id work.ID, digest work.Digest) work.Digest {
	return sha256.Sum256(append(id[:], digest[:]...))
}

func (s *IdentityStore) approveEnrollmentOnce(ctx context.Context, tx ports.TenantTx, rows *planRows, stepUp ports.StepUpAuthenticator,
	intent ports.ActionIntent, input ports.EnrollmentDecision, trust, policyGeneration work.Generation, digest work.Digest) error {
	err := s.CheckTokenReplay(ctx, tx, enrollmentApproval, input.IdempotencyKey, digest)
	if errors.Is(err, errcode.APPROVAL003) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.recordEnrollmentApproval(ctx, tx, rows, stepUp, intent, input, trust, policyGeneration); err != nil {
		return err
	}
	return s.RecordTokenReplay(ctx, tx, enrollmentApproval, input.IdempotencyKey, digest, input.ID)
}

func (s *IdentityStore) recordEnrollmentApproval(ctx context.Context, tx ports.TenantTx, rows *planRows, stepUp ports.StepUpAuthenticator,
	intent ports.ActionIntent, input ports.EnrollmentDecision, trust, policyGeneration work.Generation) error {
	target := postgresID(input.ID)
	row, err := rows.queries.LockFleetEnrollment(ctx, sqlgen.LockFleetEnrollmentParams{OrgID: rows.org(), ID: target})
	if err != nil {
		return fleetLookupError(err)
	}
	if len(row.Fingerprint) != len(work.Digest{}) || !row.Submitted {
		return errcode.RES001
	}
	if row.Phase == "Expired" || !row.ExpiresAt.Time.After(time.Now()) {
		return errcode.PLAN002
	}
	if row.Generation != input.BaseGeneration || work.Generation(unsignedCounter(row.TrustGeneration)) != trust {
		return errcode.PLAN003
	}
	if row.Phase != "Pending" || row.RevokedAt.Valid || subtle.ConstantTimeCompare(row.Fingerprint, input.Fingerprint[:]) != 1 {
		return errcode.AGENT001
	}
	incident, expired, err := activeQuarantine(ctx, rows, row.AgentID, trust)
	if err != nil {
		return err
	}
	if incident != input.Incident || (incident != (work.ID{}) && !expired) {
		return errcode.PLAN003
	}
	receipt, err := stepUp.ConsumeInTx(ctx, tx, input.Session, intent, input.Proof)
	if err != nil {
		return err
	}
	if !row.ExpiresAt.Time.After(receipt.ConsumedAt) {
		return errcode.PLAN002
	}
	if incident != (work.ID{}) {
		if _, err := releaseQuarantine(ctx, rows, intent, row.AgentID.Bytes, incident, trust, policyGeneration,
			receipt, "agent.identity.quarantine.release"); err != nil {
			return err
		}
	}
	approver := postgresID(work.ID(input.Session.Subject))
	err = rows.queries.InsertFleetEnrollmentDecision(ctx, sqlgen.InsertFleetEnrollmentDecisionParams{
		OrgID: rows.org(), EnrollmentID: target, ApproverID: approver, MfaAt: timestamp(receipt.ConsumedAt),
		MfaChallengeID: postgresID(work.ID(receipt.ChallengeID)), CsrFingerprint: row.Fingerprint,
	})
	if err != nil {
		return databaseError("could not record enrollment evidence", err)
	}
	count, err := rows.queries.ApproveFleetEnrollment(ctx, sqlgen.ApproveFleetEnrollmentParams{
		OrgID: rows.org(), ID: target, Approver: approver, ApprovedAt: timestamp(receipt.ConsumedAt),
	})
	if err := affected("could not approve enrollment", count, err); err != nil {
		return err
	}
	return s.AppendInTx(ctx, tx, ports.AuditRecord{Action: enrollmentApproval,
		SubjectID: input.Session.Subject, RequestID: tx.Session().TraceID()})
}
