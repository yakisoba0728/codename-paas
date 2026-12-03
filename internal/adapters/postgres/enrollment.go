package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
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
		input.Fingerprint == (work.Digest{}) || input.RequestDigest == (work.Digest{}) || input.Intent == (work.Digest{}) {
		return result, errcode.REQ006
	}
	intent := ports.ActionIntent{Action: enrollmentApproval, Digest: input.Intent,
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
		access, trust, err := bound.enrollmentApprovalAccess(ctx, scope, intent.Resource)
		if err != nil {
			return err
		}
		if !access.MFA {
			return errcode.AUTH003
		}
		if err := s.approveEnrollmentOnce(ctx, tx, bound, stepUp, intent, input, trust, access.Generation, replayDigest); err != nil {
			return err
		}
		result, err = readApprovedFleetEnrollment(ctx, bound, input.ID)
		return err
	})
	return result, s.auditEnrollmentFailure(ctx, scope, enrollmentApproval, err)
}

func (s *IdentityStore) auditEnrollmentFailure(ctx context.Context, scope ports.TenantScope, action ports.Action, err error) error {
	code := errcode.Of(err)
	if err != nil && code != errcode.PLATFORM001 && code != errcode.PLATFORM002 {
		auditErr := s.AppendDenied(ctx, ports.DeniedAudit{
			AuditRecord: ports.AuditRecord{Action: action, SubjectID: scope.Subject().ID(),
				RequestID: ports.RequestIDFromContext(ctx), Code: string(code)}, Scope: scope,
		})
		if auditErr != nil {
			return errcode.New(errcode.PLATFORM001, auditErr)
		}
	}
	return err
}

func (bound *planRows) enrollmentApprovalAccess(ctx context.Context, scope ports.TenantScope,
	resource ports.ScopedResource) (policy.Access, work.Generation, error) {
	install := postgresID(scope.Ref().InstallationID)
	if err := bound.queries.BindInstallation(ctx, install); err != nil {
		return policy.Access{}, 0, err
	}
	if err := bound.queries.ShareTrustLock(ctx, install); err != nil {
		return policy.Access{}, 0, err
	}
	return bound.access(ctx, scope.Subject(), resource)
}

func readApprovedFleetEnrollment(ctx context.Context, rows *planRows, enrollment work.ID) (ports.FleetEnrollment, error) {
	values, err := rows.queries.ReadFleetEnrollments(ctx, sqlgen.ReadFleetEnrollmentsParams{
		OrgID: rows.org(), ID: postgresID(enrollment), PageLimit: 1,
	})
	if err != nil {
		return ports.FleetEnrollment{}, databaseError("could not read approved enrollment", err)
	}
	if len(values) != 1 {
		return ports.FleetEnrollment{}, errcode.RES001
	}
	return fleetEnrollment(values[0]), nil
}

func scopedEnrollmentDigest(id work.ID, digest work.Digest) work.Digest {
	return sha256.Sum256(append(id[:], digest[:]...))
}

func (s *IdentityStore) approveEnrollmentOnce(ctx context.Context, tx ports.TenantTx, rows *planRows, stepUp ports.StepUpAuthenticator,
	intent ports.ActionIntent, input ports.EnrollmentDecision, trust, policyGeneration work.Generation, digest work.Digest) error {
	result, err := s.FindTokenReplay(ctx, tx, enrollmentApproval, input.IdempotencyKey, digest)
	if err == nil && result != (work.ID{}) {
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
	recovering, err := checkRecoveryEnrollmentApproval(ctx, rows.tenantTx, input.ID, trust)
	if err != nil {
		return err
	}
	row, err := lockApprovableEnrollment(ctx, rows, target, input, trust)
	if err != nil {
		return err
	}
	incident, expired, err := activeQuarantine(ctx, rows, row.AgentID, trust)
	if err != nil {
		return err
	}
	if incident != input.Incident || (incident != (work.ID{}) && !expired) {
		return errcode.PLAN003
	}
	// An agent's own enrollment outside recovery is the return request of its expired certificate.
	returning := row.AgentID.Valid && !recovering
	var replaced work.Digest
	if returning {
		if replaced, err = readReturnedCertificate(ctx, rows, row.AgentID, target, trust); err != nil {
			return err
		}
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
	if err := persistFleetEnrollmentApproval(ctx, rows, target, input.Session.Subject, row.Fingerprint, receipt); err != nil {
		return err
	}
	if returning {
		if err := recordReturnApproval(ctx, rows, target, input, replaced, receipt); err != nil {
			return err
		}
	}
	return s.AppendInTx(ctx, tx, ports.AuditRecord{Action: enrollmentApproval,
		SubjectID: input.Session.Subject, RequestID: tx.Session().TraceID()})
}

func lockApprovableEnrollment(ctx context.Context, rows *planRows, target pgtype.UUID, input ports.EnrollmentDecision,
	trust work.Generation) (sqlgen.LockFleetEnrollmentRow, error) {
	row, err := rows.queries.LockFleetEnrollment(ctx, sqlgen.LockFleetEnrollmentParams{OrgID: rows.org(), ID: target})
	if err != nil {
		return row, requiredLookupError(err)
	}
	if len(row.Fingerprint) != len(work.Digest{}) || !row.Submitted {
		return row, errcode.RES001
	}
	if row.Phase == "Expired" || !row.ExpiresAt.Time.After(time.Now()) {
		return row, errcode.PLAN002
	}
	if row.Generation != input.BaseGeneration || work.Generation(unsignedCounter(row.TrustGeneration)) != trust {
		return row, errcode.PLAN003
	}
	if row.Phase != "Pending" || row.RevokedAt.Valid || subtle.ConstantTimeCompare(row.Fingerprint, input.Fingerprint[:]) != 1 {
		return row, errcode.AGENT001
	}
	return row, rows.checkConnectorEnrollment(ctx, target)
}

func persistFleetEnrollmentApproval(ctx context.Context, rows *planRows, target pgtype.UUID, subject ports.SubjectID,
	fingerprint []byte, receipt ports.StepUpReceipt) error {
	approver := postgresID(work.ID(subject))
	err := rows.queries.InsertFleetEnrollmentDecision(ctx, sqlgen.InsertFleetEnrollmentDecisionParams{
		OrgID: rows.org(), EnrollmentID: target, ApproverID: approver, MfaAt: timestamp(receipt.ConsumedAt),
		MfaChallengeID: postgresID(work.ID(receipt.ChallengeID)), CsrFingerprint: fingerprint,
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
	return nil
}

// checkRecoveryEnrollmentApproval reports whether the approval is a recovery node reapproval.
func checkRecoveryEnrollmentApproval(ctx context.Context, tx *tenantTx, enrollment work.ID, generation work.Generation) (bool, error) {
	install := tx.session.scope.Ref().InstallationID
	var locked bool
	var agent pgtype.UUID
	err := tx.raw.QueryRow(ctx, `SELECT (i.restore_locked OR i.upgrade_failed_locked OR
		i.issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed' OR EXISTS (SELECT FROM recovery_states WHERE stage<>'unlocked')),
		e.agent_id FROM installations i CROSS JOIN enrollments e WHERE i.id=$1 AND e.org_id=$2 AND e.id=$3`,
		postgresID(install), tx.org(), postgresID(enrollment)).Scan(&locked, &agent)
	if err != nil {
		return false, requiredLookupError(err)
	}
	if !locked {
		return false, nil
	}
	if !agent.Valid {
		return true, errcode.AGENT003
	}
	job := recovery.Job{Kind: recovery.ReapproveNode, Installation: install, Generation: generation,
		Target: recovery.TargetRef{Kind: recovery.NodeTarget, Organization: tx.session.scope.Ref().OrganizationID, ID: agent.Bytes}}
	if err := checkRecoveryJob(ctx, tx.raw, job); err != nil {
		return true, errors.Join(errcode.AGENT003, err)
	}
	return true, nil
}
