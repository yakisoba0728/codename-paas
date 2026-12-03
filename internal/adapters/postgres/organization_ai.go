package postgres

import (
	"context"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (s *IdentityStore) SetOrganizationAI(ctx context.Context, change ports.OrganizationAIChange,
	verify func(context.Context, ports.TenantTx) error) (generation work.Generation, err error) {
	if change.Scope.Subject().Kind() != model.SubjectHuman || change.Scope.Kind() != work.ScopeOrganization ||
		change.Intent.Resource.Scope != change.Scope.Ref() || change.Intent.Resource.Resource.ID != change.Scope.Ref().OrganizationID ||
		(change.Disabled && change.Intent.Action != "disableAI") || (!change.Disabled && (change.Intent.Action != "enableAI" || verify == nil)) {
		return 0, errcode.AUTH002
	}
	err = s.InTenantTx(ctx, change.Scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		bound, replay, err := s.tokenReplay(tx, string(change.Intent.Action), change.IdempotencyKey)
		if err != nil {
			return err
		}
		if err := s.authorizeAIPolicyChange(ctx, bound, change); err != nil {
			return err
		}
		previous, found, err := readAIReplay(ctx, bound, replay, change.Intent.Digest)
		if err != nil || found {
			generation = work.Generation(unsignedCounter(previous))
			return err
		}
		if verify != nil {
			if err := verify(ctx, tx); err != nil {
				return err
			}
		}
		value, err := applyOrganizationAI(ctx, bound, replay, change)
		generation = work.Generation(unsignedCounter(value))
		if err != nil {
			return err
		}
		return s.AppendInTx(ctx, tx, ports.AuditRecord{Action: change.Intent.Action,
			RequestID: ports.RequestIDFromContext(ctx), SubjectID: change.Scope.Subject().ID()})
	})
	return generation, err
}

func readAIReplay(ctx context.Context, tx *tenantTx, replay sqlgen.FindDecisionReplayParams, digest work.Digest) (int64, bool, error) {
	previous, err := tx.queries.ReadOrganizationAIReplay(ctx, sqlgen.ReadOrganizationAIReplayParams(replay))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return 0, false, nil
	case err != nil:
		return 0, false, lookupError(err)
	case digestValue(previous.InputFingerprint) != digest:
		return 0, true, errcode.PLAN004
	default:
		return previous.ResultGeneration, true, nil
	}
}

func applyOrganizationAI(ctx context.Context, tx *tenantTx, replay sqlgen.FindDecisionReplayParams, change ports.OrganizationAIChange) (int64, error) {
	value, err := tx.queries.SetOrganizationAI(ctx, sqlgen.SetOrganizationAIParams{
		OrgID: replay.OrgID, Disabled: change.Disabled, BaseGeneration: signedStepGeneration(uint64(change.BaseGeneration)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, errcode.PLAN003
	}
	if err != nil {
		return 0, lookupError(err)
	}
	if change.Disabled {
		if err := tx.queries.StaleDisabledAIPlans(ctx, replay.OrgID); err != nil {
			return 0, lookupError(err)
		}
		if err := tx.queries.RequestDisabledAICancellation(ctx, replay.OrgID); err != nil {
			return 0, lookupError(err)
		}
		if err := tx.queries.ScheduleDispatchOrg(ctx, replay.OrgID); err != nil {
			return 0, lookupError(err)
		}
	}
	err = tx.queries.RecordOrganizationAIReplay(ctx, sqlgen.RecordOrganizationAIReplayParams{
		OrgID: replay.OrgID, ActorID: replay.ActorID, Action: replay.Action, KeyMac: replay.KeyMac,
		InputFingerprint: change.Intent.Digest[:], ResultGeneration: value,
	})
	return value, lookupError(err)
}

func (s *IdentityStore) authorizeAIPolicyChange(ctx context.Context, tx *tenantTx, change ports.OrganizationAIChange) error {
	if _, err := tx.queries.LockOrganizationForApply(ctx, tx.org()); err != nil {
		return lookupError(err)
	}
	rows := &planRows{tenantTx: tx, store: NewPlanStore(s, nil)}
	access, _, err := rows.access(ctx, change.Scope.Subject(), change.Intent.Resource)
	if err != nil {
		return err
	}
	if !access.MFA || !boundHumanSession(ctx).ExpiresAt.After(time.Now()) {
		return errcode.AUTH003
	}
	return nil
}
