package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *IdentityStore) tokenReplay(transaction ports.TenantTx, action string, key string) (*tenantTx, sqlgen.FindDecisionReplayParams, error) {
	rows, err := s.InTenant(transaction)
	if err != nil {
		return nil, sqlgen.FindDecisionReplayParams{}, err
	}
	tx := rows.(*identityRows).tenant
	mac := hmac.New(sha256.New, s.replayKey[:])
	ref := tx.session.scope.Ref()
	mac.Write(ref.ProjectID[:])
	mac.Write(ref.EnvironmentID[:])
	mac.Write([]byte(key))
	return tx, sqlgen.FindDecisionReplayParams{OrgID: tx.org(), ActorID: postgresID(work.ID(tx.session.PrincipalID())),
		Action: action, KeyMac: mac.Sum(nil)}, nil
}

func (s *IdentityStore) FindTokenReplay(ctx context.Context, tx ports.TenantTx, action string, key string, fingerprint work.Digest) (work.ID, error) {
	bound, params, err := s.tokenReplay(tx, action, key)
	if err != nil {
		return work.ID{}, err
	}
	data, err := bound.queries.FindDecisionReplay(ctx, params)
	if err != nil {
		return work.ID{}, lookupError(err)
	}
	if digestValue(data.InputFingerprint) != fingerprint {
		return work.ID{}, errcode.PLAN004
	}
	return data.ResultRef.Bytes, nil
}

func (s *IdentityStore) RecordTokenReplay(ctx context.Context, tx ports.TenantTx, action string, key string, fingerprint work.Digest, result work.ID) error {
	bound, params, err := s.tokenReplay(tx, action, key)
	if err != nil {
		return err
	}
	return databaseError("could not write credential decision replay", bound.queries.RecordDecisionReplay(ctx, sqlgen.RecordDecisionReplayParams{
		OrgID: params.OrgID, ActorID: params.ActorID, Action: params.Action, KeyMac: params.KeyMac,
		InputFingerprint: fingerprint[:], ResultRef: postgresID(result),
	}))
}
