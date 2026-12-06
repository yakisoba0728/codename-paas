package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *PlanStore) ApplicationScope(ctx context.Context, org ports.TenantScope, app work.ID) (ports.TenantScope, error) {
	ref := org.Ref()
	err := s.InTenantTx(ctx, org, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		row, err := tx.queries.FindSupplyAppScope(ctx, sqlgen.FindSupplyAppScopeParams{OrgID: tx.org(), ID: postgresID(app)})
		ref.ProjectID, ref.EnvironmentID = row.ProjectID.Bytes, row.EnvironmentID.Bytes
		return supplyLookup(err)
	})
	if err != nil {
		return ports.TenantScope{}, err
	}
	return model.NewTenantScope(org.Subject(), work.ScopeEnvironment, ref)
}

func (s *PlanStore) SecretKeyID(ctx context.Context, scope ports.TenantScope, key string) (work.ID, error) {
	var id work.ID
	err := s.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		ref := scope.Ref()
		keyID, err := tx.queries.FindSupplySecretKey(ctx, sqlgen.FindSupplySecretKeyParams{
			OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), SecretKey: key,
		})
		id = keyID.Bytes
		return lookupError(err)
	})
	return id, err
}

func (tx *tenantTx) lockSecretKey(ctx context.Context, key string) (sqlgen.LockSupplySecretByKeyRow, error) {
	ref := tx.session.scope.Ref()
	return tx.queries.LockSupplySecretByKey(ctx, sqlgen.LockSupplySecretByKeyParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), SecretKey: key,
	})
}

func (tx *tenantTx) planSecretValue(ctx context.Context, id pgtype.UUID, input ports.SupplySecretValuePlan, review *PlanEvaluation) (supplyEffect, error) {
	if _, valid := ports.ResolveSecretDelivery(input.Key, "", false); !valid || !input.Purpose.Valid() ||
		input.Purpose == "connector" || input.Purpose == "tailnet-join" {
		return nil, errcode.REQ006
	}
	row, err := tx.lockSecretKey(ctx, input.Key)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, supplyLookup(err)
	}
	if err := tx.checkSupplySecretPurpose(ctx, id, row, input.Purpose); err != nil {
		return nil, err
	}
	setSupplyTarget(review, work.ID(id.Bytes).String(), row.Generation)
	return func(plan model.PlanID) error {
		binding, err := tx.lockSecretPlan(ctx, ports.PlanRef(plan))
		if err != nil {
			return err
		}
		if binding != input.Promotion || binding.Version.SecretID != id.Bytes || binding.Version.Purpose != input.Purpose ||
			binding.Stage == (ports.StagedValueRef{}) || binding.Version.VersionID == (work.ID{}) {
			return errcode.SECRET001
		}
		if err := tx.writeSecretRef(ctx, id, input.Key, row.Generation); err != nil {
			return err
		}
		return tx.promoteApprovedStage(ctx, postgresID(work.ID(plan)), binding)
	}, nil
}

func (tx *tenantTx) checkSupplySecretPurpose(ctx context.Context, id pgtype.UUID, row sqlgen.LockSupplySecretByKeyRow, expected ports.SecretPurpose) error {
	if !row.ID.Valid {
		return nil
	}
	if row.ID != id || row.PlatformGenerated || row.ArchivedAt.Valid || row.NeedsReview {
		return errcode.SECRET001
	}
	purpose, err := tx.queries.ReadSupplyVersionPurpose(ctx, sqlgen.ReadSupplyVersionPurposeParams{OrgID: tx.org(), SecretID: id})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return supplyLookup(err)
	}
	if purpose != "" && ports.SecretPurpose(purpose) != expected {
		return errcode.SECRET001
	}
	return nil
}

func (tx *tenantTx) writeSecretRef(ctx context.Context, id pgtype.UUID, key string, generation int64) error {
	if generation == 0 {
		ref := tx.session.scope.Ref()
		return supplyWrite(tx.queries.CreateSupplySecret(ctx, sqlgen.CreateSupplySecretParams{
			OrgID: tx.org(), ID: id, ProjectID: postgresID(ref.ProjectID),
			EnvironmentID: postgresID(ref.EnvironmentID), SecretKey: key,
		}))
	}
	return supplyWrite(tx.queries.BumpSupplySecret(ctx, sqlgen.BumpSupplySecretParams{OrgID: tx.org(), ID: id, Generation: generation}))
}

func (tx *tenantTx) planSecretRevoke(ctx context.Context, id pgtype.UUID, _ ports.SupplySecretRevokePlan, review *PlanEvaluation) (supplyEffect, error) {
	row, err := tx.queries.LockSupplySecret(ctx, sqlgen.LockSupplySecretParams{OrgID: tx.org(), ID: id})
	if err != nil {
		return nil, supplyLookup(err)
	}
	if tx.scopeFor(row.ProjectID, row.EnvironmentID) != review.Resource.Scope || row.PlatformGenerated {
		return nil, errcode.RES001
	}
	setSupplyTarget(review, work.ID(id.Bytes).String(), row.Generation)
	review.SupplyDiff = &ports.PlanDifferenceRecord{Component: "secretVersions", Change: "remove", Before: row.SecretKey}
	return func(model.PlanID) error {
		if err := lockRuntimeSecret(ctx, tx.raw, work.ID(tx.org().Bytes), work.ID(id.Bytes), true); err != nil {
			return err
		}
		if err := tx.writeSecretRef(ctx, id, row.SecretKey, row.Generation); err != nil {
			return err
		}
		return databaseError("could not revoke secret versions",
			tx.queries.RevokeSupplyVersions(ctx, sqlgen.RevokeSupplyVersionsParams{OrgID: tx.org(), SecretID: id}))
	}, nil
}

func (tx *tenantTx) planSecretBind(ctx context.Context, appID pgtype.UUID, input ports.SupplySecretBindPlan, review *PlanEvaluation) (supplyEffect, error) {
	app, err := tx.lockSupplyApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	secretID := postgresID(input.SecretRef)
	secret, err := tx.queries.LockSupplySecret(ctx, sqlgen.LockSupplySecretParams{OrgID: tx.org(), ID: secretID})
	if err != nil {
		return nil, supplyLookup(err)
	}
	ref := review.Resource.Scope
	if secret.NeedsReview || (secret.ProjectID.Valid && secret.ProjectID.Bytes != ref.ProjectID) ||
		(secret.EnvironmentID.Valid && secret.EnvironmentID.Bytes != ref.EnvironmentID) {
		return nil, errcode.RES001
	}
	if _, valid := ports.ResolveSecretDelivery(input.Key, input.Delivery, secret.PlatformGenerated); !valid || input.Version < 1 || input.Delivery == "" {
		return nil, errcode.SECRET001
	}
	version, err := tx.queries.ReadSupplyRuntimeVersion(ctx, sqlgen.ReadSupplyRuntimeVersionParams{
		OrgID: tx.org(), SecretID: secretID, VersionNo: input.Version,
	})
	if err != nil {
		return nil, supplyLookup(err)
	}
	if version.RevokedAt.Valid {
		return nil, errcode.SECRET001
	}
	service, err := tx.queries.LockSupplyService(ctx, sqlgen.LockSupplyServiceParams{OrgID: tx.org(), ApplicationID: appID, Name: input.Service})
	if err != nil {
		return nil, supplyLookup(err)
	}
	setSupplyTarget(review, app.Name, app.Generation)
	if err := supplyFingerprint(review, []any{service.ID, secret.Generation, version.ID}); err != nil {
		return nil, err
	}
	return func(plan model.PlanID) error {
		if err := tx.checkApplicationPlanIdle(ctx, appID.Bytes, plan, false); err != nil {
			return err
		}
		return tx.writeSupplyBinding(ctx, appID, app.Generation, input, service.ID, secretID, version.ID)
	}, nil
}

func (tx *tenantTx) writeSupplyBinding(ctx context.Context, app pgtype.UUID, generation int64, input ports.SupplySecretBindPlan,
	service, secret, version pgtype.UUID,
) error {
	if err := supplyWrite(tx.queries.WriteSupplyBinding(ctx, sqlgen.WriteSupplyBindingParams{
		OrgID: tx.org(), ID: service, SecretID: secret, SecretKey: input.Key, Delivery: input.Delivery, VersionID: version,
	})); err != nil {
		return err
	}
	serviceRow, err := tx.queries.LockSupplyService(ctx, sqlgen.LockSupplyServiceParams{OrgID: tx.org(), ApplicationID: app, Name: input.Service})
	if err != nil {
		return supplyLookup(err)
	}
	spec, err := tx.queries.ReadSupplyAppSpec(ctx, sqlgen.ReadSupplyAppSpecParams{OrgID: tx.org(), ID: app})
	if err != nil {
		return supplyLookup(err)
	}
	next, err := replaceSupplyService(spec, input.Service, serviceRow.Spec)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(next)
	return supplyWrite(tx.queries.BumpSupplyApplication(ctx, sqlgen.BumpSupplyApplicationParams{
		OrgID: tx.org(), ID: app, Generation: generation, AppSpec: next, SpecDigest: digest[:],
	}))
}

func replaceSupplyService(spec []byte, service string, value json.RawMessage) ([]byte, error) {
	var app map[string]json.RawMessage
	services := make(map[string]json.RawMessage)
	if json.Unmarshal(spec, &app) != nil || app == nil {
		return nil, errcode.PLATFORM001
	}
	if existing := app["services"]; existing != nil {
		if json.Unmarshal(existing, &services) != nil || services == nil {
			return nil, errcode.PLATFORM001
		}
	}
	services[service] = value
	encoded, err := json.Marshal(services)
	if err != nil {
		return nil, errcode.PLATFORM001
	}
	app["services"] = encoded
	return plans.CanonicalInput(app)
}
