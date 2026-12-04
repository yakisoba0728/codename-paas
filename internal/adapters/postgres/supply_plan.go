package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type supplyEffect func(model.PlanID) error

func EvaluateSupplyPlan(ctx context.Context, transaction ports.TenantTx, action model.Action,
	resource ports.ScopedResource, raw json.RawMessage,
) (PlanEvaluation, error) {
	evaluation, _, err := supplyPlan(ctx, transaction, action, resource, raw)
	return evaluation, err
}

func ApplySupplyPlan(ctx context.Context, transaction ports.TenantTx, plan model.ChangePlan) error {
	tx, ok := transaction.(*tenantTx)
	if !ok {
		return ErrTenantScope
	}
	row, err := tx.plan(ctx, plan.ID)
	if err != nil {
		return err
	}
	resource := ports.ScopedResource{Scope: plan.Scope, Resource: work.ResourceRef{ID: row.SubjectID.Bytes}}
	_, effect, err := supplyPlan(ctx, transaction, plan.Action, resource, row.TypedInput)
	if err != nil {
		return err
	}
	return effect(plan.ID)
}

func supplyPlan(ctx context.Context, transaction ports.TenantTx, action model.Action,
	resource ports.ScopedResource, input json.RawMessage,
) (PlanEvaluation, supplyEffect, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store.role != API || tx.session.scope.Ref() != resource.Scope {
		return PlanEvaluation{}, nil, ErrTenantScope
	}
	rule, ok := policy.Lookup(action)
	if !ok {
		return PlanEvaluation{}, nil, errcode.AUTH002
	}
	review := PlanEvaluation{Resource: resource, Risk: rule.Risk,
		Changes: []plans.ChangeUnit{{Target: resource.Resource.ID, Transition: action}}}
	id := postgresID(resource.Resource.ID)
	effect, err := tx.supplyEffect(ctx, action, id, input, &review)
	if err != nil {
		return review, nil, err
	}
	if review.SupplyDiff == nil {
		review.SupplyDiff, err = supplyDifference(action, input, review)
	}
	return review, effect, err
}

func (tx *tenantTx) supplyEffect(ctx context.Context, action model.Action, id pgtype.UUID, raw json.RawMessage, review *PlanEvaluation) (supplyEffect, error) {
	switch string(action) {
	case string(ports.PlanBuildPoolSet):
		return decodeSupply(raw, func(input ports.SupplyPoolPlan) (supplyEffect, error) { return tx.planPool(ctx, id, input, review) })
	case string(ports.PlanRegistrySet):
		return decodeSupply(raw, func(input ports.SupplyRegistryPlan) (supplyEffect, error) {
			return tx.planRegistry(ctx, id, input, review)
		})
	case string(ports.PlanSourceConnect):
		return decodeSupply(raw, func(input ports.SupplySourcePlan) (supplyEffect, error) { return tx.planSource(ctx, id, input, review) })
	case string(ports.PlanArtifactSubmit):
		return decodeSupply(raw, func(input ports.SupplyArtifactPlan) (supplyEffect, error) {
			return tx.planArtifact(ctx, id, input, review)
		})
	case string(ports.PlanSecretSet):
		return decodeSupply(raw, func(input ports.SupplySecretValuePlan) (supplyEffect, error) {
			return tx.planSecretValue(ctx, id, input, review)
		})
	case string(ports.PlanSecretBind):
		return decodeSupply(raw, func(input ports.SupplySecretBindPlan) (supplyEffect, error) {
			return tx.planSecretBind(ctx, id, input, review)
		})
	case string(ports.PlanSecretRevoke):
		return decodeSupply(raw, func(input ports.SupplySecretRevokePlan) (supplyEffect, error) {
			return tx.planSecretRevoke(ctx, id, input, review)
		})
	default:
		return nil, errcode.AUTH002
	}
}

func decodeSupply[T any](raw json.RawMessage, build func(T) (supplyEffect, error)) (supplyEffect, error) {
	var input T
	if json.Unmarshal(raw, &input) != nil {
		return nil, errcode.REQ006
	}
	return build(input)
}

func setSupplyTarget(review *PlanEvaluation, name string, generation int64) {
	review.SubjectName = name
	review.Resource.Resource.Generation = work.Generation(unsignedCounter(generation))
}

func supplyFingerprint(review *PlanEvaluation, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return errcode.PLATFORM001
	}
	review.DiffDigest = sha256.Sum256(data)
	return nil
}

func supplyLookup(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.RES001
	}
	return lookupError(err)
}

func supplyWrite(count int64, err error) error {
	if err == nil && count != 1 {
		return errcode.PLAN003
	}
	return databaseError("could not write approved supply configuration", err)
}

func (tx *tenantTx) planPool(ctx context.Context, id pgtype.UUID, input ports.SupplyPoolPlan, review *PlanEvaluation) (supplyEffect, error) {
	spec := input.Spec
	if len(spec.ServerRefs) == 0 || len(spec.ServerRefs) > 32 || spec.MaxConcurrent < 1 || spec.MaxConcurrent > 32 ||
		(spec.Architecture != "amd64" && spec.Architecture != "arm64") {
		return nil, errcode.REQ006
	}
	row, err := tx.queries.LockSupplyPool(ctx, sqlgen.LockSupplyPoolParams{OrgID: tx.org(), Name: input.Name})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, supplyLookup(err)
	}
	if row.ID.Valid && row.ID != id {
		return nil, errcode.PLAN003
	}
	servers := make([]pgtype.UUID, 0, len(spec.ServerRefs))
	for _, ref := range spec.ServerRefs {
		server := postgresID(ref)
		if !server.Valid || slices.Contains(servers, server) {
			return nil, errcode.REQ006
		}
		servers = append(servers, server)
	}
	builders, err := tx.queries.LockSupplyBuilders(ctx, sqlgen.LockSupplyBuildersParams{OrgID: tx.org(), ServerIds: servers})
	if err != nil {
		return nil, supplyLookup(err)
	}
	if len(builders) != len(servers) {
		return nil, errcode.RES001
	}
	setSupplyTarget(review, input.Name, row.Generation)
	if err := supplyFingerprint(review, builders); err != nil {
		return nil, err
	}
	return func(model.PlanID) error {
		if err := supplyWrite(tx.queries.WriteSupplyPool(ctx, sqlgen.WriteSupplyPoolParams{
			OrgID: tx.org(), ID: id, Name: input.Name, Architecture: spec.Architecture,
			MaxConcurrent: spec.MaxConcurrent, BaseGeneration: row.Generation,
		})); err != nil {
			return err
		}
		if err := tx.queries.RemoveSupplyPoolMembers(ctx, sqlgen.RemoveSupplyPoolMembersParams{OrgID: tx.org(), PoolID: id}); err != nil {
			return databaseError("could not replace build pool members", err)
		}
		return databaseError("could not insert build pool members", tx.queries.AddSupplyPoolMembers(ctx,
			sqlgen.AddSupplyPoolMembersParams{OrgID: tx.org(), PoolID: id, ServerIds: servers}))
	}, nil
}

func (tx *tenantTx) supplyCredential(ctx context.Context, ref *work.ID, purpose string) (pgtype.UUID, error) {
	if ref == nil {
		return pgtype.UUID{}, nil
	}
	id, err := tx.queries.LockSupplyCredential(ctx, sqlgen.LockSupplyCredentialParams{
		OrgID: tx.org(), ID: postgresID(*ref), Purpose: purpose,
	})
	return id, supplyLookup(err)
}

func (tx *tenantTx) planRegistry(ctx context.Context, id pgtype.UUID, input ports.SupplyRegistryPlan, review *PlanEvaluation) (supplyEffect, error) {
	if _, err := validate.RegistryRepository(input.Origin, input.Repository); err != nil {
		return nil, errcode.REQ006
	}
	if _, err := ports.ApproveDestination(input.Origin); err != nil {
		return nil, errcode.REQ006
	}
	pull, err := tx.supplyCredential(ctx, input.PullCredentialRef, "registry-pull")
	if err != nil {
		return nil, err
	}
	push, err := tx.supplyCredential(ctx, input.PushCredentialRef, "registry-push")
	if err != nil {
		return nil, err
	}
	row, err := tx.queries.LockSupplyRegistry(ctx, sqlgen.LockSupplyRegistryParams{OrgID: tx.org(), Name: input.Name})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, supplyLookup(err)
	}
	if row.ID.Valid && (row.Origin != input.Origin || row.Repository != input.Repository) {
		// Bound applications and submitted artifacts name their repository through the account. This reads
		// after the row lock, so it also sees a binding committed while the lock was awaited.
		used, err := tx.queries.SupplyRegistryInUse(ctx, sqlgen.SupplyRegistryInUseParams{OrgID: tx.org(), ID: row.ID})
		if err != nil {
			return nil, databaseError("could not check the registry account for users", err)
		}
		if used {
			return nil, errcode.RES002
		}
	}
	if row.ID.Valid && row.ID != id {
		return nil, errcode.PLAN003
	}
	setSupplyTarget(review, input.Name, row.Generation)
	return func(model.PlanID) error {
		return supplyWrite(tx.queries.WriteSupplyRegistry(ctx, sqlgen.WriteSupplyRegistryParams{
			OrgID: tx.org(), ID: id, Name: input.Name, Origin: input.Origin, Repository: input.Repository,
			PullVersionID: pull, PushVersionID: push, BaseGeneration: row.Generation,
		}))
	}, nil
}

func (tx *tenantTx) planSource(ctx context.Context, id pgtype.UUID, input ports.SupplySourcePlan, review *PlanEvaluation) (supplyEffect, error) {
	if !validate.ApprovedGitBranch(input.ApprovedBranch) {
		return nil, errcode.REQ006
	}
	key, err := tx.supplyCredential(ctx, &input.PrivateKeyRef, "source-key")
	if err != nil {
		return nil, err
	}
	webhook, err := tx.supplyCredential(ctx, &input.WebhookSecretRef, "webhook")
	if err != nil {
		return nil, err
	}
	row, err := tx.queries.LockSupplySource(ctx, sqlgen.LockSupplySourceParams{OrgID: tx.org(), Name: input.Name})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, supplyLookup(err)
	}
	if row.ID.Valid && row.ID != id {
		return nil, errcode.PLAN003
	}
	if row.ID.Valid && (row.GithubInstallationID != input.InstallationID || row.RepositoryID != input.RepositoryID) {
		bound, err := tx.queries.SupplySourceBound(ctx, sqlgen.SupplySourceBoundParams{OrgID: tx.org(), ID: row.ID})
		if err != nil {
			return nil, databaseError("could not check applications bound to the source connection", err)
		}
		if bound {
			return nil, errcode.RES002
		}
	}
	setSupplyTarget(review, input.Name, row.Generation)
	return func(model.PlanID) error {
		if err := supplyWrite(tx.queries.WriteSupplySource(ctx, sqlgen.WriteSupplySourceParams{
			OrgID: tx.org(), ID: id, Name: input.Name, GithubAppID: input.AppID,
			GithubInstallationID: input.InstallationID, RepositoryID: input.RepositoryID, ApprovedBranch: input.ApprovedBranch,
			PrivateKeyVersionID: key, WebhookSecretVersionID: webhook, BaseGeneration: row.Generation,
		})); err != nil {
			return err
		}
		if row.ID.Valid {
			_, err := tx.raw.Exec(ctx, `DELETE FROM deferred_github_triggers
WHERE org_id=$1 AND source_id=$2 AND source_ref<>CASE WHEN left($3,11)='refs/heads/' THEN $3 ELSE 'refs/heads/' || $3 END`,
				tx.org(), id, input.ApprovedBranch)
			if err != nil {
				return databaseError("could not remove deferred triggers for the previous branch", err)
			}
		}
		// The source UID is its hook ID (D-051). An edit leaves the index row in place.
		if err := tx.queries.BindObjectIndex(ctx, id); err != nil {
			return databaseError("could not bind source hook index", err)
		}
		return databaseError("could not index source webhook", tx.queries.IndexSupplySourceHook(ctx, sqlgen.IndexSupplySourceHookParams{
			OrgID: tx.org(), SourceID: id,
		}))
	}, nil
}
