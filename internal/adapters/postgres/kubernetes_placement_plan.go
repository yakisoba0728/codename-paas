package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type specScheduling struct {
	ServerRef    work.ID
	Require      json.RawMessage
	Spread       *string
	MaxPerServer *int
}

func (tx *tenantTx) reviewSpecificationPlacement(ctx context.Context, placement specPlacement) error {
	scope := tx.session.scope.Ref()
	kind, err := tx.queries.ReadSpecPlacementGroupRuntime(ctx, sqlgen.ReadSpecPlacementGroupRuntimeParams{
		OrgID: tx.org(), ProjectID: postgresID(scope.ProjectID), EnvironmentID: postgresID(scope.EnvironmentID),
		GroupID: postgresID(placement.GroupRef),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.RES001
	}
	if err != nil {
		return databaseError("could not verify specification placement group", err)
	}
	if kind == "docker" || kind == "kubernetes" {
		minReady, drain := int32(-1), int32(-1)
		if placement.Rollout.MinReadySeconds != nil {
			minReady = *placement.Rollout.MinReadySeconds
		}
		if placement.Rollout.DrainTimeout != nil {
			drain = *placement.Rollout.DrainTimeout
		}
		maxDrain := releases.MaxDrainTimeout
		if kind == "kubernetes" {
			maxDrain = releases.MaxConnectorDrainTimeout
		}
		if _, err := rolloutLimits(minReady, drain, maxDrain); err != nil {
			return err
		}
	}
	if kind == "kubernetes" {
		return tx.checkKubernetesPlan(ctx, placement.GroupRef, placement.Scheduling)
	}
	if placement.Scheduling.ServerRef != (work.ID{}) {
		return validateSpecReference(ctx, tx, "Server", placement.Scheduling.ServerRef)
	}
	return nil
}

func (tx *tenantTx) reviewRolloutPlacements(ctx context.Context, app pgtype.UUID, spec []byte, revision work.ID,
	placements []sqlgen.ReadDeployPlacementsRow, wanted int, scale *int32) error {
	if err := applyScaleReview(placements, wanted, scale); err != nil {
		return err
	}
	if scale != nil {
		// The hierarchy plan already checked the selected placement's labels.
		return nil
	}
	return tx.reviewKubernetesDeployPlacements(ctx, app, spec, revision, placements)
}

// reviewKubernetesDeployPlacements checks the scheduling the connector will
// sign: that of the deployed revision, or for a source deployment the current
// specification its new revision freezes.
func (tx *tenantTx) reviewKubernetesDeployPlacements(ctx context.Context, app pgtype.UUID, spec []byte, revision work.ID,
	placements []sqlgen.ReadDeployPlacementsRow) error {
	var ids []pgtype.UUID
	byID := make(map[pgtype.UUID]sqlgen.ReadDeployPlacementsRow)
	for _, placement := range placements {
		if placement.GRuntime == "kubernetes" {
			ids = append(ids, placement.ID)
			byID[placement.ID] = placement
		}
	}
	if len(ids) == 0 {
		return nil
	}
	if revision != (work.ID{}) {
		stored, err := tx.queries.ReadDeployRevisionSpec(ctx, sqlgen.ReadDeployRevisionSpecParams{
			OrgID: tx.org(), ApplicationID: app, ID: postgresID(revision),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RUN002
		}
		if err != nil {
			return databaseError("could not read the deployed revision specification", err)
		}
		spec = stored
	}
	rows, err := tx.queries.ReadKubernetesPlanPlacements(ctx, sqlgen.ReadKubernetesPlanPlacementsParams{
		OrgID: tx.org(), ApplicationID: app, Ids: ids,
	})
	if err != nil {
		return databaseError("could not read Kubernetes plan placements", err)
	}
	if len(rows) != len(ids) {
		return errcode.RUN002
	}
	for _, row := range rows {
		placement := byID[row.ID]
		if err := tx.reviewStoredKubernetesPlacement(ctx, spec, row.Name, placement.GroupID.Bytes,
			placement.ServerPin.Valid); err != nil {
			return err
		}
	}
	return nil
}

func (tx *tenantTx) reviewStoredKubernetesPlacement(ctx context.Context, spec []byte, name string,
	group work.ID, pinned bool) error {
	if pinned {
		return errcode.RUN001
	}
	var app struct{ Placements []specPlacement }
	if err := json.Unmarshal(spec, &app); err != nil {
		return errcode.REQ006
	}
	for _, placement := range app.Placements {
		if placement.Name == name {
			return tx.checkKubernetesPlan(ctx, group, placement.Scheduling)
		}
	}
	return tx.checkKubernetesPlan(ctx, group, specScheduling{})
}

// requiredLabels reads a placement's scheduling.require: an object of label
// values, or nothing.
func requiredLabels(require []byte) (map[string]string, error) {
	var labels map[string]string
	if len(require) != 0 && (json.Unmarshal(require, &labels) != nil || labels == nil) {
		return nil, errcode.RUN001
	}
	return labels, nil
}

func (tx *tenantTx) checkKubernetesPlan(ctx context.Context, group work.ID, scheduling specScheduling) error {
	if scheduling.ServerRef != (work.ID{}) || scheduling.Spread != nil || scheduling.MaxPerServer != nil {
		return errcode.RUN001
	}
	labels, err := requiredLabels(scheduling.Require)
	if err != nil {
		return err
	}
	byTarget, err := tx.readKubernetesNodes(ctx, group)
	if err != nil {
		return err
	}
	for _, nodes := range byTarget {
		if slices.ContainsFunc(nodes, func(node runtime.KubernetesNode) bool {
			return fleetLabelsMatch(node.Labels, labels)
		}) {
			return nil
		}
	}
	return errcode.RUN002
}
