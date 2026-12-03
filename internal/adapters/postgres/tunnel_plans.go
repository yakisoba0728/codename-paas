package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type tunnelPlanInput struct {
	Name           string
	BaseGeneration int64
	Compromised    bool
	Spec           struct {
		GroupRef           work.ID
		ProviderAccountRef work.ID
	}
}

type tunnelPlanState struct {
	tunnel  sqlgen.TunnelPlanSubjectRow
	account sqlgen.ReadTunnelPlanAccountRow
}

func namedTunnelTarget(ctx context.Context, db *tenantTx, name string) (work.ID, error) {
	row, err := db.queries.TunnelPlanSubject(ctx, sqlgen.TunnelPlanSubjectParams{
		OrgID: db.org(), Name: pgtype.Text{String: name, Valid: true},
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return providerWorkID(db.org().Bytes, "tunnel/"+name), nil
	}
	return row.ID.Bytes, databaseError("could not resolve tunnel plan target", err)
}

func providerWorkID(base work.ID, purpose string) work.ID {
	sum := sha256.Sum256([]byte("codename/provider-work/v1/" + base.String() + "/" + purpose))
	value := work.ID(sum[:16])
	value[6], value[8] = value[6]&0x0f|0x80, value[8]&0x3f|0x80
	return value
}

func tunnelPlanBoundary(ctx context.Context, db *tenantTx, action model.Action, resource ports.ScopedResource, raw json.RawMessage) (PlanEvaluation, error) {
	if db.session.scope.Kind() != work.ScopeOrganization {
		return PlanEvaluation{}, errcode.RES001
	}
	var request tunnelPlanInput
	if json.Unmarshal(raw, &request) != nil || request.BaseGeneration < 0 {
		return PlanEvaluation{}, errcode.REQ006
	}
	target := resource.Resource.ID
	state, err := reviewTunnelPlan(ctx, db, action, target, request)
	if err != nil {
		return PlanEvaluation{}, err
	}
	risk, change := model.RiskSensitive, "replace"
	switch {
	case action == "planTunnelDelete":
		risk, change = model.RiskDestructive, "remove"
	case request.BaseGeneration == 0:
		change = "add"
	}
	component := "Tunnel"
	if request.Compromised {
		component += "/disconnectExisting"
	}
	db.configurationReview = &configurationReview{
		expected: work.Generation(request.BaseGeneration), subjectKind: "Tunnel",
		stale:       state.tunnel.ActiveWork || state.tunnel.DeleteOperationID.Valid,
		differences: []ports.PlanDifferenceRecord{{Component: component, Reference: target, Change: change}},
	}
	resource.Resource.Generation = work.Generation(unsignedCounter(state.tunnel.TGeneration))
	boundaryJSON, err := json.Marshal(struct {
		AccountGeneration int64
		ConnectorVersion  [16]byte
		Remote            [16]byte
	}{state.account.Generation, state.tunnel.ConnectorVersionID.Bytes, state.tunnel.RemoteID.Bytes})
	if err != nil {
		return PlanEvaluation{}, err
	}
	return PlanEvaluation{Resource: resource, SubjectName: state.tunnel.Name, Risk: risk,
		DiffDigest: sha256.Sum256(boundaryJSON), Changes: []plans.ChangeUnit{{Target: target, Transition: action}}}, nil
}

func reviewTunnelPlan(ctx context.Context, db *tenantTx, action model.Action, target work.ID, input tunnelPlanInput) (tunnelPlanState, error) {
	var state tunnelPlanState
	row, err := db.queries.TunnelPlanSubject(ctx, sqlgen.TunnelPlanSubjectParams{OrgID: db.org(), ID: postgresID(target)})
	if action == "planTunnelConnect" {
		row, err = reviewTunnelConnect(ctx, db, target, input, row, err)
	}
	if err != nil {
		return state, errorsOrNotFoundCode(err, "could not read tunnel plan subject")
	}
	if action == "planTunnelDelete" && row.HasRoutes {
		return state, errcode.TUN001
	}
	if action == "planTunnelRotate" && (!row.RemoteID.Valid || !row.ConnectorVersionID.Valid || !row.SecretID.Valid) {
		return state, errcode.TUN001
	}
	account, err := db.queries.ReadTunnelPlanAccount(ctx, sqlgen.ReadTunnelPlanAccountParams{OrgID: db.org(), ID: row.AccountID})
	if err != nil {
		return state, errorsOrNotFoundCode(err, "could not authorize tunnel provider account")
	}
	if err := validCloudflareAccount(account.ProviderAccountID); err != nil {
		return state, err
	}
	return tunnelPlanState{tunnel: row, account: account}, nil
}

func reviewTunnelConnect(ctx context.Context, db *tenantTx, target work.ID, input tunnelPlanInput,
	row sqlgen.TunnelPlanSubjectRow, readErr error) (sqlgen.TunnelPlanSubjectRow, error) {
	spec := input.Spec
	if errors.Is(readErr, pgx.ErrNoRows) {
		if providerWorkID(db.org().Bytes, "tunnel/"+input.Name) != target {
			return row, errcode.RES001
		}
		_, err := db.queries.TunnelPlanSubject(ctx, sqlgen.TunnelPlanSubjectParams{OrgID: db.org(), GroupID: postgresID(spec.GroupRef)})
		switch {
		case err == nil:
			return row, errcode.TUN001
		case !errors.Is(err, pgx.ErrNoRows):
			return row, databaseError("could not resolve placement group tunnel", err)
		}
		row = sqlgen.TunnelPlanSubjectRow{Name: input.Name, GroupID: postgresID(spec.GroupRef), AccountID: postgresID(spec.ProviderAccountRef)}
	} else if readErr != nil {
		return row, readErr
	}
	if row.GroupID.Bytes != spec.GroupRef || row.AccountID.Bytes != spec.ProviderAccountRef || row.Name != input.Name {
		return row, errcode.TUN001
	}
	edge, err := db.queries.HasDockerEdgeGroup(ctx, sqlgen.HasDockerEdgeGroupParams{OrgID: db.org(), ID: row.GroupID})
	if err != nil {
		return row, databaseError("could not verify docker edge group", err)
	}
	if !edge {
		return row, errcode.TUN001
	}
	return row, nil
}

func validCloudflareAccount(account string) error {
	if len(account) != 32 || strings.ToLower(account) != account {
		return errcode.PROVIDER001
	}
	if _, err := hex.DecodeString(account); err != nil {
		return errcode.PROVIDER001
	}
	return nil
}

func (s EdgeConfiguration) applyTunnelPlan(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db, meta, request, err := configurationInput[tunnelPlanInput](ctx, s, tx, plan)
	if err != nil {
		return err
	}
	target := meta.Resource.Resource.ID
	state, err := reviewTunnelPlan(ctx, db, plan.Action, target, request)
	if err != nil {
		return err
	}
	// This transaction has already inserted the Operation. Work tracking is
	// written here only after the desired tunnel generation is committed.
	row := state.tunnel
	if row.TGeneration == 0 {
		err = configurationWrite(db.queries.CreateTunnelDesired(ctx, sqlgen.CreateTunnelDesiredParams{
			OrgID: db.org(), ID: postgresID(target), Name: request.Name, GroupID: row.GroupID, AccountID: row.AccountID,
		}))
	} else {
		err = configurationWrite(db.queries.AdvanceTunnelDesired(ctx, sqlgen.AdvanceTunnelDesiredParams{
			OrgID: db.org(), PlanID: postgresID(work.ID(plan.ID)), BaseGeneration: signedStepGeneration(uint64(plan.BaseGeneration)),
		}))
	}
	if err != nil {
		return err
	}
	var material []byte
	generation := row.TGeneration + 1
	if plan.Action != "planTunnelDelete" {
		material, err = materialForTunnel(ctx, db, plan, target, row, generation)
		if err != nil {
			return err
		}
	}
	return configurationWrite(db.queries.SaveTunnelWork(ctx, sqlgen.SaveTunnelWorkParams{
		OrgID: db.org(), PlanID: postgresID(work.ID(plan.ID)), AccountID: row.AccountID,
		AccountGeneration: state.account.Generation, TunnelGeneration: generation, Compromised: request.Compromised, Material: material, PreviousVersionID: row.ConnectorVersionID,
	}))
}

func materialForTunnel(ctx context.Context, db *tenantTx, plan model.ChangePlan, target ports.ID,
	row sqlgen.TunnelPlanSubjectRow, generation int64) ([]byte, error) {
	secret := row.SecretID.Bytes
	if !row.SecretID.Valid {
		secret = providerWorkID(target, "connector")
		key := "CONNECTOR_" + strings.ToUpper(hex.EncodeToString(target[:]))
		if err := db.queries.EnsureTunnelConnectorSecret(ctx, sqlgen.EnsureTunnelConnectorSecretParams{
			OrgID: db.org(), ID: postgresID(secret), SecretKey: key,
		}); err != nil {
			return nil, databaseError("could not prepare tunnel credential reference", err)
		}
	}
	// The reference and lifetime belong to the approved operation, not the client.
	return json.Marshal(ProviderMaterialBinding{
		Step: 1, Account: row.AccountID.Bytes, Target: target, Previous: row.ConnectorVersionID.Bytes,
		Generation: work.Generation(unsignedCounter(generation)), ExpiresAt: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond),
		Version: ports.SecretVersionRef{SecretID: secret, VersionID: providerWorkID(work.ID(plan.ID), "connector-version"), Purpose: "connector"},
	})
}
