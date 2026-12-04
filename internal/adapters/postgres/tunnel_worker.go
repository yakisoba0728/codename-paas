package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type TunnelWork struct {
	Action                               model.Action
	Organization, Tunnel, Group, Account ports.ID
	Remote, Connector                    ports.ID
	Generation                           work.Generation
	AccountName                          string
	Compromised                          bool
	ConnectionsRetired                   bool
	Credential                           ports.SecretVersionRef
	Payload                              ports.StorageCiphertext
	Material                             ports.ID
	AttemptStartedAt                     time.Time
	CheckSend                            ports.ProviderSendCheck
}

type TunnelWorkNotice struct {
	Group             ports.ID
	Action            model.Action
	Digest            ports.Digest
	Found             bool
	Complete          bool
	ReconcileComplete bool
	RetryPending      bool
	// IssuancePending marks a rotation whose provider call began while its
	// approved token version was never accepted: the issued value may be lost.
	IssuancePending bool
}

func (store *Store) TunnelWorkStep(ctx context.Context, key ports.StepKey) (TunnelWorkNotice, error) {
	var notice TunnelWorkNotice
	err := store.inWorkerTx(ctx, key.OrganizationID, func(raw pgx.Tx, q *sqlgen.Queries) error {
		row, err := q.LoadTunnelWork(ctx, tunnelWorkParams(key))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not find approved tunnel work", err)
		}
		if key.Step != 1 {
			return errcode.WORK003
		}
		notice = TunnelWorkNotice{Action: model.Action(row.Action), Group: row.GroupID.Bytes, Found: true,
			Complete:          row.FinishedAt.Valid || row.OperationPhase == sqlgen.OperationPhaseHeld,
			ReconcileComplete: row.OperationPhase == sqlgen.OperationPhaseSucceeded,
		}
		if notice.Action != "planTunnelDelete" && row.OperationPhase == sqlgen.OperationPhaseHeld {
			err := raw.QueryRow(ctx, `SELECT retry_at IS NOT NULL FROM operations WHERE org_id=$1 AND id=$2`,
				postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID))).Scan(&notice.RetryPending)
			if err != nil {
				return databaseError("could not read tunnel provider retry", err)
			}
			notice.Complete = !notice.RetryPending
		}
		hash := sha256.New()
		_, _ = hash.Write([]byte("codename/provider-tunnel-work/v1"))
		_, _ = hash.Write(row.OPlanDigest)
		_, _ = hash.Write(row.Material)
		copy(notice.Digest[:], hash.Sum(nil))
		if row.Action != "planTunnelRotate" || notice.Complete {
			return nil
		}
		notice.IssuancePending, err = rotationIssuancePending(ctx, q, key, row)
		return err
	})
	return notice, err
}

func rotationIssuancePending(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, row sqlgen.LoadTunnelWorkRow) (bool, error) {
	started, err := q.ReadProviderAttempt(ctx, sqlgen.ReadProviderAttemptParams(stepParams(key)))
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !started.Valid {
		return false, nil
	}
	if err != nil {
		return false, databaseError("could not read rotation attempt", err)
	}
	approved, err := tunnelWorkValue(key, row)
	return err == nil && approved.Material != row.ConnectorVersionID.Bytes, err
}

func tunnelWorkParams(key ports.StepKey) sqlgen.LoadTunnelWorkParams {
	return sqlgen.LoadTunnelWorkParams{OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID))}
}

func (store *Store) BeginTunnelWork(ctx context.Context, lease ports.LeaseFence) (TunnelWork, bool, error) {
	var output TunnelWork
	var send providerSendApproval
	var ready bool
	key := lease.Key
	err := store.inWorkerTx(ctx, key.OrganizationID, func(raw pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.tunnelWorkFenced(ctx, q, lease)
		if err != nil {
			return err
		}
		active, err := providerWorkPrincipal(ctx, q, key, row.PrincipalValid, row.PrincipalUserID, row.PrincipalTokenID)
		if err != nil {
			return err
		}
		attempt, err := q.ReadProviderAttempt(ctx, sqlgen.ReadProviderAttemptParams(stepParams(key)))
		if err != nil {
			return databaseError("could not read fenced provider attempt", err)
		}
		switch {
		case !active:
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "principal-revoked")
		case !row.PolicyCurrent || !row.AccountCurrent || row.CurrentGeneration != row.WTunnelGeneration ||
			(row.Action == "planTunnelDelete" && row.HasRoutes):
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "policy-changed")
		case row.Action == "planTunnelConnect" && !row.RemoteID.Valid && attempt.Valid:
			// A POST may have succeeded before the owned remote ID was persisted.
			// A matching name is not sufficient evidence to adopt it.
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "result-unknown")
		}
		if err := requireWrite(q.StartTunnelWork(ctx, sqlgen.StartTunnelWorkParams{
			OrgID: postgresID(key.OrganizationID), ID: row.TunnelID, Generation: row.WTunnelGeneration, Phase: tunnelStartingPhase(row.Action),
		})); err != nil {
			return err
		}
		started, err := markProviderAttempt(ctx, q, key)
		if err != nil {
			return err
		}
		output, err = tunnelWorkValue(key, row)
		if err != nil {
			return err
		}
		output.AttemptStartedAt = started
		ready = true
		return send.bind(ctx, raw, store.installation, key.OrganizationID, row.AccountID.Bytes)
	})
	if err == nil && ready {
		output.CheckSend = send.committed(store)
	}
	return output, ready, err
}

func tunnelStartingPhase(action string) string {
	switch action {
	case "planTunnelRotate":
		return "Rotating"
	case "planTunnelDelete":
		return "Deleting"
	default:
		return "Provisioning"
	}
}

func tunnelWorkValue(key ports.StepKey, row sqlgen.LoadTunnelWorkRow) (TunnelWork, error) {
	result := TunnelWork{Action: model.Action(row.Action), Organization: key.OrganizationID, Tunnel: row.TunnelID.Bytes,
		Group: row.GroupID.Bytes, Account: row.AccountID.Bytes, Remote: row.RemoteID.Bytes, Connector: row.ConnectorVersionID.Bytes,
		Generation: work.Generation(unsignedCounter(row.WTunnelGeneration)), AccountName: row.ProviderAccountID, Compromised: row.Compromised, ConnectionsRetired: row.ConnectionsRetired,
		Credential: ports.SecretVersionRef{SecretID: row.SecretID.Bytes, VersionID: row.CredentialVersionID.Bytes, Purpose: "provider-cloudflare"},
		Payload:    ports.StorageCiphertext{KeyID: row.KeyID.String, Data: row.Ciphertext},
	}
	if len(row.Material) != 0 {
		var binding ProviderMaterialBinding
		if json.Unmarshal(row.Material, &binding) != nil || !binding.matches(key, row.Action) {
			return TunnelWork{}, errcode.SECRET001
		}
		result.Material = binding.Version.VersionID
	}
	return result, nil
}

func providerWorkPrincipal(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, valid bool, user, token pgtype.UUID) (bool, error) {
	if !valid {
		return false, nil
	}
	if err := q.BindIdentitySubject(ctx, user); err != nil {
		return false, databaseError("could not bind provider work principal", err)
	}
	active, err := q.NotificationTestPrincipalActive(ctx, sqlgen.NotificationTestPrincipalActiveParams{
		ID: user, OrgID: postgresID(key.OrganizationID), TokenID: token,
	})
	return active, databaseError("could not verify provider work principal", err)
}

func (store *Store) tunnelWorkFenced(ctx context.Context, q *sqlgen.Queries, lease ports.LeaseFence) (sqlgen.LoadTunnelWorkRow, error) {
	step, err := store.lockStep(ctx, q, lease.Key)
	if err != nil {
		return sqlgen.LoadTunnelWorkRow{}, err
	}
	if !sameLease(step, lease) {
		return sqlgen.LoadTunnelWorkRow{}, ErrFenceLost
	}
	row, err := q.LoadTunnelWork(ctx, tunnelWorkParams(lease.Key))
	if err != nil {
		return row, errorsOrNotFoundCode(err, "could not read fenced tunnel work")
	}
	return row, nil
}

func (store *Store) SaveTunnelRemote(ctx context.Context, lease ports.LeaseFence, remote ports.ID) error {
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.tunnelWorkFenced(ctx, q, lease)
		if err != nil {
			return err
		}
		if row.Action != "planTunnelConnect" || remote == (ports.ID{}) {
			return errcode.TUN001
		}
		return requireWrite(q.RecordTunnelRemote(ctx, sqlgen.RecordTunnelRemoteParams{OrgID: postgresID(lease.Key.OrganizationID),
			ID: row.TunnelID, Generation: row.WTunnelGeneration, RemoteID: postgresID(remote)}))
	})
}

func (store *Store) CompleteTunnelWork(ctx context.Context, lease ports.LeaseFence, outcome runtime.Outcome, count int32) error {
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.tunnelWorkFenced(ctx, q, lease)
		if err != nil {
			return err
		}
		if outcome != runtime.OutcomeUnknown {
			phase := "Failed"
			if outcome == runtime.OutcomeObserved {
				phase = "Connected"
				if row.Action == "planTunnelDelete" {
					phase = "Deleted"
				}
			}
			if err := requireWrite(q.FinishTunnelWork(ctx, sqlgen.FinishTunnelWorkParams{OrgID: postgresID(lease.Key.OrganizationID),
				ID: row.TunnelID, Generation: row.WTunnelGeneration, Phase: phase, ConnectorCount: count})); err != nil {
				return err
			}
		}
		if err := store.completeLocalStep(ctx, q, lease, ports.StepReceipt{
			WorkDigest: lease.WorkDigest, Result: runtime.Receipt{Outcome: outcome},
		}); err != nil {
			return err
		}
		if outcome == runtime.OutcomeObserved {
			return settleStep(ctx, q, lease.Key, sqlgen.OperationPhaseSucceeded, "")
		}
		return nil
	})
}

func (store *Store) MarkTunnelConnectionsRetired(ctx context.Context, lease ports.LeaseFence) error {
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		if _, err := store.tunnelWorkFenced(ctx, q, lease); err != nil {
			return err
		}
		return requireWrite(q.RecordTunnelConnectionsRetired(ctx, sqlgen.RecordTunnelConnectionsRetiredParams{
			OrgID: postgresID(lease.Key.OrganizationID), OperationID: postgresID(ports.ID(lease.Key.OperationID)),
		}))
	})
}

// TunnelConnectorTarget rechecks the configured edge against the live, leased tunnel work.
func (store *Store) TunnelConnectorTarget(ctx context.Context, lease ports.LeaseFence, work TunnelWork) (ports.ID, error) {
	var edge ports.ID
	err := store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.tunnelWorkFenced(ctx, q, lease)
		if err != nil {
			return err
		}
		if !row.PolicyCurrent || !row.AccountCurrent || row.TunnelID.Bytes != work.Tunnel ||
			row.WTunnelGeneration != signedStepGeneration(uint64(work.Generation)) || row.CurrentGeneration != row.WTunnelGeneration {
			return errcode.TUN001
		}
		server, err := q.ReadTunnelConnectorTarget(ctx, sqlgen.ReadTunnelConnectorTargetParams{
			OrgID: postgresID(work.Organization), ID: row.GroupID,
		})
		if err != nil {
			return errorsOrNotFoundCode(err, "could not read leased connector target")
		}
		edge = server.Bytes
		return nil
	})
	return edge, err
}

func (store *Store) TunnelConnectorCredential(ctx context.Context, lease ports.LeaseFence, work TunnelWork) (ports.SecretVersionRef, ports.StorageCiphertext, error) {
	var ref ports.SecretVersionRef
	var payload ports.StorageCiphertext
	err := store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.tunnelWorkFenced(ctx, q, lease)
		if err != nil {
			return err
		}
		if !row.PolicyCurrent || !row.AccountCurrent || row.Material == nil || row.TunnelID.Bytes != work.Tunnel ||
			row.WTunnelGeneration != signedStepGeneration(uint64(work.Generation)) || row.CurrentGeneration != row.WTunnelGeneration {
			return errcode.TUN001
		}
		approved, err := tunnelWorkValue(lease.Key, row)
		if err != nil || approved.Material != work.Connector || approved.Material == (ports.ID{}) {
			return errcode.SECRET001
		}
		credential, err := q.ReadTunnelConnectorCredential(ctx, sqlgen.ReadTunnelConnectorCredentialParams{
			OrgID: postgresID(lease.Key.OrganizationID), TunnelID: row.TunnelID,
			Generation: row.WTunnelGeneration, VersionID: postgresID(approved.Material),
		})
		if err != nil {
			return errorsOrNotFoundCode(err, "could not read leased connector credential")
		}
		ref = ports.SecretVersionRef{SecretID: credential.SecretID.Bytes, VersionID: approved.Material, Purpose: "connector"}
		payload = ports.StorageCiphertext{KeyID: credential.KeyID, Data: credential.Ciphertext}
		return nil
	})
	return ref, payload, err
}
