package postgres

import (
	"context"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5/pgtype"
)

type ObservationWatermark struct {
	Resource work.ID
	Sequence uint64
}

// RecordObservationWatermarks advances the authenticated session heartbeat
// and its resource floors in the same signer transaction.
func (tx *AgentTx) RecordObservationWatermarks(ctx context.Context, session work.ID, heartbeat uint64, marks []ObservationWatermark, expires time.Time) error {
	if heartbeat == 0 || heartbeat > math.MaxInt64 || expires.IsZero() {
		return errcode.AGENT003
	}
	org, agent, active := postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session)
	tag, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints SET observation_heartbeat_sequence=$4, observation_lease_until=$5,
    session_lease_acknowledged=session_heartbeat_at IS NOT NULL,
    session_heartbeat_at=CASE WHEN session_live_until IS NOT NULL THEN statement_timestamp() END,
    session_live_until=CASE WHEN session_live_until IS NOT NULL THEN statement_timestamp()+interval '30 seconds' END
WHERE (org_id, agent_id, active_session_id)=($1,$2,$3) AND observation_heartbeat_sequence<$4`,
		org, agent, active, signedStepGeneration(heartbeat), timestamp(expires))
	if err != nil {
		return databaseError("could not advance the observation heartbeat", err)
	}
	if tag.RowsAffected() != 1 {
		return errcode.AGENT003
	}
	if len(marks) == 0 {
		return nil
	}
	resources, sequences := make([]pgtype.UUID, len(marks)), make([]int64, len(marks))
	for i, mark := range marks {
		resources[i], sequences[i] = postgresID(mark.Resource), signedStepGeneration(mark.Sequence)
	}
	tag, err = tx.tx.Exec(ctx, `
INSERT INTO agent_observation_watermarks AS previous
    (org_id, agent_id, session_id, heartbeat_sequence, resource_id, observation_sequence, validated_at)
SELECT $1,$2,$3,$4,mark.resource,mark.sequence,statement_timestamp()
FROM unnest($5::uuid[], $6::bigint[]) AS mark(resource, sequence)
ON CONFLICT (org_id, agent_id, resource_id) DO UPDATE
SET session_id=excluded.session_id, heartbeat_sequence=excluded.heartbeat_sequence,
    observation_sequence=excluded.observation_sequence, validated_at=excluded.validated_at
WHERE previous.session_id<>excluded.session_id OR previous.observation_sequence<=excluded.observation_sequence`,
		org, agent, active, signedStepGeneration(heartbeat), resources, sequences)
	if err != nil {
		return databaseError("could not record the observation watermarks", err)
	}
	if tag.RowsAffected() != int64(len(marks)) {
		return errcode.AGENT003
	}
	return nil
}

// ObservationFloor reads the prepared revision's watermark from the latest
// validated heartbeat. Older connectors report readiness under the Service.
func (tx *SigningStepTx) ObservationFloor(ctx context.Context, step KubernetesStepEvidence) (work.ID, uint64, uint64, error) {
	var session pgtype.UUID
	var counter, floor int64
	err := tx.tx.QueryRow(ctx, `
SELECT checkpoint.active_session_id, checkpoint.counter::bigint, coalesce(mark.observation_sequence,0)
FROM agent_progress_checkpoints AS checkpoint
LEFT JOIN LATERAL (
    SELECT wm.observation_sequence FROM agent_observation_watermarks wm
    WHERE (wm.org_id, wm.agent_id, wm.session_id, wm.heartbeat_sequence) =
          (checkpoint.org_id, checkpoint.agent_id, checkpoint.active_session_id, checkpoint.observation_heartbeat_sequence)
      AND wm.resource_id IN ($5,$6)
    ORDER BY (wm.resource_id=$6) DESC LIMIT 1
) mark ON true
WHERE (checkpoint.org_id, checkpoint.agent_id, checkpoint.trust_generation, checkpoint.enrollment_generation)=($1,$2,$3,$4)
FOR SHARE OF checkpoint`,
		postgresID(tx.key.OrganizationID), postgresID(step.Agent), signedStepGeneration(uint64(step.Lease.Key.TrustGeneration)),
		signedStepGeneration(step.Enrollment), postgresID(step.Service),
		postgresID(work.ConnectorCandidateWatermark(step.Service, step.Revision))).Scan(&session, &counter, &floor)
	return session.Bytes, unsignedCounter(counter), unsignedCounter(floor), rowError("could not read the observation watermark", err)
}
