-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE agent_progress_checkpoints
    ADD COLUMN renewal_replay_session uuid,
    ADD COLUMN renewal_replay_for uuid,
    ADD COLUMN renewal_replay_until timestamptz,
    ADD COLUMN renewal_replay_through bigint,
    ADD COLUMN renewal_replay_after bigint,
    ADD COLUMN session_live_until timestamptz,
    ADD COLUMN session_heartbeat_at timestamptz,
    ADD COLUMN session_lease_acknowledged boolean NOT NULL DEFAULT false,
    ADD COLUMN session_remote_address inet,
    ADD CONSTRAINT agent_session_presence CHECK (
        num_nonnulls(session_live_until, session_remote_address) IN (0, 2)
        AND (session_heartbeat_at IS NULL OR
             (session_live_until IS NOT NULL AND session_heartbeat_at < session_live_until))
        AND (NOT session_lease_acknowledged OR session_heartbeat_at IS NOT NULL)
    ),
    ADD CONSTRAINT agent_renewal_replay_binding CHECK (
        num_nonnulls(renewal_replay_session, renewal_replay_for, renewal_replay_until, renewal_replay_through, renewal_replay_after) IN (0, 5)
        AND renewal_replay_after >= 0 AND renewal_replay_through > renewal_replay_after
    );

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE agent_progress_checkpoints
    DROP CONSTRAINT agent_session_presence,
    DROP COLUMN session_remote_address,
    DROP COLUMN session_lease_acknowledged,
    DROP COLUMN session_heartbeat_at,
    DROP COLUMN session_live_until,
    DROP CONSTRAINT agent_renewal_replay_binding,
    DROP COLUMN renewal_replay_after,
    DROP COLUMN renewal_replay_through,
    DROP COLUMN renewal_replay_until,
    DROP COLUMN renewal_replay_for,
    DROP COLUMN renewal_replay_session;
