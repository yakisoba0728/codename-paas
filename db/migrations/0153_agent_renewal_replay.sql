-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE agent_progress_checkpoints
    ADD COLUMN renewal_replay_session uuid,
    ADD COLUMN renewal_replay_for uuid,
    ADD COLUMN renewal_replay_until timestamptz,
    ADD COLUMN renewal_replay_through bigint,
    ADD CONSTRAINT agent_renewal_replay_binding CHECK (
        num_nonnulls(renewal_replay_session, renewal_replay_for, renewal_replay_until, renewal_replay_through) IN (0, 4)
        AND renewal_replay_through > 0
    );

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE agent_progress_checkpoints
    DROP CONSTRAINT agent_renewal_replay_binding,
    DROP COLUMN renewal_replay_through,
    DROP COLUMN renewal_replay_until,
    DROP COLUMN renewal_replay_for,
    DROP COLUMN renewal_replay_session;
