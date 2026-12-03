-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE approved_docker_route_shifts
    DROP CONSTRAINT approved_docker_route_shifts_pkey,
    ADD COLUMN route_ordinal integer NOT NULL DEFAULT 0 CHECK (route_ordinal >= 0),
    ADD COLUMN logical_step_no integer,
    ADD COLUMN extra_step_no integer,
    ADD COLUMN profile text NOT NULL DEFAULT 'edge',
    ADD COLUMN tunnel_id uuid,
    ADD PRIMARY KEY (org_id, operation_id, placement_id, route_ordinal),
    ADD UNIQUE (org_id, operation_id, extra_step_no),
    ADD CHECK (profile IN ('edge', 'tunnel') AND (profile = 'tunnel') = (tunnel_id IS NOT NULL)),
    ADD CHECK (
        (route_ordinal = 0 AND profile = 'edge' AND extra_step_no IS NULL)
        OR (logical_step_no IS NOT NULL AND extra_step_no IS NOT NULL
            AND extra_step_no >= 5 AND extra_step_no > logical_step_no)
    ),
    ADD CHECK (logical_step_no >= 2 AND logical_step_no % 4 = 2);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE approved_docker_route_shifts
    DROP CONSTRAINT approved_docker_route_shifts_pkey,
    DROP COLUMN route_ordinal,
    DROP COLUMN logical_step_no,
    DROP COLUMN extra_step_no,
    DROP COLUMN profile,
    DROP COLUMN tunnel_id,
    ADD PRIMARY KEY (org_id, operation_id, placement_id);
