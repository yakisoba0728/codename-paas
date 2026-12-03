-- +goose Up
SET LOCAL search_path TO codename, pg_catalog;
ALTER TABLE backups
    ADD COLUMN archive_destination_id uuid,
    ADD COLUMN archive_location_digest sha256_digest,
    ADD CONSTRAINT backup_archive_location_pair
        CHECK (num_nonnulls(archive_destination_id, archive_location_digest) IN (0, 2)),
    ADD FOREIGN KEY (org_id, installation_id, archive_destination_id)
        REFERENCES backup_destinations (org_id, installation_id, id);

-- +goose Down
SET LOCAL search_path TO codename, pg_catalog;
ALTER TABLE backups DROP COLUMN archive_location_digest, DROP COLUMN archive_destination_id;
