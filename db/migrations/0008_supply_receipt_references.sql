-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
GRANT SELECT (org_id, operation_id, principal_user_id, principal_session_id, principal_token_id, authority) ON operation_authorizations TO codename_api;
GRANT SELECT (org_id, operation_id, step_no, sequence_no, target_id, phase) ON work_receipts TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
REVOKE SELECT (org_id, operation_id, principal_user_id, principal_session_id, principal_token_id, authority) ON operation_authorizations FROM codename_api;
REVOKE SELECT (org_id, operation_id, step_no, sequence_no, target_id, phase) ON work_receipts FROM codename_api;
