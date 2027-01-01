-- After a restore the offline operator ends everything the backup brought back. It learns which
-- accounts have a password, and can delete one, but cannot read any.
-- An earlier service runs with this. To go back:
--   REVOKE SELECT (credential_id), DELETE ON iam.password_secrets FROM iam_operator;
--   REVOKE UPDATE (revoked_at) ON iam.memberships, iam.rp_sessions FROM iam_operator;
GRANT SELECT (credential_id), DELETE ON iam.password_secrets TO iam_operator;
GRANT UPDATE (revoked_at) ON iam.memberships, iam.rp_sessions TO iam_operator;
