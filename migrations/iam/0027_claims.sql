-- What an application learns about a person beyond their ID, in the ID token only. Nothing by default.
-- The reviewed catalog says it, and only the offline role writes it.
-- An earlier service runs with this, and sends none. To go back:
--   ALTER TABLE iam.applications DROP COLUMN claims;
ALTER TABLE iam.applications ADD COLUMN claims jsonb NOT NULL DEFAULT '{}'
  CHECK (jsonb_typeof(claims) = 'object');
ALTER TABLE iam.applications ADD CONSTRAINT administration_gets_no_claims
  CHECK (client_id <> 'admin' OR claims = '{}');
GRANT UPDATE (claims) ON iam.applications TO iam_operator;
