-- Applications name the sign-in methods they accept instead of one assurance level. Only one level
-- existed, and only passkeys had it, so no application's requirement changes.
ALTER TABLE iam.applications
  ADD COLUMN allowed_methods text[] NOT NULL DEFAULT '{passkey}'
    CHECK (cardinality(allowed_methods) > 0 AND array_position(allowed_methods, NULL) IS NULL),
  DROP COLUMN required_acr;
GRANT UPDATE (allowed_methods) ON iam.applications TO iam_operator;
