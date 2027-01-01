-- Offline recovery finds an owner by address, so every address in use must be one the service accepts:
-- plain letters, lower case, a dot in the domain. The same rule as isEmail in enrollment.ts.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM iam.principals WHERE state <> 'removed' AND (length(email) > 254 OR email !~
      '^[a-z0-9.!#$%&''*+/=?^_`{|}~-]+@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')) THEN
    RAISE EXCEPTION 'an account has an email address that cannot be used'
      USING HINT = 'With the iam_migrate role, set iam.principals.email (contact before 0009) to a lower-case ASCII address with a full domain, such as sam@example.org.';
  END IF;
END $$;
ALTER TABLE iam.principals DROP CONSTRAINT principals_email_check,
  ADD CONSTRAINT principals_email_check CHECK (state = 'removed' OR (length(email) <= 254 AND email ~
    '^[a-z0-9.!#$%&''*+/=?^_`{|}~-]+@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'));

-- Nothing in the service changes these. Owners are recovered by address, so nothing should.
REVOKE UPDATE (display_name, email, sponsor_id, expires_at) ON iam.principals FROM iam_runtime;
REVOKE UPDATE (label) ON iam.credentials FROM iam_runtime;
