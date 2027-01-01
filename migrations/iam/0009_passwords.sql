-- A password always comes with an authenticator app. Together they are one credential, so sessions,
-- evidence and revocation treat it like a passkey, and a password alone cannot be stored.
ALTER TABLE iam.credentials
  ADD COLUMN kind text NOT NULL DEFAULT 'passkey' CHECK (kind IN ('passkey', 'password')),
  ALTER COLUMN credential_id DROP NOT NULL,
  ALTER COLUMN public_key DROP NOT NULL,
  ALTER COLUMN counter DROP NOT NULL,
  ALTER COLUMN transports DROP NOT NULL,
  ALTER COLUMN backup_eligible DROP NOT NULL,
  ALTER COLUMN backup_state DROP NOT NULL,
  ADD CONSTRAINT credentials_shape CHECK (CASE kind
    WHEN 'passkey' THEN num_nulls(credential_id, public_key, counter, transports, backup_eligible, backup_state) = 0
    ELSE num_nonnulls(credential_id, public_key, counter, transports, backup_eligible, backup_state) = 0 END);
CREATE UNIQUE INDEX credentials_one_password ON iam.credentials (principal_id)
  WHERE kind = 'password' AND revoked_at IS NULL;

CREATE TABLE iam.password_secrets (
  credential_id uuid PRIMARY KEY REFERENCES iam.credentials (id),
  password_hash text NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
  -- Sealed with a key that is not in the database.
  totp_secret bytea NOT NULL,
  -- Every code works once.
  last_step bigint NOT NULL,
  -- Wrong codes after a correct password, since the last success.
  wrong_codes integer NOT NULL DEFAULT 0
);

ALTER TABLE iam.authentication_events
  DROP CONSTRAINT authentication_events_method_check,
  DROP CONSTRAINT authentication_events_user_verified_check,
  ADD CONSTRAINT authentication_events_method_check CHECK (method IN ('webauthn', 'password_totp')),
  ADD CONSTRAINT authentication_events_user_verified_check CHECK (user_verified = (method = 'webauthn'));

-- Only passkeys keep an owner recoverable, and owners have nothing weaker.
CREATE OR REPLACE FUNCTION iam.usable_keys(principal uuid) RETURNS bigint LANGUAGE sql STABLE AS $$
  SELECT count(*) FROM iam.credentials
  WHERE principal_id = principal AND revoked_at IS NULL AND kind = 'passkey'
$$;
CREATE FUNCTION iam.guard_password() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = NEW.principal_id) THEN
    RAISE EXCEPTION 'owners use passkeys only' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard_password BEFORE INSERT ON iam.credentials FOR EACH ROW
  WHEN (NEW.kind = 'password') EXECUTE FUNCTION iam.guard_password();

-- An email address names an account, instead of a username. Never proof of who someone is. Contact
-- data was free text, so nothing is guessed or dropped here.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM iam.principals WHERE contact IS NULL
      OR contact !~ '^[^[:space:]@]+@[^[:space:]@]+$' OR contact <> lower(contact))
    OR EXISTS (SELECT 1 FROM iam.principals WHERE state <> 'removed' GROUP BY contact HAVING count(*) > 1) THEN
    RAISE EXCEPTION 'every account needs an email address of its own before this upgrade'
      USING HINT = 'Set iam.principals.contact to a lower-case address with the iam_migrate role.';
  END IF;
END $$;
ALTER TABLE iam.principals RENAME COLUMN contact TO email;
ALTER TABLE iam.principals
  DROP COLUMN username,
  ALTER COLUMN email SET NOT NULL,
  ADD CONSTRAINT principals_email_check CHECK (email LIKE '%_@_%');
CREATE UNIQUE INDEX principals_email ON iam.principals (lower(email)) WHERE state <> 'removed';

GRANT SELECT, INSERT, DELETE ON iam.password_secrets TO iam_runtime;
GRANT UPDATE (last_step, wrong_codes) ON iam.password_secrets TO iam_runtime;
