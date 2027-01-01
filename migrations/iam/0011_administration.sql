-- The administration portal. Owners are admitted by their assignment, never through a group.
ALTER TABLE iam.applications ADD CONSTRAINT administration_passkey_only
  CHECK (client_id <> 'admin' OR allowed_methods = ARRAY['passkey']);

-- One exact change an owner was shown. It is made from this copy, once, after a passkey check for it.
CREATE TABLE iam.changes (
  id uuid PRIMARY KEY,
  -- The portal session it was prepared in. No other one can confirm or make it.
  rp_session_id uuid NOT NULL REFERENCES iam.rp_sessions (id),
  type text NOT NULL CHECK (type ~ '^[a-z]+\.[a-z_]+$'),
  request jsonb NOT NULL,
  -- What the owner was told would happen. If that is no longer true, nothing happens.
  effects jsonb NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
  applied_at timestamptz
);
CREATE INDEX changes_open ON iam.changes (rp_session_id) WHERE applied_at IS NULL;
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.changes FOR EACH ROW
  WHEN (OLD.applied_at IS NOT NULL AND NEW.applied_at IS DISTINCT FROM OLD.applied_at)
  EXECUTE FUNCTION iam.refuse_reversal();
GRANT SELECT, INSERT ON iam.changes TO iam_runtime;
GRANT UPDATE (applied_at) ON iam.changes TO iam_runtime;
