-- An application may be allowed to leave out the nonce. The reviewed catalog says which one, and only
-- the offline role writes it. The service reads it with the rest of the application.
-- To go back, first set every application back to required. Start the earlier service and worker only
-- after these, or they refuse to run with rights they do not know:
--   DROP TABLE iam.used_challenges; DROP FUNCTION iam.challenge_is_old(timestamptz);
--   ALTER TABLE iam.applications DROP COLUMN nonce;
ALTER TABLE iam.applications ADD COLUMN nonce text NOT NULL DEFAULT 'required'
  CHECK (nonce IN ('required', 'optional'));
ALTER TABLE iam.applications ADD CONSTRAINT administration_needs_nonce
  CHECK (client_id <> 'admin' OR nonce = 'required');
GRANT UPDATE (nonce) ON iam.applications TO iam_operator;

-- Without a nonce only PKCE ties a code to the browser that asked for it, and a challenge that never
-- changes would undo that. So each one opens an application once. Written with the application's
-- session, so only for someone who is signed in and allowed.
CREATE TABLE iam.used_challenges (
  application_id uuid NOT NULL REFERENCES iam.applications (id),
  challenge_digest bytea NOT NULL CHECK (length(challenge_digest) = 32),
  -- The consent request it answered. That one may be answered again, if the issuer missed the answer.
  request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (application_id, challenge_digest)
);
-- The service cannot choose the time, and so cannot make one look old.
GRANT INSERT (application_id, challenge_digest, request_digest) ON iam.used_challenges TO iam_runtime;
GRANT SELECT (application_id, challenge_digest, request_digest) ON iam.used_challenges TO iam_runtime;

-- As long as the longest session of an application can last.
CREATE FUNCTION iam.challenge_is_old(created_at timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$ SELECT created_at + interval '30 days' <= now() $$;
CREATE TRIGGER guard_age BEFORE DELETE ON iam.used_challenges FOR EACH ROW
  WHEN (NOT iam.challenge_is_old(OLD.created_at))
  EXECUTE FUNCTION iam.refuse_early_deletion();
-- The worker deletes them without learning which application they belong to.
GRANT SELECT (created_at), DELETE ON iam.used_challenges TO iam_worker;
