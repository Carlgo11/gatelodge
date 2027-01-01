-- One sign-in may be allowed to use a code challenge again in an application that keeps the same one for
-- a while. The reviewed catalog says where, only without a nonce, and only the offline role writes it.
-- To go back, first take the setting out and register that. An earlier service refuses to run with
-- rights it does not know, so start it only after these:
--   ALTER TABLE iam.used_challenges DROP COLUMN session_id;
--   ALTER TABLE iam.applications DROP COLUMN challenge;
ALTER TABLE iam.applications ADD COLUMN challenge text NOT NULL DEFAULT 'once'
  CHECK (challenge IN ('once', 'session'));
-- The portal always needs a nonce, so this leaves it out too.
ALTER TABLE iam.applications ADD CONSTRAINT repeated_only_without_nonce
  CHECK (challenge = 'once' OR nonce = 'optional');
GRANT UPDATE (challenge) ON iam.applications TO iam_operator;

-- The sign-in that used it, where the same one may do so again. Otherwise empty, which matches none.
ALTER TABLE iam.used_challenges ADD COLUMN session_id uuid;
GRANT INSERT (session_id), SELECT (session_id) ON iam.used_challenges TO iam_runtime;
