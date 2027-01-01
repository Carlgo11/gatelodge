-- Which policy files the login service was started with, and when that version first answered. Only for
-- owners to look at. No decision reads it.
-- To go back, start the earlier service only after this, or it refuses to run with rights it does not know:
--   DROP TABLE iam.policy_starts;
CREATE TABLE iam.policy_starts (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  revision text CHECK (length(revision) <= 200),
  digest text CHECK (length(digest) <= 200),
  -- What was wrong with the files. Those have no version.
  problem text CHECK (length(problem) <= 500),
  started_at timestamptz NOT NULL DEFAULT now(),
  answered_at timestamptz,
  CHECK ((revision IS NULL) = (digest IS NULL) AND (revision IS NULL) <> (problem IS NULL)),
  CHECK (answered_at IS NULL OR revision IS NOT NULL)
);
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.policy_starts FOR EACH ROW
  WHEN (OLD.answered_at IS NOT NULL AND NEW.answered_at IS DISTINCT FROM OLD.answered_at)
  EXECUTE FUNCTION iam.refuse_reversal();
-- The database sets the start. Nobody changes or deletes a row.
GRANT SELECT, INSERT (revision, digest, problem), UPDATE (answered_at) ON iam.policy_starts TO iam_runtime;
