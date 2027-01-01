-- Change records hold names, addresses and reasons, so they are deleted with age: a year after the
-- change was made, or 90 days after one that nobody confirmed ran out.
-- To go back, start the earlier worker only after these, or it refuses to run with this right:
--   REVOKE SELECT (applied_at, expires_at), DELETE ON iam.changes FROM iam_worker;
--   DROP TRIGGER guard_age ON iam.changes; DROP FUNCTION iam.refuse_early_deletion();
--   DROP FUNCTION iam.change_is_old(timestamptz, timestamptz);
CREATE FUNCTION iam.change_is_old(applied_at timestamptz, expires_at timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT coalesce(applied_at + interval '1 year', expires_at + interval '90 days') <= now()
$$;

-- Whoever takes over the worker still cannot erase what happened recently.
CREATE FUNCTION iam.refuse_early_deletion() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'too recent to delete' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER guard_age BEFORE DELETE ON iam.changes FOR EACH ROW
  WHEN (NOT iam.change_is_old(OLD.applied_at, OLD.expires_at))
  EXECUTE FUNCTION iam.refuse_early_deletion();

-- The worker does this, because it serves nobody. It cannot read what a change says.
GRANT SELECT (applied_at, expires_at), DELETE ON iam.changes TO iam_worker;
