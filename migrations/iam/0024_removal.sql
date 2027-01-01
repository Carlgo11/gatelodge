-- An application can be removed for good. Its ID stays here, so that nobody gets it again together with
-- what was given to the one before it. Only the offline role removes one.
-- An earlier service runs with this. An earlier operator would enable a removed application again if
-- these are gone, so first be sure that none is needed. To go back:
--   DROP TRIGGER guard_removed ON iam.grants;
--   DROP FUNCTION iam.guard_removed();
--   REVOKE UPDATE (revoked_at) ON iam.grants FROM iam_operator;
--   REVOKE SELECT (name) ON public.iam_migrations FROM iam_operator;
--   DROP TRIGGER final_facts ON iam.applications;
--   ALTER TABLE iam.applications DROP COLUMN removed_at;
ALTER TABLE iam.applications ADD COLUMN removed_at timestamptz,
  ADD CONSTRAINT removed_stays_closed CHECK (removed_at IS NULL OR NOT enabled),
  ADD CONSTRAINT administration_stays CHECK (removed_at IS NULL OR client_id <> 'admin');
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.applications FOR EACH ROW
  WHEN (OLD.removed_at IS NOT NULL AND NEW.removed_at IS DISTINCT FROM OLD.removed_at)
  EXECUTE FUNCTION iam.refuse_reversal();

-- Whichever role or version asks. Those that take a grant back still can.
CREATE FUNCTION iam.guard_removed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM iam.resources r JOIN iam.applications a ON a.id = r.application_id
      WHERE r.id = NEW.resource_id AND a.removed_at IS NOT NULL) THEN
    RAISE EXCEPTION 'the application was removed' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard_removed BEFORE INSERT ON iam.grants
  FOR EACH ROW EXECUTE FUNCTION iam.guard_removed();

-- Removing an application ends what was given in it, to groups and to single people.
GRANT UPDATE (removed_at) ON iam.applications TO iam_operator;
GRANT UPDATE (revoked_at) ON iam.grants TO iam_operator;
-- To say which migrations are missing.
GRANT SELECT (name) ON public.iam_migrations TO iam_operator;
