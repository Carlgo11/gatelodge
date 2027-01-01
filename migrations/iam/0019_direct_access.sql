-- Access given to one person directly is a group of one, so that everything which decides about access
-- stays as it is. It has a person instead of a name, and nobody else can ever be in it.
-- An earlier service does not start with this. To go back, in one transaction, which ends all of it:
--   UPDATE iam.memberships SET revoked_at = now() WHERE revoked_at IS NULL
--     AND group_id IN (SELECT id FROM iam.groups WHERE principal_id IS NOT NULL);
--   ALTER TABLE iam.groups DROP CONSTRAINT groups_named, DISABLE TRIGGER final_facts;
--   UPDATE iam.groups SET label = id::text, state = 'archived' WHERE principal_id IS NOT NULL;
--   ALTER TABLE iam.groups ENABLE TRIGGER final_facts;
--   DROP TRIGGER one_person ON iam.memberships; DROP FUNCTION iam.refuse_company();
--   ALTER TABLE iam.groups DROP COLUMN principal_id, ALTER COLUMN label SET NOT NULL;
ALTER TABLE iam.groups ADD COLUMN principal_id uuid REFERENCES iam.principals (id),
  ALTER COLUMN label DROP NOT NULL,
  ADD CONSTRAINT groups_named CHECK ((label IS NULL) = (principal_id IS NOT NULL));

CREATE FUNCTION iam.refuse_company() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM iam.groups WHERE id = NEW.group_id AND principal_id <> NEW.principal_id) THEN
    RAISE EXCEPTION 'This access belongs to one person' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER one_person BEFORE INSERT ON iam.memberships FOR EACH ROW EXECUTE FUNCTION iam.refuse_company();

-- The login service names the person when it makes one, and can never change who that is.
GRANT INSERT (principal_id) ON iam.groups TO iam_runtime;
