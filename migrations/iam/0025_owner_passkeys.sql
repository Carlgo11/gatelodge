-- How many passkeys an owner needs is a fact of the installation. It is one, unless the offline role
-- raised it. Owners who are here stay as they are.
-- An earlier service runs with this, and asks for two at the next setup. So the number must not be above
-- 2 then, or nobody can finish one. There is no need to go back for it. Afterwards owners with one passkey stay active, but do not count as ready. So first set the
-- number to 2 and have every owner add a second one. To go back:
--   DROP TRIGGER serialize_requirement ON iam.installation;
--   DROP FUNCTION iam.serialize_requirement();
--   CREATE OR REPLACE FUNCTION iam.needed_owner_keys() RETURNS bigint LANGUAGE sql STABLE AS 'SELECT 2::bigint';
--   ALTER TABLE iam.installation DROP COLUMN owner_passkeys;
-- The guards below stay then, with the number of 0002. They are stricter about the last passkey, and
-- end a suspension with one.
ALTER TABLE iam.installation ADD COLUMN owner_passkeys smallint NOT NULL DEFAULT 1
  CHECK (owner_passkeys BETWEEN 1 AND 5);
GRANT UPDATE (owner_passkeys) ON iam.installation TO iam_operator;

-- Without an installation the most, so that nothing passes because a number is missing.
CREATE OR REPLACE FUNCTION iam.needed_owner_keys() RETURNS bigint LANGUAGE sql STABLE AS $$
  SELECT coalesce((SELECT owner_passkeys FROM iam.installation), 5)::bigint
$$;

CREATE OR REPLACE FUNCTION iam.other_owner_ready(excluded uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM iam.owners o JOIN iam.principals p ON p.id = o.principal_id
    WHERE p.id <> excluded AND p.state = 'active' AND p.expires_at IS NULL
      AND iam.usable_keys(p.id) >= iam.needed_owner_keys())
$$;

CREATE OR REPLACE FUNCTION iam.guard_principal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state = 'removed' AND NEW.state <> 'removed' THEN
    RAISE EXCEPTION 'removed is terminal' USING ERRCODE = 'check_violation';
  END IF;
  -- Only the offline role may take the last owner out of service or restart enrollment.
  IF current_user <> 'iam_operator' AND EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = OLD.id) THEN
    PERFORM iam.serialize_owner_change();
    -- A suspended owner can't sign in to add one, so a raised number must not hold them there.
    IF NEW.state = 'active' AND (iam.usable_keys(OLD.id) < 1 OR
       (OLD.state NOT IN ('active', 'suspended') AND iam.usable_keys(OLD.id) < iam.needed_owner_keys())) THEN
      RAISE EXCEPTION 'an owner needs more passkeys' USING ERRCODE = 'check_violation';
    END IF;
    -- Otherwise a suspension would be a way around the number.
    IF NEW.state = 'suspended' AND OLD.state NOT IN ('active', 'suspended') THEN
      RAISE EXCEPTION 'this owner is not set up' USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.state <> 'active' OR NEW.expires_at IS NOT NULL) AND NOT iam.other_owner_ready(OLD.id) THEN
      RAISE EXCEPTION 'last owner' USING ERRCODE = 'check_violation', CONSTRAINT = 'last_owner';
    END IF;
  END IF;
  RETURN NEW;
END $$;

-- An active owner always keeps one, and can't go further below the number. The last owner who is
-- ready keeps the number.
CREATE OR REPLACE FUNCTION iam.guard_credential() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  keys bigint;
  needed bigint;
BEGIN
  IF current_user <> 'iam_operator' AND EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = OLD.principal_id) THEN
    PERFORM iam.serialize_owner_change();
    IF EXISTS (SELECT 1 FROM iam.principals WHERE id = OLD.principal_id AND state = 'active') THEN
      keys := iam.usable_keys(OLD.principal_id);
      needed := iam.needed_owner_keys();
      IF keys <= 1 OR keys < needed THEN
        RAISE EXCEPTION 'an owner needs a passkey' USING ERRCODE = 'check_violation', CONSTRAINT = 'last_credential';
      END IF;
      IF keys <= needed AND NOT iam.other_owner_ready(OLD.principal_id) THEN
        RAISE EXCEPTION 'last owner' USING ERRCODE = 'check_violation', CONSTRAINT = 'last_owner';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION iam.guard_installation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (OLD.state = 'active' AND NEW.state <> 'active') OR NEW.recovery_epoch < OLD.recovery_epoch THEN
    RAISE EXCEPTION 'installation cannot be reopened' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.state <> 'active' AND NEW.state = 'active' AND NOT EXISTS (
    SELECT 1 FROM iam.owners o JOIN iam.principals p ON p.id = o.principal_id
    WHERE p.state = 'active' AND iam.usable_keys(p.id) >= iam.needed_owner_keys()) THEN
    RAISE EXCEPTION 'no owner is ready' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;

-- Whoever counts passkeys under the lock has to see the number that holds.
CREATE FUNCTION iam.serialize_requirement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM iam.serialize_owner_change();
  RETURN NEW;
END $$;
CREATE TRIGGER serialize_requirement BEFORE UPDATE OF owner_passkeys ON iam.installation
  FOR EACH ROW EXECUTE FUNCTION iam.serialize_requirement();
