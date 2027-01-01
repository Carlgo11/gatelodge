-- An owner can correct a person's name and address, and change a guest's sponsor and end, after
-- confirming exactly that with a passkey. 0010 took these away while nothing used them.
-- To go back, first remove "person.edit" from the service, or it answers "unavailable". Then:
--   REVOKE UPDATE (display_name, email, sponsor_id, expires_at) ON iam.principals FROM iam_runtime;
--   DROP TRIGGER keep_owner_address ON iam.principals; DROP FUNCTION iam.keep_owner_address();
GRANT UPDATE (display_name, email, sponsor_id, expires_at) ON iam.principals TO iam_runtime;

-- Offline recovery finds an owner by address, so the service may never change one.
CREATE FUNCTION iam.keep_owner_address() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_user <> 'iam_operator' AND EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = OLD.id) THEN
    RAISE EXCEPTION 'the address of an owner is fixed' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER keep_owner_address BEFORE UPDATE ON iam.principals FOR EACH ROW
  WHEN (OLD.email IS DISTINCT FROM NEW.email) EXECUTE FUNCTION iam.keep_owner_address();
