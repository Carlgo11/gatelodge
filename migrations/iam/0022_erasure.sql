-- A removed person can be erased, also one who was an owner. Offline recovery passes over removed
-- owners, so their address no longer has to stay.
-- An earlier service runs with this. To go back, run the CREATE FUNCTION iam.keep_owner_address()
-- from 0014 again, as CREATE OR REPLACE.
CREATE OR REPLACE FUNCTION iam.keep_owner_address() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_user <> 'iam_operator' AND OLD.state <> 'removed'
     AND EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = OLD.id) THEN
    RAISE EXCEPTION 'the address of an owner is fixed' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
