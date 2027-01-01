-- A reason for a membership or a grant can be left out.
-- Without going back, an earlier service runs. To go back:
--   UPDATE iam.memberships SET reason = 'None given' WHERE reason IS NULL;
--   UPDATE iam.grants SET reason = 'None given' WHERE reason IS NULL;
--   ALTER TABLE iam.memberships ALTER COLUMN reason SET NOT NULL;
--   ALTER TABLE iam.grants ALTER COLUMN reason SET NOT NULL;
ALTER TABLE iam.memberships ALTER COLUMN reason DROP NOT NULL;
ALTER TABLE iam.grants ALTER COLUMN reason DROP NOT NULL;
