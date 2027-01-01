-- The audit page reads only the newest and the failed sign-outs, however many there have been. This
-- view hands over plain rows, so that the indexes work. The queue's payload stays out of reach.
-- Without going back, an earlier service runs, but its audit page fails. To go back:
--   DROP INDEX iam.outbox_newest, iam.outbox_person; DROP VIEW iam.deliveries;
--   ALTER TABLE iam.changes DROP CONSTRAINT applied_while_open;
--   and run the CREATE VIEW iam.deliveries and its GRANT from 0012 again.
DROP VIEW iam.deliveries;
CREATE VIEW iam.deliveries AS
  -- Each one is sent twice, and both rows have the same work.
  SELECT event_type, payload->>'principalId' AS principal, md5(payload::text) AS work, created_at,
    delivered_at IS NOT NULL AS delivered, failed_at
  FROM iam.outbox;
GRANT SELECT ON iam.deliveries TO iam_runtime;
CREATE INDEX outbox_newest ON iam.outbox (created_at);
CREATE INDEX outbox_person ON iam.outbox ((payload->>'principalId'), created_at);

-- A change is made while it is open. Otherwise the service could date one so that the worker deletes it.
ALTER TABLE iam.changes ADD CONSTRAINT applied_while_open
  CHECK (applied_at BETWEEN created_at AND expires_at) NOT VALID;
