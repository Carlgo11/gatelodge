-- What an application learns about a person beyond their ID, in the ID token only. Nothing by default.
-- The reviewed catalog says it, and only the offline role writes it.
-- An earlier service runs with this, and sends none. To go back:
--   ALTER TABLE iam.applications DROP COLUMN claims;
--   DROP INDEX iam.outbox_consents, iam.outbox_urgent;
-- The column that the view got can stay.
ALTER TABLE iam.applications ADD COLUMN claims jsonb NOT NULL DEFAULT '{}'
  CHECK (jsonb_typeof(claims) = 'object');
ALTER TABLE iam.applications ADD CONSTRAINT administration_gets_no_claims
  CHECK (client_id <> 'admin' OR claims = '{}');
GRANT UPDATE (claims) ON iam.applications TO iam_operator;

-- One entry for what the issuer keeps of one sign-in, however often its page is loaded.
CREATE UNIQUE INDEX outbox_consents ON iam.outbox ((payload->>'consentId'))
  WHERE event_type = 'consent.ended';
-- What ends access is looked for first.
CREATE INDEX outbox_urgent ON iam.outbox (due_at)
  WHERE delivered_at IS NULL AND failed_at IS NULL AND event_type <> 'consent.ended';
-- Erasing a name has to know when the issuer forgot it.
CREATE OR REPLACE VIEW iam.deliveries AS
  SELECT event_type, payload->>'principalId' AS principal, md5(payload::text) AS work, created_at,
    delivered_at IS NOT NULL AS delivered, failed_at, delivered_at
  FROM iam.outbox;
