-- Whatever a service that somebody took over writes, old records are deleted, people can be erased and
-- owners recovered. Restart the services with this, because their open connections expect smaller counters.
-- An earlier service runs with this, and the counters can stay large. To go back:
--   DROP VIEW iam.deliveries;
--   CREATE VIEW iam.deliveries AS SELECT event_type, payload->>'principalId' AS principal,
--     md5(payload::text) AS work, created_at, delivered_at IS NOT NULL AS delivered, failed_at, delivered_at FROM iam.outbox;
--   ALTER VIEW iam.deliveries OWNER TO iam_migrate; GRANT SELECT ON iam.deliveries TO iam_runtime;
--   ALTER TABLE iam.outbox DROP COLUMN queued_at;

-- Calculated from the clock, so that no stored date can go past the end of time.
CREATE OR REPLACE FUNCTION iam.change_is_old(applied_at timestamptz, expires_at timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN applied_at IS NOT NULL THEN applied_at <= now() - interval '1 year'
    ELSE expires_at <= now() - interval '90 days' END
$$;

-- When the database got the entry. Nobody else can say it.
ALTER TABLE iam.outbox ADD COLUMN queued_at timestamptz NOT NULL DEFAULT now();
UPDATE iam.outbox SET queued_at = least(created_at, queued_at) WHERE delivered_at IS NULL;

-- What distrust-restored sets aside is due never, because ending everyone covers it.
CREATE OR REPLACE VIEW iam.deliveries AS
  SELECT event_type, payload->>'principalId' AS principal, md5(payload::text) AS work, created_at,
    delivered_at IS NOT NULL OR due_at = 'infinity' AS delivered, failed_at, delivered_at, queued_at
  FROM iam.outbox;

-- Single steps can't use these up. A trigger that names a column has to go while its type changes.
DROP TRIGGER guard_counters ON iam.principals;
ALTER TABLE iam.principals ALTER COLUMN version TYPE bigint, ALTER COLUMN session_epoch TYPE bigint;
ALTER TABLE iam.sessions ALTER COLUMN epoch TYPE bigint;
CREATE TRIGGER guard_counters BEFORE UPDATE ON iam.principals FOR EACH ROW
  WHEN (NEW.version - OLD.version NOT IN (0, 1) OR NEW.session_epoch - OLD.session_epoch NOT IN (0, 1))
  EXECUTE FUNCTION iam.refuse_counter_jump();
