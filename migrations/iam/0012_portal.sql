-- One definition of a path to a right, for decisions and for what the portal shows.
CREATE FUNCTION iam.live_paths(at timestamptz) RETURNS TABLE (principal_id uuid, membership uuid,
  "grant" uuid, group_id uuid, permission_key text, resource_id uuid, valid_until timestamptz)
LANGUAGE sql STABLE AS $$
  SELECT m.principal_id, m.id, g.id, k.id, g.permission_key, g.resource_id, least(m.valid_until, g.valid_until)
  FROM iam.memberships m
  JOIN iam.groups k ON k.id = m.group_id AND k.state = 'active'
  JOIN iam.grants g ON g.group_id = m.group_id
  WHERE m.revoked_at IS NULL AND m.valid_from <= at AND (m.valid_until IS NULL OR m.valid_until > at)
    AND g.revoked_at IS NULL AND g.valid_from <= at AND (g.valid_until IS NULL OR g.valid_until > at)
$$;

-- Everything people can do before a policy adds its conditions. Explains, never decides: gatherFacts
-- in access.ts does. A test holds the two together.
CREATE FUNCTION iam.effective_rights(at timestamptz) RETURNS TABLE (principal_id uuid,
  application_id uuid, resource_id uuid, permission_key text, valid_until timestamptz)
LANGUAGE sql STABLE AS $$
  WITH live AS (
    SELECT p.id, p.expires_at FROM iam.principals p
    LEFT JOIN iam.principals s ON s.id = p.sponsor_id
    WHERE p.state = 'active' AND (p.expires_at IS NULL OR p.expires_at > at)
      AND (p.sponsor_id IS NULL OR (s.state = 'active' AND (s.expires_at IS NULL OR s.expires_at > at)))
  ), rights AS (
    SELECT l.principal_id, r.application_id, l.resource_id, l.permission_key,
      max(coalesce(l.valid_until, 'infinity')) AS until
    FROM iam.live_paths(at) l JOIN iam.resources r ON r.id = l.resource_id
    JOIN iam.applications a ON a.id = r.application_id AND a.enabled
      AND NOT a.requires_device_evidence AND a.client_id <> 'admin'
    GROUP BY 1, 2, 3, 4
  )
  SELECT r.principal_id, r.application_id, r.resource_id, r.permission_key,
    nullif(least(r.until, admission.until, live.expires_at), 'infinity')
  FROM rights r JOIN live ON live.id = r.principal_id
  JOIN rights admission ON admission.principal_id = r.principal_id
    AND admission.application_id = r.application_id AND admission.permission_key = 'application.open'
  UNION ALL
  SELECT o.principal_id, a.id, r.id, 'application.open', live.expires_at
  FROM iam.owners o JOIN live ON live.id = o.principal_id
  JOIN iam.applications a ON a.client_id = 'admin' AND a.enabled AND NOT a.requires_device_evidence
  JOIN iam.resources r ON r.application_id = a.id AND r.kind = 'application'
$$;

-- What became of queued sign-outs, for the audit page. The queue itself stays out of reach. Each one is
-- sent twice, so a row here stands for both.
CREATE VIEW iam.deliveries AS
  SELECT event_type, (payload->>'principalId')::uuid AS principal_id, created_at,
    CASE WHEN bool_or(failed_at IS NOT NULL) THEN 'failed' WHEN bool_and(delivered_at IS NOT NULL) THEN 'delivered'
      WHEN bool_or(delivered_at IS NOT NULL) THEN 'repeating' ELSE 'waiting' END AS status
  FROM iam.outbox GROUP BY event_type, payload, created_at;
GRANT SELECT ON iam.deliveries TO iam_runtime;

-- The portal replaces the reference it got from the issuer with a secret only its browser has.
GRANT UPDATE (digest) ON iam.rp_sessions TO iam_runtime;

-- The audit page looks up what one person did and what happened to them.
CREATE INDEX audit_events_actor ON iam.audit_events (actor_id, sequence);
CREATE INDEX audit_events_target ON iam.audit_events (target_id, sequence);
CREATE INDEX changes_age ON iam.changes (created_at);
