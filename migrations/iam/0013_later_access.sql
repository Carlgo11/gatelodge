-- Names need not be unique. Where two are the same, they say which one is meant.
CREATE FUNCTION iam.resource_label(resource uuid) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT r.label || CASE WHEN EXISTS (SELECT 1 FROM iam.resources t
      WHERE t.application_id = r.application_id AND t.label = r.label AND t.id <> r.id)
    THEN ' (' || r.kind || ' ' || r.key || ')' ELSE '' END
  FROM iam.resources r WHERE r.id = resource
$$;
CREATE FUNCTION iam.application_label(application uuid) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT a.name || CASE WHEN EXISTS (SELECT 1 FROM iam.applications t WHERE t.name = a.name AND t.id <> a.id)
    THEN ' (' || a.client_id || ')' ELSE '' END
  FROM iam.applications a WHERE a.id = application
$$;

-- Everything the groups give people from that time on: when, and what still has to happen before any
-- of it works. For the people named, or for everyone. Someone who was removed or has expired gets
-- nothing, because nothing they wait for brings them back. Each person's rights are read once, however
-- many dates they start on, because the portal holds a lock that others wait for.
CREATE FUNCTION iam.access_periods(people uuid[], at timestamptz) RETURNS TABLE (principal_id uuid,
  application_id uuid, resource_id uuid, permission_key text, periods tstzmultirange, waiting text[])
LANGUAGE sql STABLE AS $$
  WITH paths AS (
    SELECT m.principal_id, r.application_id, g.resource_id, g.permission_key,
      range_agg(tstzrange(greatest(m.valid_from, g.valid_from), least(m.valid_until, g.valid_until))) AS periods
    FROM iam.memberships m
    JOIN iam.groups k ON k.id = m.group_id AND k.state = 'active'
    JOIN iam.grants g ON g.group_id = m.group_id
    JOIN iam.resources r ON r.id = g.resource_id
    WHERE m.revoked_at IS NULL AND g.revoked_at IS NULL AND (people IS NULL OR m.principal_id = ANY (people))
      AND greatest(m.valid_from, g.valid_from) < coalesce(least(m.valid_until, g.valid_until), 'infinity')
      AND coalesce(least(m.valid_until, g.valid_until), 'infinity') > at
    GROUP BY 1, 2, 3, 4
  ), rights AS (
    -- Nothing in an application works while the application itself may not be opened.
    SELECT p.principal_id, p.application_id, p.resource_id, p.permission_key,
      p.periods * range_agg(p.periods) FILTER (WHERE p.permission_key = 'application.open')
        OVER (PARTITION BY p.principal_id, p.application_id) AS periods
    FROM paths p JOIN iam.applications a ON a.id = p.application_id AND a.client_id <> 'admin'
    UNION ALL
    SELECT o.principal_id, a.id, r.id, 'application.open', '{(,)}'::tstzmultirange
    FROM iam.owners o JOIN iam.applications a ON a.client_id = 'admin'
    JOIN iam.resources r ON r.application_id = a.id AND r.kind = 'application'
    WHERE people IS NULL OR o.principal_id = ANY (people)
  ), limited AS (
    SELECT r.principal_id, r.application_id, r.resource_id, r.permission_key,
      r.periods * tstzmultirange(tstzrange(at, least(p.expires_at, s.expires_at))) AS periods,
      array_remove(ARRAY[CASE p.state WHEN 'active' THEN NULL WHEN 'suspended' THEN 'suspended' ELSE 'setup' END,
        CASE WHEN s.state <> 'active' THEN 'sponsor' END, CASE WHEN NOT a.enabled THEN 'application' END,
        CASE WHEN a.requires_device_evidence THEN 'device' END], NULL) AS waiting
    FROM rights r JOIN iam.applications a ON a.id = r.application_id
    JOIN iam.principals p ON p.id = r.principal_id LEFT JOIN iam.principals s ON s.id = p.sponsor_id
    WHERE p.state <> 'removed' AND (p.expires_at IS NULL OR p.expires_at > at)
      AND (p.sponsor_id IS NULL OR (s.state <> 'removed' AND (s.expires_at IS NULL OR s.expires_at > at)))
  )
  SELECT * FROM limited WHERE NOT isempty(limited.periods)
$$;

-- What works at that time: the same rules, with nothing left to wait for.
CREATE OR REPLACE FUNCTION iam.effective_rights(at timestamptz) RETURNS TABLE (principal_id uuid,
  application_id uuid, resource_id uuid, permission_key text, valid_until timestamptz)
LANGUAGE sql STABLE AS $$
  SELECT e.principal_id, e.application_id, e.resource_id, e.permission_key, upper(now.period)
  FROM iam.access_periods(NULL, at) e CROSS JOIN LATERAL unnest(e.periods) now (period)
  WHERE e.waiting = '{}' AND now.period @> at
$$;
