-- Application sessions get their own limits and evidence. They no longer end when the SSO session
-- goes idle or reaches its absolute limit. Ending the SSO session still ends them.
ALTER TABLE iam.applications
  ADD COLUMN session_absolute_minutes integer NOT NULL DEFAULT 480
    CHECK (session_absolute_minutes BETWEEN 1 AND 43200),
  ADD COLUMN session_idle_minutes integer NOT NULL DEFAULT 30,
  -- Oldest passkey verification accepted when signing in. Null accepts any live SSO session.
  ADD COLUMN max_authentication_age_minutes integer CHECK (max_authentication_age_minutes >= 1),
  ADD COLUMN required_acr text NOT NULL DEFAULT 'urn:sso:assurance:passkey-verified',
  ADD CHECK (session_idle_minutes BETWEEN 1 AND session_absolute_minutes);

ALTER TABLE iam.rp_sessions
  -- The one verified authentication this session was opened with. It never changes.
  ADD COLUMN authentication_event_id uuid REFERENCES iam.authentication_events (id),
  ADD COLUMN last_active_at timestamptz;
UPDATE iam.rp_sessions r SET last_active_at = r.created_at,
  authentication_event_id = (SELECT s.authentication_event_id FROM iam.sessions s WHERE s.id = r.session_id);
ALTER TABLE iam.rp_sessions
  ALTER COLUMN authentication_event_id SET NOT NULL,
  ALTER COLUMN last_active_at SET NOT NULL;

-- The only definition of a live application session. Revocation counts whatever the SSO session's
-- own time limits say.
CREATE FUNCTION iam.live_application_sessions(at timestamptz) RETURNS SETOF iam.rp_sessions
LANGUAGE sql STABLE AS $$
  SELECT r.* FROM iam.rp_sessions r
  JOIN iam.sessions s ON s.id = r.session_id AND s.principal_id = r.principal_id
  JOIN iam.principals p ON p.id = r.principal_id
  JOIN iam.authentication_events e ON e.id = r.authentication_event_id AND e.principal_id = r.principal_id
  JOIN iam.credentials c ON c.id = e.credential_id
  WHERE r.revoked_at IS NULL AND r.idle_expires_at > at AND r.absolute_expires_at > at
    AND s.revoked_at IS NULL AND s.epoch = p.session_epoch AND c.revoked_at IS NULL
$$;

GRANT UPDATE (session_absolute_minutes, session_idle_minutes, max_authentication_age_minutes, required_acr)
  ON iam.applications TO iam_operator;
GRANT UPDATE (last_active_at) ON iam.rp_sessions TO iam_runtime;
-- Shortening an application's limits applies to its open sessions.
GRANT SELECT ON iam.rp_sessions TO iam_operator;
GRANT UPDATE (idle_expires_at, absolute_expires_at) ON iam.rp_sessions TO iam_operator;
-- Signing in again renews the browser's session. The person it belongs to cannot change.
GRANT UPDATE (credential_id, authentication_event_id, absolute_expires_at) ON iam.sessions TO iam_runtime;
