-- Signing in to applications through the issuer.
-- A passkey check made for one login request can answer only that request.
ALTER TABLE iam.ceremonies ADD COLUMN login_request_digest bytea
  CHECK (login_request_digest IS NULL OR (length(login_request_digest) = 32 AND purpose = 'login'));

-- Which evidence stands behind each session the issuer remembers. Reuse takes its evidence from
-- here, never from whatever happened last in the same browser.
CREATE TABLE iam.provider_sessions (
  provider_sid text PRIMARY KEY CHECK (length(provider_sid) BETWEEN 1 AND 200),
  session_id uuid NOT NULL REFERENCES iam.sessions (id),
  authentication_event_id uuid NOT NULL REFERENCES iam.authentication_events (id),
  created_at timestamptz NOT NULL
);
CREATE INDEX provider_sessions_session ON iam.provider_sessions (session_id);
GRANT SELECT, INSERT ON iam.provider_sessions TO iam_runtime;
-- A login that is repeated because the issuer did not answer replaces its evidence.
GRANT UPDATE (session_id, authentication_event_id) ON iam.provider_sessions TO iam_runtime;
