-- The revocation worker reads the queue and the names of the issuer's sessions. It records what
-- became of each delivery and can neither queue work nor see who anyone is.
GRANT USAGE ON SCHEMA iam TO iam_worker;
GRANT SELECT ON iam.outbox TO iam_worker;
GRANT UPDATE (attempts, due_at, delivered_at, failed_at, last_outcome) ON iam.outbox TO iam_worker;
GRANT SELECT (provider_sid, session_id, authentication_event_id) ON iam.provider_sessions TO iam_worker;
GRANT SELECT (id, credential_id) ON iam.sessions, iam.authentication_events TO iam_worker;
CREATE INDEX outbox_failed ON iam.outbox (failed_at) WHERE failed_at IS NOT NULL;
