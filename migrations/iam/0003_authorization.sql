-- Applications, groups, grants and the records that protected operations need.
-- The registry is written by the offline role only. The service reads it.
CREATE EXTENSION btree_gist SCHEMA iam;

CREATE TABLE iam.applications (
  id uuid PRIMARY KEY,
  client_id text NOT NULL UNIQUE CHECK (client_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  enabled boolean NOT NULL DEFAULT true,
  -- No source of device evidence exists yet, so this denies every request.
  requires_device_evidence boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL
);

-- Every application also has one resource of kind "application" for admission.
CREATE TABLE iam.resources (
  id uuid PRIMARY KEY,
  application_id uuid NOT NULL REFERENCES iam.applications (id),
  kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{0,62}$'),
  key text NOT NULL CHECK (length(key) BETWEEN 1 AND 200),
  label text NOT NULL CHECK (length(label) BETWEEN 1 AND 200),
  UNIQUE (application_id, kind, key),
  UNIQUE (id, kind),
  CHECK (kind <> 'application' OR key = 'self')
);

-- Administration is a separate namespace. No grant can name it.
CREATE TABLE iam.permissions (
  key text PRIMARY KEY,
  kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{0,62}$' AND kind NOT IN ('administration', 'owner', 'iam')),
  action text NOT NULL CHECK (action ~ '^[a-z][a-z0-9_]{0,62}$'),
  UNIQUE (key, kind),
  CHECK (key = kind || '.' || action)
);
INSERT INTO iam.permissions VALUES ('application.open', 'application', 'open');

CREATE TABLE iam.groups (
  id uuid PRIMARY KEY,
  label text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'archived')),
  version integer NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX groups_label ON iam.groups (lower(label)) WHERE state = 'active';

-- Validity is half open: valid_from <= now < valid_until. Rows are ended, never edited.
CREATE TABLE iam.memberships (
  id uuid PRIMARY KEY,
  group_id uuid NOT NULL REFERENCES iam.groups (id),
  principal_id uuid NOT NULL REFERENCES iam.principals (id),
  valid_from timestamptz NOT NULL,
  valid_until timestamptz CHECK (valid_until > valid_from),
  assigned_by uuid NOT NULL REFERENCES iam.principals (id),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
  created_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CONSTRAINT memberships_overlap EXCLUDE USING gist (
    group_id WITH =, principal_id WITH =,
    tstzrange(valid_from, valid_until) WITH &&) WHERE (revoked_at IS NULL)
);
CREATE INDEX memberships_principal ON iam.memberships (principal_id) WHERE revoked_at IS NULL;

CREATE TABLE iam.grants (
  id uuid PRIMARY KEY,
  group_id uuid NOT NULL REFERENCES iam.groups (id),
  permission_key text NOT NULL,
  resource_id uuid NOT NULL,
  -- Shared by both keys, so a permission cannot meet a resource of another kind.
  kind text NOT NULL,
  valid_from timestamptz NOT NULL,
  valid_until timestamptz CHECK (valid_until > valid_from),
  issued_by uuid NOT NULL REFERENCES iam.principals (id),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
  created_at timestamptz NOT NULL,
  revoked_at timestamptz,
  FOREIGN KEY (permission_key, kind) REFERENCES iam.permissions (key, kind),
  FOREIGN KEY (resource_id, kind) REFERENCES iam.resources (id, kind),
  CONSTRAINT grants_overlap EXCLUDE USING gist (
    group_id WITH =, permission_key WITH =, resource_id WITH =,
    tstzrange(valid_from, valid_until) WITH &&) WHERE (revoked_at IS NULL)
);
CREATE INDEX grants_group ON iam.grants (group_id) WHERE revoked_at IS NULL;

-- One application's reference to a login session. Dead as soon as that session is.
CREATE TABLE iam.rp_sessions (
  id uuid PRIMARY KEY,
  digest bytea NOT NULL UNIQUE CHECK (length(digest) = 32),
  application_id uuid NOT NULL REFERENCES iam.applications (id),
  session_id uuid NOT NULL REFERENCES iam.sessions (id),
  principal_id uuid NOT NULL REFERENCES iam.principals (id),
  created_at timestamptz NOT NULL,
  idle_expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CHECK (idle_expires_at <= absolute_expires_at)
);
CREATE INDEX rp_sessions_session ON iam.rp_sessions (session_id) WHERE revoked_at IS NULL;

-- One exact pending change that needs fresh verification. Only applied_at ever changes.
CREATE TABLE iam.operations (
  id uuid PRIMARY KEY,
  rp_session_id uuid NOT NULL REFERENCES iam.rp_sessions (id),
  permission_key text NOT NULL REFERENCES iam.permissions (key),
  resource_id uuid NOT NULL REFERENCES iam.resources (id),
  request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
  -- What the person is shown and confirms. Never taken from the application again.
  change jsonb NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
  applied_at timestamptz
);
CREATE INDEX operations_open ON iam.operations (rp_session_id) WHERE applied_at IS NULL;
ALTER TABLE iam.ceremonies DROP CONSTRAINT ceremonies_purpose_check;
ALTER TABLE iam.ceremonies ADD CONSTRAINT ceremonies_purpose_check
  CHECK (purpose IN ('enroll', 'add_key', 'login', 'revoke_key', 'operation'));

-- Lets an owner's client retry a change without repeating it.
CREATE TABLE iam.idempotency (
  actor_id uuid NOT NULL REFERENCES iam.principals (id),
  key uuid NOT NULL,
  request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
  result jsonb NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (actor_id, key)
);

-- Work for the revocation worker. The random id is also the deduplication key.
CREATE TABLE iam.outbox (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_type text NOT NULL,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL,
  due_at timestamptz NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  delivered_at timestamptz,
  failed_at timestamptz,
  last_outcome text
);
CREATE INDEX outbox_due ON iam.outbox (due_at) WHERE delivered_at IS NULL AND failed_at IS NULL;

-- Refusals of every caller are now counted before another is recorded.
DROP INDEX iam.audit_events_anonymous;
CREATE INDEX audit_events_denied ON iam.audit_events (event_type, occurred_at) WHERE outcome = 'denied';

CREATE TRIGGER final_facts BEFORE UPDATE ON iam.memberships FOR EACH ROW
  WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
  EXECUTE FUNCTION iam.refuse_reversal();
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.grants FOR EACH ROW
  WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
  EXECUTE FUNCTION iam.refuse_reversal();
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.rp_sessions FOR EACH ROW
  WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
  EXECUTE FUNCTION iam.refuse_reversal();
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.operations FOR EACH ROW
  WHEN (OLD.applied_at IS NOT NULL AND NEW.applied_at IS DISTINCT FROM OLD.applied_at)
  EXECUTE FUNCTION iam.refuse_reversal();
CREATE TRIGGER guard_counters BEFORE UPDATE ON iam.groups FOR EACH ROW
  WHEN (NEW.version::bigint - OLD.version NOT IN (0, 1)) EXECUTE FUNCTION iam.refuse_counter_jump();
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.groups FOR EACH ROW
  WHEN (OLD.state = 'archived') EXECUTE FUNCTION iam.refuse_reversal();

GRANT SELECT ON iam.applications, iam.resources, iam.permissions TO iam_runtime, iam_operator;
GRANT INSERT ON iam.applications, iam.resources, iam.permissions TO iam_operator;
GRANT UPDATE (name, enabled, requires_device_evidence) ON iam.applications TO iam_operator;
GRANT UPDATE (label) ON iam.resources TO iam_operator;

GRANT SELECT ON iam.groups TO iam_runtime;
-- New groups always start at version 1.
GRANT INSERT (id, label, created_at) ON iam.groups TO iam_runtime;
GRANT SELECT, INSERT ON iam.memberships, iam.grants, iam.rp_sessions, iam.operations,
  iam.idempotency TO iam_runtime;
GRANT UPDATE (label, state, version) ON iam.groups TO iam_runtime;
GRANT UPDATE (revoked_at) ON iam.memberships, iam.grants TO iam_runtime;
GRANT UPDATE (idle_expires_at, revoked_at) ON iam.rp_sessions TO iam_runtime;
GRANT UPDATE (applied_at) ON iam.operations TO iam_runtime;
GRANT UPDATE (request_digest, result, expires_at) ON iam.idempotency TO iam_runtime;
GRANT INSERT (event_type, payload, created_at, due_at) ON iam.outbox TO iam_runtime, iam_operator;
GRANT SELECT ON iam.memberships, iam.grants, iam.groups TO iam_operator;
