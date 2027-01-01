-- Identity, enrollment and sessions. iam_runtime serves requests. iam_operator is the offline
-- recovery role and is the only one that can initialize the installation or assign an owner.
CREATE TABLE iam.installation (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  state text NOT NULL CHECK (state IN ('pending', 'active')),
  recovery_epoch integer NOT NULL DEFAULT 0,
  initialized_at timestamptz NOT NULL,
  activated_at timestamptz,
  CHECK ((state = 'active') = (activated_at IS NOT NULL))
);

CREATE TABLE iam.principals (
  id uuid PRIMARY KEY,
  username text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  contact text CHECK (length(contact) <= 320),
  kind text NOT NULL CHECK (kind IN ('member', 'sponsored_guest')),
  sponsor_id uuid REFERENCES iam.principals (id),
  state text NOT NULL CHECK (state IN ('pending', 'active', 'suspended', 'recovering', 'removed')),
  expires_at timestamptz,
  version integer NOT NULL DEFAULT 1,
  session_epoch integer NOT NULL DEFAULT 0,
  webauthn_handle bytea NOT NULL UNIQUE CHECK (length(webauthn_handle) = 32),
  created_at timestamptz NOT NULL,
  CHECK (sponsor_id <> id),
  CHECK (kind = 'member' OR (sponsor_id IS NOT NULL AND expires_at IS NOT NULL)),
  CHECK (kind = 'sponsored_guest' OR sponsor_id IS NULL)
);
-- A removed principal keeps its row. Its name may be reused by a new, unrelated principal.
CREATE UNIQUE INDEX principals_username ON iam.principals (username) WHERE state <> 'removed';
CREATE INDEX principals_sponsor ON iam.principals (sponsor_id) WHERE sponsor_id IS NOT NULL;

CREATE TABLE iam.owners (
  principal_id uuid PRIMARY KEY REFERENCES iam.principals (id),
  assigned_at timestamptz NOT NULL
);

CREATE TABLE iam.invitations (
  id uuid PRIMARY KEY,
  principal_id uuid NOT NULL REFERENCES iam.principals (id),
  purpose text NOT NULL CHECK (purpose IN ('bootstrap', 'enrollment', 'recovery')),
  digest bytea NOT NULL UNIQUE CHECK (length(digest) = 32),
  issued_by uuid REFERENCES iam.principals (id),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
  redeemed_at timestamptz,
  revoked_at timestamptz
);
CREATE UNIQUE INDEX invitations_one_live ON iam.invitations (principal_id)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE iam.credentials (
  id uuid PRIMARY KEY,
  -- Unique for revoked credentials too, so a key can never move to another account.
  credential_id bytea NOT NULL UNIQUE,
  principal_id uuid NOT NULL REFERENCES iam.principals (id),
  public_key bytea NOT NULL,
  counter bigint NOT NULL CHECK (counter >= 0),
  transports text[] NOT NULL,
  backup_eligible boolean NOT NULL,
  backup_state boolean NOT NULL,
  label text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
  created_at timestamptz NOT NULL,
  last_used_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX credentials_principal ON iam.credentials (principal_id) WHERE revoked_at IS NULL;

CREATE TABLE iam.authentication_events (
  id uuid PRIMARY KEY,
  principal_id uuid NOT NULL REFERENCES iam.principals (id),
  credential_id uuid NOT NULL REFERENCES iam.credentials (id),
  method text NOT NULL CHECK (method = 'webauthn'),
  user_verified boolean NOT NULL CHECK (user_verified),
  purpose text NOT NULL,
  assurance_version integer NOT NULL,
  occurred_at timestamptz NOT NULL,
  correlation_id uuid NOT NULL
);

CREATE TABLE iam.sessions (
  id uuid PRIMARY KEY,
  digest bytea NOT NULL UNIQUE CHECK (length(digest) = 32),
  kind text NOT NULL CHECK (kind IN ('enrollment', 'login')),
  principal_id uuid NOT NULL REFERENCES iam.principals (id),
  credential_id uuid REFERENCES iam.credentials (id),
  authentication_event_id uuid REFERENCES iam.authentication_events (id),
  epoch integer NOT NULL,
  created_at timestamptz NOT NULL,
  idle_expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CHECK (idle_expires_at <= absolute_expires_at),
  CHECK (kind = 'enrollment' OR (credential_id IS NOT NULL AND authentication_event_id IS NOT NULL))
);
CREATE INDEX sessions_principal ON iam.sessions (principal_id) WHERE revoked_at IS NULL;

CREATE TABLE iam.ceremonies (
  id uuid PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('registration', 'authentication')),
  purpose text NOT NULL CHECK (purpose IN ('enroll', 'add_key', 'login', 'revoke_key')),
  challenge_digest bytea NOT NULL UNIQUE CHECK (length(challenge_digest) = 32),
  -- The browser cookie or session this ceremony belongs to.
  binding_digest bytea NOT NULL CHECK (length(binding_digest) = 32),
  session_id uuid REFERENCES iam.sessions (id),
  principal_id uuid REFERENCES iam.principals (id),
  target_id uuid,
  -- For add_key registration: the verified authentication that allows it.
  proof_id uuid REFERENCES iam.ceremonies (id),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  claimed_at timestamptz,
  verified_at timestamptz,
  proof_used_at timestamptz,
  CHECK (purpose = 'login' OR (session_id IS NOT NULL AND principal_id IS NOT NULL))
);
CREATE INDEX ceremonies_age ON iam.ceremonies (created_at);
CREATE INDEX ceremonies_proof ON iam.ceremonies (proof_id) WHERE proof_id IS NOT NULL;
CREATE INDEX ceremonies_principal ON iam.ceremonies (principal_id) WHERE principal_id IS NOT NULL;

CREATE TABLE iam.audit_events (
  sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at timestamptz NOT NULL,
  event_type text NOT NULL,
  actor_kind text NOT NULL CHECK (actor_kind IN ('principal', 'operator', 'anonymous')),
  actor_id uuid,
  target_id uuid,
  outcome text NOT NULL CHECK (outcome IN ('success', 'denied')),
  reason_code text,
  correlation_id uuid NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_events_anonymous ON iam.audit_events (occurred_at)
  WHERE actor_kind = 'anonymous' AND outcome = 'denied';

-- Backstops for the domain checks, in case the service is wrong or compromised. They keep the
-- installation recoverable. They cannot stop a compromised service from impersonating people,
-- because it verifies passkeys and writes credentials itself.
CREATE FUNCTION iam.usable_keys(principal uuid) RETURNS bigint LANGUAGE sql STABLE AS $$
  SELECT count(*) FROM iam.credentials WHERE principal_id = principal AND revoked_at IS NULL
$$;

CREATE FUNCTION iam.other_owner_ready(excluded uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM iam.owners o JOIN iam.principals p ON p.id = o.principal_id
    WHERE p.id <> excluded AND p.state = 'active' AND p.expires_at IS NULL AND iam.usable_keys(p.id) >= 2)
$$;

-- Counting is only sound when changes queue and each statement sees what committed before it.
CREATE FUNCTION iam.serialize_owner_change() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'owner changes need read committed' USING ERRCODE = 'check_violation';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('iam-administration'));
END $$;

CREATE FUNCTION iam.guard_principal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state = 'removed' AND NEW.state <> 'removed' THEN
    RAISE EXCEPTION 'removed is terminal' USING ERRCODE = 'check_violation';
  END IF;
  -- Only the offline role may take the last owner out of service or restart enrollment.
  IF current_user <> 'iam_operator' AND EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = OLD.id) THEN
    PERFORM iam.serialize_owner_change();
    IF NEW.state = 'active' AND iam.usable_keys(OLD.id) < 2 THEN
      RAISE EXCEPTION 'an owner needs two keys' USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.state <> 'active' OR NEW.expires_at IS NOT NULL) AND NOT iam.other_owner_ready(OLD.id) THEN
      RAISE EXCEPTION 'last owner' USING ERRCODE = 'check_violation', CONSTRAINT = 'last_owner';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard_owner BEFORE UPDATE ON iam.principals FOR EACH ROW
  WHEN (OLD.state <> NEW.state OR OLD.expires_at IS DISTINCT FROM NEW.expires_at)
  EXECUTE FUNCTION iam.guard_principal();

-- Counters move one step at a time. A jump to the largest value would block every later change.
CREATE FUNCTION iam.refuse_counter_jump() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'counters move one step at a time' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER guard_counters BEFORE UPDATE ON iam.principals FOR EACH ROW
  WHEN (NEW.version::bigint - OLD.version NOT IN (0, 1)
    OR NEW.session_epoch::bigint - OLD.session_epoch NOT IN (0, 1))
  EXECUTE FUNCTION iam.refuse_counter_jump();

-- Nobody exists before the first owner, or the installation would no longer count as pristine.
CREATE FUNCTION iam.guard_new_principal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.version <> 1 OR NEW.session_epoch <> 0 OR (current_user <> 'iam_operator'
     AND NOT EXISTS (SELECT 1 FROM iam.installation WHERE state = 'active')) THEN
    RAISE EXCEPTION 'installation has no active owner' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard_new BEFORE INSERT ON iam.principals
  FOR EACH ROW EXECUTE FUNCTION iam.guard_new_principal();

CREATE FUNCTION iam.guard_credential() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_user <> 'iam_operator' AND EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = OLD.principal_id) THEN
    PERFORM iam.serialize_owner_change();
    IF EXISTS (SELECT 1 FROM iam.principals WHERE id = OLD.principal_id AND state = 'active')
       AND iam.usable_keys(OLD.principal_id) <= 2 AND NOT iam.other_owner_ready(OLD.principal_id) THEN
      RAISE EXCEPTION 'last owner' USING ERRCODE = 'check_violation', CONSTRAINT = 'last_owner';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard_owner BEFORE UPDATE ON iam.credentials FOR EACH ROW
  WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
  EXECUTE FUNCTION iam.guard_credential();

CREATE FUNCTION iam.guard_installation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (OLD.state = 'active' AND NEW.state <> 'active') OR NEW.recovery_epoch < OLD.recovery_epoch THEN
    RAISE EXCEPTION 'installation cannot be reopened' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.state <> 'active' AND NEW.state = 'active' AND NOT EXISTS (
    SELECT 1 FROM iam.owners o JOIN iam.principals p ON p.id = o.principal_id
    WHERE p.state = 'active' AND iam.usable_keys(p.id) >= 2) THEN
    RAISE EXCEPTION 'no owner is ready' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard_installation BEFORE UPDATE ON iam.installation
  FOR EACH ROW EXECUTE FUNCTION iam.guard_installation();

-- Owners get invitations from the offline role only.
CREATE FUNCTION iam.guard_invitation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_user <> 'iam_operator' AND (NEW.purpose <> 'enrollment'
     OR EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = NEW.principal_id)) THEN
    RAISE EXCEPTION 'offline role only' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard_invitation BEFORE INSERT ON iam.invitations
  FOR EACH ROW EXECUTE FUNCTION iam.guard_invitation();

-- Revoked, redeemed and claimed are final.
CREATE FUNCTION iam.refuse_reversal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'this fact is final' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.credentials FOR EACH ROW
  WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
  EXECUTE FUNCTION iam.refuse_reversal();
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.sessions FOR EACH ROW
  WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
  EXECUTE FUNCTION iam.refuse_reversal();
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.invitations FOR EACH ROW
  WHEN ((OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
    OR (OLD.redeemed_at IS NOT NULL AND NEW.redeemed_at IS DISTINCT FROM OLD.redeemed_at))
  EXECUTE FUNCTION iam.refuse_reversal();
CREATE TRIGGER final_facts BEFORE UPDATE ON iam.ceremonies FOR EACH ROW
  WHEN ((OLD.claimed_at IS NOT NULL AND NEW.claimed_at IS DISTINCT FROM OLD.claimed_at)
    OR (OLD.verified_at IS NOT NULL AND NEW.verified_at IS DISTINCT FROM OLD.verified_at)
    OR (OLD.proof_used_at IS NOT NULL AND NEW.proof_used_at IS DISTINCT FROM OLD.proof_used_at))
  EXECUTE FUNCTION iam.refuse_reversal();

GRANT USAGE ON SCHEMA iam TO iam_operator;
GRANT SELECT ON ALL TABLES IN SCHEMA iam TO iam_runtime, iam_operator;
-- Not the sequence. Taking numbers ahead of the counter would block every later audited change.
GRANT INSERT (occurred_at, event_type, actor_kind, actor_id, target_id, outcome, reason_code,
  correlation_id, details) ON iam.audit_events TO iam_runtime, iam_operator;

GRANT UPDATE (state, activated_at) ON iam.installation TO iam_runtime;
GRANT INSERT ON iam.principals, iam.invitations, iam.credentials, iam.authentication_events,
  iam.sessions, iam.ceremonies TO iam_runtime;
GRANT UPDATE (username, display_name, contact, sponsor_id, state, expires_at, version, session_epoch)
  ON iam.principals TO iam_runtime;
GRANT UPDATE (redeemed_at, revoked_at) ON iam.invitations TO iam_runtime;
GRANT UPDATE (counter, backup_state, label, last_used_at, revoked_at) ON iam.credentials TO iam_runtime;
GRANT UPDATE (digest, idle_expires_at, revoked_at) ON iam.sessions TO iam_runtime;
GRANT UPDATE (claimed_at, verified_at, proof_used_at) ON iam.ceremonies TO iam_runtime;
GRANT DELETE ON iam.ceremonies TO iam_runtime;

GRANT INSERT ON iam.installation, iam.principals, iam.owners, iam.invitations TO iam_operator;
GRANT UPDATE (recovery_epoch) ON iam.installation TO iam_operator;
GRANT UPDATE (state, expires_at, version, session_epoch) ON iam.principals TO iam_operator;
GRANT UPDATE (revoked_at) ON iam.invitations, iam.credentials, iam.sessions TO iam_operator;
GRANT UPDATE (claimed_at, proof_used_at) ON iam.ceremonies TO iam_operator;
