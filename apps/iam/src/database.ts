import { SQL } from "bun";
import type { Config } from "./config.ts";
import { countCommitted } from "./metrics.ts";

export async function connectDatabase(
  settings: Config["database"],
  max = 10,
  /** Others than those in the file. */
  roots?: string,
): Promise<SQL> {
  const sql = new SQL({
    adapter: "postgres",
    hostname: settings.host,
    port: settings.port,
    database: settings.name,
    username: settings.user,
    password: (await Bun.file(settings.passwordFile).text()).trim(),
    tls:
      settings.tls.mode === "verify"
        ? { ca: roots ?? (await Bun.file(settings.tls.caFile).text()), rejectUnauthorized: true }
        : false,
    max,
    connectionTimeout: 10,
    // Changes are short. Whoever waits longer than this is behind something that is stuck.
    connection: { lock_timeout: "5s" },
  });
  return countCommitted(sql);
}

/** Bun merges ambient PostgreSQL variables into explicit options. Remove them before connecting. */
export function dropAmbientDatabaseSettings(): void {
  for (const name of Object.keys(process.env))
    if (/^(PG|POSTGRES|DATABASE_URL|TLS_)/.test(name)) delete process.env[name];
}

type Rights = Record<string, true | string[]>;
/**
 * Everything the running service may do, per table. `true` means every column.
 * A migration that grants more must extend this list, so each new right is reviewed twice.
 */
const SERVICE_RIGHTS: Record<string, Rights> = {
  SELECT: {
    applications: true,
    audit_events: true,
    authentication_events: true,
    ceremonies: true,
    changes: true,
    credentials: true,
    deliveries: true,
    grants: true,
    groups: true,
    idempotency: true,
    installation: true,
    invitations: true,
    memberships: true,
    operations: true,
    owners: true,
    password_secrets: true,
    permissions: true,
    principals: true,
    provider_sessions: true,
    resources: true,
    rp_sessions: true,
    sessions: true,
    used_challenges: ["application_id", "challenge_digest", "request_digest", "session_id"],
    policy_starts: true,
  },
  INSERT: {
    audit_events: [
      "occurred_at",
      "event_type",
      "actor_kind",
      "actor_id",
      "target_id",
      "outcome",
      "reason_code",
      "correlation_id",
      "details",
    ],
    outbox: ["event_type", "payload", "created_at", "due_at"],
    groups: ["id", "label", "principal_id", "created_at"],
    principals: true,
    invitations: true,
    credentials: true,
    password_secrets: true,
    authentication_events: true,
    sessions: true,
    ceremonies: true,
    changes: true,
    memberships: true,
    grants: true,
    rp_sessions: true,
    operations: true,
    idempotency: true,
    provider_sessions: true,
    used_challenges: ["application_id", "challenge_digest", "request_digest", "session_id"],
    policy_starts: ["revision", "digest", "problem"],
  },
  UPDATE: {
    installation: ["state", "activated_at"],
    principals: [
      "state",
      "version",
      "session_epoch",
      "display_name",
      "email",
      "sponsor_id",
      "expires_at",
    ],
    invitations: ["redeemed_at", "revoked_at"],
    password_secrets: ["last_step", "wrong_codes"],
    credentials: ["counter", "backup_state", "label", "last_used_at", "revoked_at"],
    sessions: [
      "digest",
      "idle_expires_at",
      "revoked_at",
      "credential_id",
      "authentication_event_id",
      "absolute_expires_at",
    ],
    ceremonies: ["claimed_at", "verified_at", "proof_used_at"],
    groups: ["label", "state", "version"],
    memberships: ["revoked_at"],
    grants: ["revoked_at"],
    rp_sessions: ["digest", "idle_expires_at", "revoked_at", "last_active_at"],
    operations: ["applied_at"],
    changes: ["applied_at"],
    idempotency: ["request_digest", "result", "expires_at"],
    provider_sessions: ["session_id", "authentication_event_id"],
    policy_starts: ["answered_at"],
  },
  DELETE: { ceremonies: true, password_secrets: true },
};
/** The worker records what became of queued work, and deletes old records that it cannot read. */
export const WORKER_RIGHTS: Record<string, Rights> = {
  SELECT: {
    outbox: true,
    provider_sessions: ["provider_sid", "session_id", "authentication_event_id"],
    sessions: ["id", "credential_id"],
    authentication_events: ["id", "credential_id"],
    changes: ["applied_at", "expires_at"],
    used_challenges: ["created_at"],
  },
  UPDATE: { outbox: ["attempts", "due_at", "delivered_at", "failed_at", "last_outcome"] },
  DELETE: { changes: true, used_challenges: true },
};

/** The running service must not be able to change its own schema, roles, owners or evidence. */
export async function assertUnprivileged(sql: SQL, rights = SERVICE_RIGHTS): Promise<void> {
  const [role] = await sql`
    SELECT r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication
      OR has_schema_privilege(current_user, n.oid, 'CREATE')
      OR has_database_privilege(current_user, current_database(), 'CREATE')
      -- Any membership counts, because SET ROLE works without inheriting.
      OR EXISTS (SELECT 1 FROM pg_roles o
        WHERE o.oid <> r.oid AND pg_has_role(current_user, o.oid, 'MEMBER')) AS privileged
    FROM pg_roles r, pg_namespace n WHERE r.rolname = current_user AND n.nspname = 'iam'`;
  if (!role) throw new Error("The iam schema is missing. Apply migrations first.");
  const held: { table: string; column: string | null; right: string }[] = await sql`
    WITH tables AS (SELECT oid, relname FROM pg_class
      WHERE relnamespace = 'iam'::regnamespace AND relkind IN ('r', 'p', 'v', 'm', 'f'))
    SELECT t.relname AS "table", NULL AS "column", p AS "right" FROM tables t,
        unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']) p
      WHERE has_table_privilege(current_user, t.oid, p)
    UNION ALL
    SELECT t.relname, a.attname, p FROM tables t JOIN pg_attribute a ON a.attrelid = t.oid
        AND a.attnum > 0 AND NOT a.attisdropped, unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) p
      WHERE has_column_privilege(current_user, t.oid, a.attnum, p) AND NOT has_table_privilege(current_user, t.oid, p)`;
  const excess = held.filter(({ table, column, right }) => {
    const allowed = rights[right]?.[table];
    return allowed !== true && !(column !== null && allowed?.includes(column));
  });
  if (role.privileged || excess.length > 0) {
    const names = excess.map((e) => `${e.right} on ${e.table}${e.column ? `.${e.column}` : ""}`);
    throw new Error(
      `The database role has more rights than the service may hold: ${names.join(", ") || "role attributes or memberships"}`,
    );
  }
}
