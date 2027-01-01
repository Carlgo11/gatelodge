import { psql } from "./probe.ts";

/** Known only to this disposable stack. */
export const REFERENCE = "R".repeat(43);
export const STAGING = "5a5a5a5a-0000-4000-8000-000000000001";
export const PRODUCTION = "5a5a5a5a-0000-4000-8000-000000000002";
export const DEPLOY_GRANT = "5a5a5a5a-0000-4000-8000-000000000003";
const id = (n: number) => `5a5a5a5a-0000-4000-8000-0000000001${String(n).padStart(2, "0")}`;

/**
 * Rows a signed-in person would have, written by the superuser past the guards. The domain suites
 * reach the same state through real enrollment. This only gives the network path something to decide.
 */
export async function seed(): Promise<void> {
  const until = "now() + interval '1 hour'";
  const grant = (key: string, permission: string, resource: string) =>
    `('${key}', '${id(3)}', '${permission}', '${resource}', '${permission.split(".")[0]}', now(), '${id(1)}', 'seed', now())`;
  const { code, stderr } = await psql(
    "postgres",
    "postgres",
    "iam",
    `BEGIN; SET LOCAL session_replication_role = replica;
    INSERT INTO iam.installation (state, initialized_at, activated_at) VALUES ('active', now(), now());
    INSERT INTO iam.principals (id, email, display_name, kind, state, webauthn_handle, created_at)
      VALUES ('${id(1)}', 'robin@example.test', 'Robin', 'member', 'active', sha256('robin'), now());
    INSERT INTO iam.credentials (id, credential_id, principal_id, public_key, counter, transports, backup_eligible, backup_state, label, created_at)
      VALUES ('${id(2)}', 'key', '${id(1)}', 'key', 0, '{}', false, false, 'key', now());
    INSERT INTO iam.authentication_events (id, principal_id, credential_id, method, user_verified, purpose, assurance_version, occurred_at, correlation_id)
      VALUES ('${id(9)}', '${id(1)}', '${id(2)}', 'webauthn', true, 'login', 1, now(), '${id(9)}');
    INSERT INTO iam.sessions (id, digest, kind, principal_id, credential_id, authentication_event_id, epoch, created_at, idle_expires_at, absolute_expires_at)
      VALUES ('${id(4)}', sha256('login'), 'login', '${id(1)}', '${id(2)}', '${id(9)}', 0, now(), ${until}, ${until});
    INSERT INTO iam.applications (id, client_id, name, created_at)
      VALUES ('${id(5)}', 'demo', 'Demo', now()), ('${id(6)}', 'other', 'Other', now());
    INSERT INTO iam.permissions VALUES ('project.read', 'project', 'read'), ('project.deploy', 'project', 'deploy');
    INSERT INTO iam.resources VALUES ('${id(7)}', '${id(5)}', 'application', 'self', 'Demo'),
      ('${STAGING}', '${id(5)}', 'project', 'staging', 'Staging'),
      ('${PRODUCTION}', '${id(5)}', 'project', 'production', 'Production');
    INSERT INTO iam.groups (id, label, created_at) VALUES ('${id(3)}', 'operators', now());
    INSERT INTO iam.memberships (id, group_id, principal_id, valid_from, assigned_by, reason, created_at)
      VALUES ('${id(8)}', '${id(3)}', '${id(1)}', now(), '${id(1)}', 'seed', now());
    INSERT INTO iam.grants (id, group_id, permission_key, resource_id, kind, valid_from, issued_by, reason, created_at)
      VALUES ${grant(id(10), "application.open", id(7))}, ${grant(id(11), "project.read", STAGING)},
        ${grant(DEPLOY_GRANT, "project.deploy", STAGING)};
    INSERT INTO iam.rp_sessions (id, digest, application_id, session_id, principal_id, authentication_event_id, created_at, last_active_at, idle_expires_at, absolute_expires_at)
      VALUES ('${id(12)}', sha256('${REFERENCE}'), '${id(5)}', '${id(4)}', '${id(1)}', '${id(9)}', now(), now(), ${until}, ${until});
    COMMIT`,
  );
  if (code !== 0) throw new Error(`seed failed: ${stderr}`);
}
