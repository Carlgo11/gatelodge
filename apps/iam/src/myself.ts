import type { Claims } from "./claims.ts";
import type { Context } from "./runtime.ts";
import { requireSession } from "./sessions.ts";

export interface MyApp {
  clientId: string;
  name: string;
  /** What else they may do in it. */
  rights: { resource: string; action: string }[];
  /** What it learns about them when they sign in. */
  claims: Claims;
}
export interface MyApps {
  id: string;
  name: string;
  email: string;
  owner: boolean;
  guest: boolean;
  /** Who answers for a guest, and when the account ends. */
  sponsor: string | null;
  expiresAt: Date | null;
  apps: MyApp[];
}
/**
 * What the person of this session can open now, by the rule that also decides when they sign in.
 * The person comes from the session only. A policy can still ask for a new sign-in or refuse.
 */
export async function showMyApps(context: Context, loginSession: string): Promise<MyApps> {
  const { principalId, displayName, email } = await requireSession(context, loginSession, "login");
  const now = context.runtime.now();
  const [[facts], rows] = await Promise.all([
    context.sql<[Pick<MyApps, "owner" | "guest" | "sponsor" | "expiresAt">]>`
      SELECT EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = p.id) AS owner,
        p.kind = 'sponsored_guest' AS guest, s.display_name AS sponsor, p.expires_at AS "expiresAt"
      FROM iam.principals p LEFT JOIN iam.principals s ON s.id = p.sponsor_id WHERE p.id = ${principalId}`,
    context.sql<
      { clientId: string; name: string; action: string; resource: string; claims: Claims }[]
    >`
      SELECT a.client_id AS "clientId", iam.application_label(a.id) AS name, a.claims, p.action,
        CASE WHEN r.kind = 'application' THEN '' ELSE iam.resource_label(r.id) END AS resource
      FROM iam.effective_rights(${now}) e JOIN iam.applications a ON a.id = e.application_id
      JOIN iam.resources r ON r.id = e.resource_id JOIN iam.permissions p ON p.key = e.permission_key
      WHERE e.principal_id = ${principalId}
        AND a.client_id = ANY(${context.sql.array([...context.open], "text")})
      ORDER BY lower(a.name), a.client_id, r.kind <> 'application', r.label, p.action`,
  ]);
  const apps = new Map<string, MyApp>();
  for (const { clientId, name, resource, action, claims } of rows) {
    // Opening comes first, and nothing else counts without it.
    if (resource === "") apps.set(clientId, { clientId, name, rights: [], claims });
    else apps.get(clientId)?.rights.push({ resource, action });
  }
  return { id: principalId, name: displayName, email, ...facts, apps: [...apps.values()] };
}
