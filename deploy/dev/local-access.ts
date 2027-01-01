// Invites people, wipes their setup and lets them into the two demo applications from a terminal. The
// admin portal does the same and is the way to do it. Only for the isolated development stack. Every
// change goes through the domain functions, as the owner.
import { connectDatabase, dropAmbientDatabaseSettings } from "../../apps/iam/src/database.ts";
import { type Issued, invite, resetPerson } from "../../apps/iam/src/enrollment.ts";
import {
  addGrant,
  addMembership,
  type Changed,
  type Command,
  createGroup,
} from "../../apps/iam/src/groups.ts";
import { type Context, Refused, systemRuntime } from "../../apps/iam/src/runtime.ts";

/** Nothing on production and no deploy, so refusals can be seen too. */
const ACCESS = [
  { clientId: "demo", label: "local-demo", project: "staging" },
  { clientId: "other", label: "local-other", project: "elsewhere" },
];
const reason = "Local development access";

/** The installation is not ready for this. Safe to show. */
export class NotReady extends Error {
  override readonly name = "NotReady";
}

interface Person {
  id: string;
  email: string;
}
async function findOwner({ sql, runtime }: Context) {
  const [owner]: Person[] = await sql`SELECT p.id, p.email FROM iam.owners o
    JOIN iam.principals p ON p.id = o.principal_id
    WHERE p.state = 'active' AND (p.expires_at IS NULL OR p.expires_at > ${runtime.now()})
    ORDER BY o.assigned_at, p.id LIMIT 1`;
  if (!owner)
    throw new NotReady(
      "There is no active owner yet. Enroll the owner first, with a passkey and Finish, then run this again.",
    );
  return owner;
}
async function findPerson({ sql }: Context, email: string) {
  const [person]: Person[] = await sql`SELECT id, email FROM iam.principals
    WHERE lower(email) = ${email.toLowerCase()} AND state IN ('pending', 'active')`;
  if (!person) throw new NotReady(`Nobody here has the address ${email}.`);
  return person;
}

export async function inviteLocally(
  context: Context,
  email: string,
  displayName: string,
): Promise<Issued> {
  const owner = await findOwner(context);
  return invite(context, owner.id, { email, displayName, kind: "member" });
}
export async function resetLocally(context: Context, email: string, why: string): Promise<Issued> {
  const owner = await findOwner(context);
  return resetPerson(context, owner.id, (await findPerson(context, email)).id, why);
}

/** Checked in full before the first change, so a refusal leaves nothing behind. */
async function prepare(context: Context, email?: string) {
  const { sql } = context;
  const owner = await findOwner(context);
  const person = email ? await findPerson(context, email) : owner;
  const resources: { id: string; clientId: string; kind: string; key: string }[] =
    await sql`SELECT r.id, a.client_id AS "clientId", r.kind, r.key
      FROM iam.resources r JOIN iam.applications a ON a.id = r.application_id`;
  const missing = ACCESS.filter((a) => !resources.some((r) => r.clientId === a.clientId));
  if (missing.length > 0)
    throw new NotReady(
      `These applications are not registered: ${missing.map((a) => a.clientId).join(", ")}. Register them, then run this again.`,
    );
  const plan = ACCESS.map(({ clientId, label, project }) => {
    const find = (kind: string, key: string) => {
      const found = resources.find(
        (r) => r.clientId === clientId && r.kind === kind && r.key === key,
      );
      if (!found) throw new NotReady(`The application ${clientId} has no ${kind} "${key}".`);
      return found.id;
    };
    const grants = [
      { permission: "application.open", resourceId: find("application", "self"), on: clientId },
      { permission: "project.read", resourceId: find("project", project), on: project },
    ];
    return { label, grants };
  });
  return { ownerId: owner.id, person, plan };
}

/**
 * Adds whatever is missing and returns a line for each change. No lines means nothing changed. What
 * exists is read from the tables every time, so the next run completes one that stopped halfway.
 */
export async function grantLocalAccess(context: Context, email?: string): Promise<string[]> {
  const { sql, runtime } = context;
  const { ownerId, person, plan } = await prepare(context, email);
  const command = (): Command => ({ actorId: ownerId, key: crypto.randomUUID() });
  const changes: string[] = [];
  for (const { label, grants } of plan) {
    let [group]: { id: string; version: number }[] = await sql`SELECT id, version FROM iam.groups
      WHERE lower(label) = lower(${label}) AND state = 'active'`;
    if (!group) {
      group = await createGroup(context, command(), { label });
      changes.push(`Created the group ${label}`);
    }
    const groupId = group.id;
    let { version } = group;
    const now = runtime.now();
    const next = () => ({ groupId, version, reason, validFrom: now });
    const record = (changed: Changed, line: string) => {
      version = changed.version;
      changes.push(line);
    };
    for (const { permission, resourceId, on } of grants) {
      const [live] = await sql`SELECT 1 FROM iam.grants WHERE group_id = ${groupId}
        AND permission_key = ${permission} AND resource_id = ${resourceId} AND revoked_at IS NULL
        AND valid_from <= ${now} AND (valid_until IS NULL OR valid_until > ${now})`;
      if (live) continue;
      record(
        await addGrant(context, command(), { ...next(), permission, resourceId }),
        `Granted ${permission} on ${on} to ${label}`,
      );
    }
    const [member] = await sql`SELECT 1 FROM iam.memberships WHERE group_id = ${groupId}
      AND principal_id = ${person.id} AND revoked_at IS NULL
      AND valid_from <= ${now} AND (valid_until IS NULL OR valid_until > ${now})`;
    if (!member)
      record(
        await addMembership(context, command(), { ...next(), principalId: person.id }),
        `Added ${person.email} to ${label}`,
      );
  }
  return changes;
}

if (import.meta.main) {
  dropAmbientDatabaseSettings();
  const sql = await connectDatabase(
    {
      host: "postgres",
      port: 5432,
      name: "iam",
      user: "iam_runtime",
      passwordFile: "/run/sso/db-password",
      // The database is reachable only inside the isolated development network.
      tls: { mode: "local-plaintext" },
    },
    1,
  );
  try {
    const context = { sql, runtime: systemRuntime, open: ["admin", "demo", "other"] };
    const [action, email = "", detail = ""] = process.argv.slice(2);
    if (action === "invite" || action === "reset") {
      const run = action === "invite" ? inviteLocally : resetLocally;
      const { secret, expiresAt } = await run(context, email, detail);
      console.log(
        `Open https://${process.env.LOGIN_HOST}/enroll and enter this code:\n\n  ${secret}\n`,
      );
      console.log(`It works once and expires at ${expiresAt.toISOString()}.`);
      console.log(`They have no access yet. Give it with: local.sh grant ${email}`);
    } else {
      const changes = await grantLocalAccess(context, email || undefined);
      for (const line of changes) console.log(line);
      const who = email || "The owner";
      console.log(
        changes.length > 0
          ? `${who} can now open both demo applications.`
          : `Nothing to do. ${who} already has this access.`,
      );
    }
  } catch (error) {
    if (error instanceof NotReady) console.error(error.message);
    else if (error instanceof Refused)
      console.error(`Refused: ${error.code}. Check what you entered, then run this again.`);
    else throw error;
    process.exitCode = 1;
  } finally {
    await sql.close();
  }
}
