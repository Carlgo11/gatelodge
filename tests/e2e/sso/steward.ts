// Plays the owner for the browser tests, through the domain functions, until the admin pages exist.
// It reaches only the database. People still enroll and sign in with passkeys in the browser.
import { readdir, rename } from "node:fs/promises";
import { SQL } from "bun";
import { invite, resetPerson } from "../../../apps/iam/src/enrollment.ts";
import { addGrant, addMembership, createGroup, revokeGrant } from "../../../apps/iam/src/groups.ts";
import { type Context, systemRuntime } from "../../../apps/iam/src/runtime.ts";
import { takeOutOfService } from "../../../apps/iam/src/sessions.ts";
import type { freshDatabase } from "../../db/database.ts";
import { people } from "../../db/people.ts";

const connect = async (role: string): Promise<Context> => ({
  sql: new SQL({
    adapter: "postgres",
    hostname: "postgres",
    database: "iam",
    username: role.replace("-", "_"),
    password: await Bun.file(`/run/secrets/sso/${role}`).text(),
    tls: false,
    max: 4,
  }),
  runtime: systemRuntime,
  open: ["admin", "demo", "other"],
});
const runtime = await connect("iam-runtime");
const operator = await connect("iam-operator");
type Database = Awaited<ReturnType<typeof freshDatabase>>;
const owner = await people({ runtime, operator } as unknown as Database).owner();
const command = () => ({ actorId: owner.id, key: crypto.randomUUID() });
const reason = "Browser test";

const actions: Record<string, (input: Record<string, string>) => Promise<object>> = {
  /** Invites someone who may open both applications and read staging and elsewhere. */
  async newcomer({ username = "" }) {
    const person = {
      displayName: username,
      kind: "member",
      email: `${username}@example.test`,
    } as const;
    const { principalId, secret } = await invite(runtime, owner.id, person);
    const grants = await runtime.sql`SELECT r.id, r.kind, a.client_id FROM iam.resources r
      JOIN iam.applications a ON a.id = r.application_id WHERE r.key IN ('self', 'staging', 'elsewhere')`;
    const result: Record<string, string> = { principalId, secret };
    // One group for each application, so one can be taken away alone.
    for (const app of ["demo", "other"]) {
      let { id: groupId, version } = await createGroup(runtime, command(), {
        label: `${username}-${app}`,
      });
      const on = () => ({ groupId, version, reason, validFrom: new Date() });
      for (const row of grants.filter((r: { client_id: string }) => r.client_id === app)) {
        const permission = row.kind === "application" ? "application.open" : "project.read";
        const added = await addGrant(runtime, command(), {
          ...on(),
          permission,
          resourceId: row.id,
        });
        version = added.version;
        if (permission === "application.open") result[`${app}Grant`] = added.id;
      }
      ({ version } = await addMembership(runtime, command(), { ...on(), principalId }));
      result[`${app}Group`] = groupId;
      result[`${app}Version`] = String(version);
    }
    return result;
  },
  /** Lets the group deploy to staging as well. */
  async deployer({ groupId = "", version = "" }) {
    const [{ id }] = await runtime.sql`SELECT id FROM iam.resources WHERE key = 'staging'`;
    const on = { groupId, version: Number(version), reason, validFrom: new Date() };
    await addGrant(runtime, command(), { ...on, permission: "project.deploy", resourceId: id });
    return {};
  },
  /** Makes the group administrators in the other application. */
  async role({ groupId = "", version = "" }) {
    const [{ id }] = await runtime.sql`SELECT id FROM iam.resources WHERE kind = 'role'`;
    const on = { groupId, version: Number(version), reason, validFrom: new Date() };
    const added = await addGrant(runtime, command(), {
      ...on,
      permission: "role.hold",
      resourceId: id,
    });
    return { grantId: added.id, version: String(added.version) };
  },
  revoke: ({ groupId = "", version = "", grantId = "" }) =>
    revokeGrant(runtime, command(), { groupId, version: Number(version), reason, grantId }),
  /** Owners are otherwise made offline only, so this uses that role. */
  async promote({ principalId = "" }) {
    await operator.sql`INSERT INTO iam.owners (principal_id, assigned_at) VALUES (${principalId}, now())`;
    return {};
  },
  /** What the reviewed catalog says about a missing nonce and a repeated challenge, written with the role that applies it. */
  async nonce({ clientId = "", nonce = "", challenge = "once" }) {
    await operator.sql`UPDATE iam.applications SET nonce = ${nonce}, challenge = ${challenge} WHERE client_id = ${clientId}`;
    return {};
  },
  /** As the operator turns an application off and on, without the settings that it asks for. */
  async enabled({ clientId = "", enabled = "" }) {
    await operator.sql`UPDATE iam.applications SET enabled = ${enabled !== ""} WHERE client_id = ${clientId}`;
    return {};
  },
  async remove({ principalId = "" }) {
    await takeOutOfService(runtime, owner.id, principalId, "removed");
    return {};
  },
  async reset({ principalId = "" }) {
    await resetPerson(runtime, owner.id, principalId, reason);
    return {};
  },
  async suspend({ principalId = "" }) {
    await takeOutOfService(runtime, owner.id, principalId, "suspended");
    return {};
  },
  /** Half an hour without anything happening on the login site. */
  async idle({ principalId = "" }) {
    await runtime.sql`UPDATE iam.sessions SET idle_expires_at = now() WHERE principal_id = ${principalId}`;
    return {};
  },
};

await Bun.write("/exchange/ready", "");
for (;;) {
  for (const file of await readdir("/exchange")) {
    if (!file.endsWith(".request")) continue;
    const { action, ...input } = await Bun.file(`/exchange/${file}`).json();
    const answer = await actions[action]?.(input).catch((error) => ({ failed: String(error) }));
    await rename(`/exchange/${file}`, `/exchange/${file}.done`);
    await Bun.write(
      `/exchange/${file}.tmp`,
      JSON.stringify(answer ?? { failed: "no such action" }),
    );
    await rename(`/exchange/${file}.tmp`, `/exchange/${file.replace(".request", ".answer")}`);
  }
  await Bun.sleep(50);
}
