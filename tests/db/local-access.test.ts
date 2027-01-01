import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { check, openApplication } from "../../apps/iam/src/access.ts";
import { initialize, redeem } from "../../apps/iam/src/enrollment.ts";
import { addGrant, createGroup } from "../../apps/iam/src/groups.ts";
import { finishEnrollment } from "../../apps/iam/src/passkeys.ts";
import { registerApplication } from "../../apps/iam/src/registry.ts";
import { grantLocalAccess, inviteLocally, resetLocally } from "../../deploy/dev/local-access.ts";
import { SoftAuthenticator } from "./authenticator.ts";
import { freshDatabase } from "./database.ts";
import { people } from "./people.ts";
import { command, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(() => db.close());

const count = async (table: string) =>
  (await db.root.unsafe(`SELECT count(*)::int AS n FROM iam.${table}`))[0].n;
/** Every row a repeated run could add or change. */
const written = async () => ({
  groups: await db.root`SELECT id, label, state, version FROM iam.groups ORDER BY id`,
  grants: await count("grants"),
  memberships: await count("memberships"),
  idempotency: await count("idempotency"),
  audit: await count("audit_events"),
});
/** The live grants as `group: permission resource`. */
const granted = async () =>
  (
    await db.root`SELECT k.label || ': ' || g.permission_key || ' ' || r.key AS line
      FROM iam.grants g JOIN iam.groups k ON k.id = g.group_id JOIN iam.resources r ON r.id = g.resource_id
      WHERE g.revoked_at IS NULL ORDER BY line`
  ).map((row: { line: string }) => row.line);
const EXPECTED = [
  "local-demo: application.open self",
  "local-demo: project.read staging",
  "local-other: application.open self",
  "local-other: project.read elsewhere",
];

const register = (clientId: string, keys: string[]) =>
  registerApplication(db.operator, {
    clientId,
    name: clientId,
    resources: keys.map((key) => ({ kind: "project", key, label: key })),
    actions: { project: ["read", "deploy"] },
  });

describe("local access to the demo applications", () => {
  test("the owner may open both and read what was granted, and nothing else", async () => {
    const w = await world(db);
    const session = await people(db).login(w.boss.key);
    const refused = await openApplication(db.runtime, w.policy, session, "demo");
    expect(refused.decision.outcome).toBe("deny");

    expect(await grantLocalAccess(db.runtime)).not.toEqual([]);
    expect(await granted()).toEqual(EXPECTED);
    const demo = await w.open(w.boss.key, "demo", session);
    const other = await w.open(w.boss.key, "other", session);
    const ask = async (clientId: string, reference: string, action: string, resourceId: string) =>
      (await check(db.runtime, w.policy, clientId, reference, { action, resourceId })).outcome;
    expect(await ask("demo", demo.reference, "read", w.staging)).toBe("allow");
    expect(await ask("demo", demo.reference, "read", w.production)).toBe("deny");
    expect(await ask("demo", demo.reference, "deploy", w.staging)).toBe("deny");
    expect(await ask("other", other.reference, "read", w.elsewhere)).toBe("allow");
    // Nobody else gained anything.
    const robin = await people(db).login(w.robin.key);
    const others = await openApplication(db.runtime, w.policy, robin, "demo");
    expect(others.decision.outcome).toBe("deny");
  });

  test("a repeat changes nothing and says so", async () => {
    await world(db);
    expect(await grantLocalAccess(db.runtime)).toHaveLength(8);
    const before = await written();
    db.clock.advance(1000);
    expect(await grantLocalAccess(db.runtime)).toEqual([]);
    expect(await written()).toEqual(before);
  });

  test("a run that stopped halfway is completed by the next one", async () => {
    const w = await world(db);
    const { id: groupId, version } = await createGroup(db.runtime, command(w.boss.id), {
      label: "local-demo",
    });
    await addGrant(db.runtime, command(w.boss.id), {
      groupId,
      version,
      reason: "Interrupted run",
      validFrom: w.start,
      permission: "application.open",
      resourceId: w.demo.admission,
    });
    // Everything but the group and the grant that were already there.
    expect(await grantLocalAccess(db.runtime)).toHaveLength(6);
    expect(await granted()).toEqual(EXPECTED);
    expect(await count("groups")).toBe(2);
    expect(await count("memberships")).toBe(2);
    await w.open(w.boss.key, "demo");
    await w.open(w.boss.key, "other");
    expect(await grantLocalAccess(db.runtime)).toEqual([]);
  });

  test("an owner with one passkey is refused, and nothing is written", async () => {
    await register("demo", ["staging", "production"]);
    await register("other", ["elsewhere"]);
    const issued = await initialize(db.operator, {
      email: "owner@example.test",
      displayName: "Owner",
    });
    const { session } = await redeem(db.runtime, issued.secret);
    await people(db).enroll(session, new SoftAuthenticator());
    const before = await written();
    await expect(grantLocalAccess(db.runtime)).rejects.toThrow("two passkeys");
    expect(await written()).toEqual(before);
    // The missing passkey was the only obstacle.
    await people(db).enroll(session, new SoftAuthenticator());
    expect(await grantLocalAccess(db.runtime)).toHaveLength(8);
  });

  test("applications that are not registered are refused, and nothing is written", async () => {
    await people(db).owner();
    await expect(grantLocalAccess(db.runtime)).rejects.toThrow("demo, other");
    await register("demo", ["staging", "production"]);
    const before = await written();
    await expect(grantLocalAccess(db.runtime)).rejects.toThrow("not registered: other");
    expect(await written()).toEqual(before);
  });

  test("someone can be invited, let in, wiped and let in again", async () => {
    await people(db).owner();
    await register("demo", ["staging"]);
    await register("other", ["elsewhere"]);
    const memberships = async () =>
      (
        await db.root`SELECT 1 FROM iam.memberships m
      JOIN iam.principals p ON p.id = m.principal_id
      WHERE p.email = 'sam@example.test' AND m.revoked_at IS NULL`
      ).length;
    const { principalId, secret } = await inviteLocally(db.runtime, "sam@example.test", "Sam");
    await grantLocalAccess(db.runtime, "Sam@example.test");
    expect(await memberships()).toBe(2);
    const { session } = await redeem(db.runtime, secret);
    await people(db).setPassword(session);
    await finishEnrollment(db.runtime, session);
    const again = await resetLocally(db.runtime, "sam@example.test", "The phone was lost");
    expect([again.principalId, await memberships()]).toEqual([principalId, 0]);
    await grantLocalAccess(db.runtime, "sam@example.test");
    expect(await memberships()).toBe(2);
    await expect(grantLocalAccess(db.runtime, "nobody")).rejects.toThrow("Nobody here");
  });
});
