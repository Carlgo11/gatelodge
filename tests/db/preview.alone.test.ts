// Measures time, so run.ts runs it when nothing else does.
import { afterEach, beforeEach, expect, test } from "bun:test";
import { prepareChange } from "../../apps/iam/src/changes.ts";
import { registerApplication } from "../../apps/iam/src/registry.ts";
import { freshDatabase } from "./database.ts";
import { PORTAL, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  await registerApplication(db.operator, PORTAL);
});
afterEach(() => db.close());

test("A03 a preview stays quick with many people, kinds of access and starting dates", async () => {
  const { reference } = await w.open(w.boss.key, "admin");
  const keys = Array.from({ length: 40 }, (_, n) => `p${n}`);
  const big = await registerApplication(db.operator, {
    clientId: "big",
    name: "Big",
    actions: { project: ["read"] },
    resources: keys.map((key) => ({ kind: "project", key, label: key })),
  });
  const { groupId } = await w.group(
    "many",
    [
      ["application.open", w.demo.admission],
      ["application.open", big.admission],
    ],
    [],
  );
  await db.root`INSERT INTO iam.grants (id, group_id, permission_key, resource_id, kind, valid_from, issued_by, reason, created_at)
    SELECT gen_random_uuid(), ${groupId}, 'project.read', r.id, 'project', '2029-01-01', ${w.boss.id}, 'x', now()
    FROM iam.resources r JOIN iam.applications a ON a.id = r.application_id
    WHERE a.client_id = 'big' AND r.kind = 'project'`;
  await db.crowd(2000, "active");
  await db.root`INSERT INTO iam.memberships (id, group_id, principal_id, valid_from, assigned_by, reason, created_at)
      SELECT gen_random_uuid(), ${groupId}, id,
        timestamptz '2030-02-01' + length(md5(email)) * interval '1 day' + (hashtext(email) % 40) * interval '1 day',
        ${w.boss.id}, 'x', now() FROM iam.principals WHERE email LIKE 'a%'`;
  await db.root`ANALYZE`;
  const right = { permission: "project.read", resourceId: w.staging };
  const read = {
    groupId,
    rights: [right],
    validFrom: null,
    validUntil: null,
    reason: "Synthetic change",
  };
  // A repeated statement may get one plan for all values, which knows nothing about these.
  for (const plan of ["force_generic_plan", "force_custom_plan"]) {
    const service = await db.runtimeWith({ plan_cache_mode: plan });
    const [{ mode }] = await service.sql`SELECT current_setting('plan_cache_mode') AS mode`;
    expect(mode).toBe(plan);
    for (let i = 0; i < 3; i++) {
      const started = performance.now();
      const { effects } = await prepareChange(service, reference, "grant.add", read);
      expect(effects.others).toBe(1970);
      const took = performance.now() - started;
      console.log(plan, Math.round(took));
      // Everyone else waits at most five seconds for the lock this holds.
      expect(took).toBeLessThan(3500);
    }
    await service.sql.close();
  }
}, 60_000);
