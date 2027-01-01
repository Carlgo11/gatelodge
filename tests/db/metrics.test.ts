import { afterEach, beforeEach, expect, test } from "bun:test";
import { check } from "../../apps/iam/src/access.ts";
import { audit } from "../../apps/iam/src/audit.ts";
import { prepareChange } from "../../apps/iam/src/changes.ts";
import { signOutStates } from "../../apps/iam/src/directory.ts";
import { createMetrics } from "../../apps/iam/src/metrics.ts";
import { registerApplication } from "../../apps/iam/src/registry.ts";
import { freshDatabase, outcome } from "./database.ts";
import { PORTAL, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
});
afterEach(() => db.close());

const page = async () => {
  const app = createMetrics(
    {
      startedAt: new Date(),
      policies: { answeredAt: null, failedAt: null },
      certificates: [],
      database: () => db.runtime.sql`SELECT 1`,
      // With the rights of the login service, which it had before.
      signOuts: () => signOutStates(db.runtime),
    },
    { now: () => new Date() },
  );
  return (await app(new Request("http://127.0.0.1:3002/metrics"))).text();
};

test("U3-3 what was only tried, or undone, is not counted", async () => {
  const suspended = async () =>
    Number(
      /gatelodge_events_total\{type="principal.suspended",outcome="success"\} (\d+)/.exec(
        await page(),
      )?.[1] ?? 0,
    );
  await registerApplication(db.operator, PORTAL);
  const before = await suspended();
  const { reference } = await w.open(w.boss.key, "admin");
  await prepareChange(db.runtime, reference, "person.suspend", {
    principalId: w.robin.id,
    reason: "Synthetic change",
  });
  const event = {
    at: new Date(),
    type: "principal.suspended",
    actor: { kind: "operator" },
  } as const;
  const undone = db.runtime.sql.begin(async (tx) => {
    await audit(tx, event);
    throw new Error("undone");
  });
  await expect(undone).rejects.toThrow("undone");
  expect(await suspended()).toBe(before);
  await db.runtime.sql.begin((tx) => audit(tx, event));
  expect(await suspended()).toBe(before + 1);
});

test("U3-3 a used installation gives numbers, and nothing that names anyone or anything", async () => {
  await w.admitted("secret-group", [[w.robin.id]]);
  const { reference } = await w.open(w.robin.key, "demo");
  const asked = { action: "read", resourceId: w.staging };
  await check(db.runtime, w.policy, "demo", reference, asked);
  await outcome(check(db.runtime, w.policy, "demo", "A".repeat(43), asked));
  await db.root`INSERT INTO iam.outbox (event_type, payload, created_at, due_at, failed_at)
    VALUES ('session.ended', jsonb_build_object('principalId', ${w.robin.id}::text, 'sessionId', 'x'), now(), now(), now())`;
  const text = await page();
  expect(text).toMatch(/gatelodge_sign_ins_total\{method="passkey"\} [1-9]/);
  expect(text).toMatch(/gatelodge_decisions_total\{decision="refused"\} [1-9]/);
  expect(text).toMatch(/gatelodge_events_total\{type="access.decided",outcome="denied"\} [1-9]/);
  expect(text).toContain('gatelodge_sign_outs{state="failed"} 1\n');

  const rows = await db.root<{ word: string }[]>`
    SELECT email AS word FROM iam.principals UNION SELECT display_name FROM iam.principals
    UNION SELECT id::text FROM iam.principals UNION SELECT client_id FROM iam.applications
    UNION SELECT name FROM iam.applications UNION SELECT label FROM iam.groups
    UNION SELECT label FROM iam.resources UNION SELECT id::text FROM iam.resources`;
  const words = rows.map(({ word }) => word).filter(Boolean);
  expect(words.length).toBeGreaterThan(8);
  const values = [...text.matchAll(/="([^"]*)"/g)].map(([, value]) => value);
  for (const word of words) expect(values).not.toContain(word);
  expect(text).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-/);
});
