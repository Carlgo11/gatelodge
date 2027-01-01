import { afterEach, beforeEach, expect, test } from "bun:test";
import { check } from "../../apps/iam/src/access.ts";
import { signOutStates } from "../../apps/iam/src/directory.ts";
import { createMetrics } from "../../apps/iam/src/metrics.ts";
import { freshDatabase, outcome } from "./database.ts";
import { world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
});
afterEach(() => db.close());

test("U3-3 a used installation gives numbers, and nothing that names anyone or anything", async () => {
  await w.admitted("secret-group", [[w.robin.id]]);
  const { reference } = await w.open(w.robin.key, "demo");
  const asked = { action: "read", resourceId: w.staging };
  await check(db.runtime, w.policy, "demo", reference, asked);
  await outcome(check(db.runtime, w.policy, "demo", "A".repeat(43), asked));
  await db.root`INSERT INTO iam.outbox (event_type, payload, created_at, due_at, failed_at)
    VALUES ('session.ended', jsonb_build_object('principalId', ${w.robin.id}::text, 'sessionId', 'x'), now(), now(), now())`;
  const app = createMetrics(
    {
      startedAt: new Date(),
      policies: { answeredAt: null, failedAt: null },
      certificates: [],
      // With the rights of the login service, which it had before.
      signOuts: () => signOutStates(db.runtime),
    },
    { now: () => new Date() },
  );
  const text = await (await app(new Request("http://127.0.0.1:3002/metrics"))).text();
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
