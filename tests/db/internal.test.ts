import { afterEach, beforeEach, expect, test } from "bun:test";
import type { Policy } from "../../apps/iam/src/access.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { freshDatabase } from "./database.ts";
import { people } from "./people.ts";
import { callService } from "./service.ts";
import { world, wrongPolicy } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let reference: string;
let session: string;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  const grants: [string, string][] = [
    ["application.open", w.demo.admission],
    ["project.deploy", w.staging],
    ["project.read", w.staging],
  ];
  await w.group("operators", grants, [[w.robin.id]]);
  ({ reference, session } = await w.open(w.robin.key));
});
afterEach(() => db.close());

const service = (policy: Policy = w.policy) => callService(db.runtime, policy);

test("A01 the HTTP answers of one protected operation, from question to replay", async () => {
  const call = service();
  const target = {
    session: reference,
    action: "deploy",
    resourceId: w.staging,
    change: { version: "1" },
  };
  const offered = await call("check", target);
  expect(offered).toMatchObject({ status: 200, json: { decision: "step_up" } });
  const { operation } = offered.json;
  expect((await call("operations", { ...target, operation })).status).toBe(403);
  await people(db).stepUp(session, w.robin.key, { purpose: "operation", operationId: operation });
  expect((await call("operations", { ...target, operation }, null)).status).toBe(403);
  expect((await call("operations", { ...target, operation }, "other-service")).status).toBe(401);
  const altered = { ...target, operation, change: { version: "2" } };
  expect((await call("operations", altered)).status).toBe(409);
  const done = await call("operations", { ...target, operation });
  expect(done).toMatchObject({ status: 200, json: { decision: "allow" } });
  expect((await call("operations", { ...target, operation })).status).toBe(409);
});

test("PV7 with wrong policies nothing is allowed, offered or applied, not even what was confirmed", async () => {
  const target = {
    session: reference,
    action: "deploy",
    resourceId: w.staging,
    change: { version: "1" },
  };
  const { operation } = (await service()("check", target)).json;
  await people(db).stepUp(session, w.robin.key, { purpose: "operation", operationId: operation });
  const state = () =>
    db.root`SELECT (SELECT jsonb_agg(o ORDER BY id) FROM iam.operations o) AS operations,
      (SELECT jsonb_agg(p ORDER BY id) FROM iam.ceremonies p) AS ceremonies`;
  const before = await state();
  const call = service(await wrongPolicy());
  for (const [path, body] of [
    ["check", { session: reference, action: "read", resourceId: w.staging }],
    ["check", target],
    ["check", { ...target, change: { version: "2" } }],
    ["operations", { ...target, operation }],
  ] as const) {
    const { status, json } = await call(path, body);
    expect([status, json.decision, Object.keys(json).sort()]).toEqual([
      503,
      "unavailable",
      ["decision", "id"],
    ]);
  }
  expect(await state()).toEqual(before);
  // Once the files are right again, what was confirmed still counts.
  expect((await service()("operations", { ...target, operation })).status).toBe(200);
});

test("one application can have only so many questions open, and others are unaffected", async () => {
  const gate = Promise.withResolvers<void>();
  const slow: Policy = {
    revision: "r1",
    digest: "expected",
    evaluator: async (input) => {
      await gate.promise;
      return w.policy.evaluator(input);
    },
  };
  const call = service(slow);
  const read = { session: reference, action: "read", resourceId: w.staging };
  const flood = Array.from({ length: 60 }, () => call("check", read));
  await Bun.sleep(500);
  const other = await call("check", read, "other-service");
  expect(other.status).toBe(401);
  gate.resolve();
  const statuses = (await Promise.all(flood)).map((answer) => answer.status);
  expect(statuses.filter((status) => status === 429)).toHaveLength(10);
  expect(statuses.filter((status) => status === 200)).toHaveLength(50);
});

test("one session can leave only so many different changes waiting", async () => {
  const call = service();
  const ask = (version: string) =>
    call("check", {
      session: reference,
      action: "deploy",
      resourceId: w.staging,
      change: { version },
    });
  const statuses: number[] = [];
  for (let i = 0; i < 22; i++) statuses.push((await ask(String(i))).status);
  expect(statuses).toEqual([...Array(20).fill(200), 429, 429]);
  // Already offered changes stay available, and room returns as they expire.
  expect((await ask("19")).status).toBe(200);
  db.clock.advance(5 * MINUTE);
  expect((await ask("21")).status).toBe(200);
});
