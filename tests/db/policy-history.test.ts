import { afterEach, beforeEach, expect, test } from "bun:test";
import { assertUnprivileged } from "../../apps/iam/src/database.ts";
import { noteAnswer, noteStart, policyHistory } from "../../apps/iam/src/policy-history.ts";
import { freshDatabase } from "./database.ts";
import { undoOf } from "./undo.ts";

const ONE = { revision: "office_1", digest: "1".repeat(64) };
const TWO = { revision: "office_2", digest: "2".repeat(64) };
const WRONG = { problem: "application.yaml can't be read" };
let db: Awaited<ReturnType<typeof freshDatabase>>;
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(() => db.close());
const history = async () => [...(await policyHistory(db.runtime.sql))];

test("PV12 each other version is noted once, with its first answer, and going back is a new line", async () => {
  const first = await noteStart(db.runtime.sql, ONE);
  expect((await history()).map(({ answeredAt }) => answeredAt)).toEqual([null]);
  await noteAnswer(db.runtime.sql, first);
  const answeredAt = (await history())[0]?.answeredAt;
  expect(answeredAt).toBeInstanceOf(Date);

  // A restart with the same files, and another answer.
  expect(await noteStart(db.runtime.sql, ONE)).toBe(first);
  await noteAnswer(db.runtime.sql, first);
  expect(await history()).toMatchObject([{ ...ONE, problem: null, answeredAt }]);

  await noteStart(db.runtime.sql, TWO);
  await noteStart(db.runtime.sql, WRONG);
  await noteStart(db.runtime.sql, WRONG);
  await noteStart(db.runtime.sql, ONE);
  expect(await history()).toMatchObject([
    { ...ONE, answeredAt: null },
    { revision: null, digest: null, problem: WRONG.problem, answeredAt: null },
    { ...TWO, answeredAt: null },
    { ...ONE, answeredAt },
  ]);
});

test("PV12 only the latest versions are read, and a long problem is cut", async () => {
  for (let n = 0; n < 12; n++) await noteStart(db.runtime.sql, { ...ONE, revision: `office_${n}` });
  await noteStart(db.runtime.sql, { problem: "x".repeat(5000) });
  const found = await history();
  expect(found.length).toBe(10);
  expect(found[0]?.problem?.length).toBe(500);
  expect(found[1]?.revision).toBe("office_11");
});

test("PV12 the service can't change or delete what was noted, and others can't read it", async () => {
  const id = await noteStart(db.runtime.sql, ONE);
  await noteAnswer(db.runtime.sql, id);
  await assertUnprivileged(db.runtime.sql);
  for (const statement of [
    "DELETE FROM iam.policy_starts",
    "UPDATE iam.policy_starts SET revision = 'office_9'",
    "INSERT INTO iam.policy_starts (revision, digest, started_at) VALUES ('a', 'b', now())",
  ])
    await expect(db.runtime.sql.unsafe(statement), statement).rejects.toThrow("permission denied");
  await expect(db.runtime.sql`UPDATE iam.policy_starts SET answered_at = NULL`).rejects.toThrow();
  for (const { sql } of [db.operator, db.worker])
    await expect(sql`SELECT 1 FROM iam.policy_starts`).rejects.toThrow("permission denied");
  await db.root.unsafe(await undoOf("0026_policy_history.sql"));
  await assertUnprivileged(db.runtime.sql);
});

test("PV12 starts at the same moment and a cut text add one entry", async () => {
  const { sql } = db.runtime;
  const same = { revision: "a_1", digest: "1" };
  await Promise.all(Array.from({ length: 8 }, () => noteStart(sql, same)));
  expect(await db.count("policy_starts", "true")).toBe(1);
  // The cut goes through the middle of a letter.
  const problem = `${"x".repeat(499)}\u{1f600} and more`;
  for (let n = 0; n < 3; n++) await noteStart(sql, { problem });
  expect(await db.count("policy_starts", "true")).toBe(2);
});
