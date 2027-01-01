import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { deleteOldChallenges, deleteOldChanges } from "../../apps/iam/src/worker.ts";
import { freshDatabase } from "./database.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(() => db.close());

/** The database decides by its own clock, so these are as old as they would really be. */
const add = (type: string, expired: string, applied?: string) =>
  db.force(`INSERT INTO iam.changes
      (id, rp_session_id, type, request, effects, created_at, expires_at, applied_at)
    VALUES (gen_random_uuid(), gen_random_uuid(), '${type}', '{}', '{}',
      now() - interval '${expired}' - interval '5 minutes', now() - interval '${expired}',
      ${applied ? `now() - interval '${applied}'` : "NULL"})`);
const left = async () =>
  (await db.root`SELECT type FROM iam.changes ORDER BY type`).map(
    (row: { type: string }) => row.type,
  );

test("A05 a change is deleted a year after it was made, or 90 days after nobody confirmed it", async () => {
  await add("made.young", "1 year -1 hour", "1 year -1 hour");
  await add("made.old", "1 year 1 hour", "1 year 1 hour");
  await add("made.past_ninety", "100 days", "100 days");
  await add("unmade.young", "90 days -1 hour");
  await add("unmade.old", "90 days 1 hour");
  await add("unmade.open", "-5 minutes");
  expect(await deleteOldChanges(db.worker)).toBe(2);
  expect(await left()).toEqual(["made.past_ninety", "made.young", "unmade.open", "unmade.young"]);
  expect(await deleteOldChanges(db.worker)).toBe(0);
});

test("A05 a date at the end of time keeps no other record from being deleted", async () => {
  await add("made.old", "2 years", "2 years");
  await add("unmade.far", "1 day");
  await db.force(`UPDATE iam.changes SET expires_at = '294276-12-31 23:59:59.999999+00'
    WHERE type = 'unmade.far'`);
  expect(await deleteOldChanges(db.worker)).toBe(1);
  expect(await left()).toEqual(["unmade.far"]);
});

test("A05 the database refuses to delete a recent change, and to let the service delete any", async () => {
  await add("made.young", "1 day", "1 day");
  await add("unmade.young", "1 day");
  for (const type of ["applied_at IS NOT NULL", "applied_at IS NULL"])
    await expect(
      db.worker.sql.unsafe(`DELETE FROM iam.changes WHERE ${type}`),
      type,
    ).rejects.toThrow("too recent to delete");
  await add("made.old", "2 years", "2 years");
  for (const { sql } of [db.runtime, db.operator])
    await expect(sql`DELETE FROM iam.changes`).rejects.toThrow("permission denied");
  expect(await left()).toEqual(["made.old", "made.young", "unmade.young"]);
});

test("A05 the service cannot date a change so that the worker deletes it early", async () => {
  await add("unmade.open", "-5 minutes");
  for (const at of ["'2000-01-01'", "now() + interval '1 day'"])
    await expect(
      db.runtime.sql.unsafe(`UPDATE iam.changes SET applied_at = ${at}`),
      at,
    ).rejects.toThrow("applied_while_open");
  await db.runtime.sql`UPDATE iam.changes SET applied_at = now()`;
});

test("A05 the worker cannot read, add or alter a change", async () => {
  for (const statement of [
    "SELECT request FROM iam.changes",
    "SELECT effects FROM iam.changes",
    "SELECT id, type FROM iam.changes",
    "DELETE FROM iam.changes RETURNING request",
    "UPDATE iam.changes SET applied_at = now()",
    "INSERT INTO iam.changes (id) VALUES (gen_random_uuid())",
    "TRUNCATE iam.changes",
  ])
    await expect(db.worker.sql.unsafe(statement), statement).rejects.toThrow("permission denied");
});

describe("O06 used code challenges", () => {
  const digest = (name: string) => new Bun.CryptoHasher("sha256").update(name).digest();
  /** The application does not matter here. */
  const use = (name: string, age: string) =>
    db.force(`INSERT INTO iam.used_challenges VALUES (gen_random_uuid(),
      '\\x${digest(name).toString("hex")}', '\\x${digest("request").toString("hex")}', now() - interval '${age}')`);

  test("are deleted after 30 days, by the worker only", async () => {
    await use("old", "30 days 1 hour");
    await use("young", "30 days -1 hour");
    expect(await deleteOldChallenges(db.worker)).toBe(1);
    expect(await deleteOldChallenges(db.worker)).toBe(0);
    const rows = await db.root`SELECT challenge_digest AS digest FROM iam.used_challenges`;
    expect(rows.map((row: { digest: Buffer }) => row.digest)).toEqual([digest("young")]);
    await expect(db.worker.sql`DELETE FROM iam.used_challenges`).rejects.toThrow(
      "too recent to delete",
    );
    for (const { sql } of [db.runtime, db.operator])
      await expect(sql`DELETE FROM iam.used_challenges`).rejects.toThrow("permission denied");
  });

  test("get their time from the database and cannot be changed by the service", async () => {
    for (const statement of [
      "INSERT INTO iam.used_challenges (application_id, created_at) VALUES (gen_random_uuid(), now())",
      "UPDATE iam.used_challenges SET request_digest = challenge_digest",
      "TRUNCATE iam.used_challenges",
    ])
      await expect(db.runtime.sql.unsafe(statement), statement).rejects.toThrow(
        "permission denied",
      );
    for (const statement of [
      "SELECT 1 FROM iam.used_challenges",
      "INSERT INTO iam.used_challenges (application_id) VALUES (gen_random_uuid())",
    ])
      await expect(db.operator.sql.unsafe(statement), statement).rejects.toThrow(
        "permission denied",
      );
  });
});
