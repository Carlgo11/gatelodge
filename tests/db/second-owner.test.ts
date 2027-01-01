import { afterEach, beforeEach, expect, test } from "bun:test";
import { addOwner, invite, recoverOwner, redeem } from "../../apps/iam/src/enrollment.ts";
import { finishEnrollment } from "../../apps/iam/src/passkeys.ts";
import { takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { SoftAuthenticator } from "./authenticator.ts";
import { freshDatabase, outcome } from "./database.ts";
import { people } from "./people.ts";

const SECOND = { email: "second@example.test", displayName: "Second" };
const reason = "Lost the passkey";
let db: Awaited<ReturnType<typeof freshDatabase>>;
let first: Awaited<ReturnType<ReturnType<typeof people>["owner"]>>;
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(() => db.close());

/** Someone who used the code from the server, added a passkey and finished. */
const second = async () => {
  first = await people(db).owner();
  const issued = await addOwner(db.operator, SECOND);
  const { session } = await redeem(db.runtime, issued.secret);
  const key = new SoftAuthenticator();
  await people(db).enroll(session, key);
  // A passkey alone is not a finished setup.
  expect(await outcome(people(db).login(key))).toBe("invalid_credential");
  await finishEnrollment(db.runtime, session);
  return { id: issued.principalId, key };
};
const invites = (owner: string) =>
  outcome(
    invite(db.runtime, owner, {
      displayName: "New",
      kind: "member",
      email: `new-${crypto.randomUUID()}@example.test`,
    }),
  );
const removes = (owner: string, target: string) =>
  outcome(takeOutOfService(db.runtime, owner, target, "removed"));

test("I07 an owner added offline needs a passkey and Finish, and then administers", async () => {
  const added = await second();
  await people(db).login(added.key);
  expect(await invites(added.id)).toBe("succeeded");
  expect(await db.count("audit_events", "event_type = 'owner.added'")).toBe(1);
});

test("I07 no owner is added before the first, over an existing person, or by the service", async () => {
  expect(await outcome(addOwner(db.operator, SECOND))).toBe("not_found");
  first = await people(db).owner();
  await people(db).person(first.id, "second");
  expect(await outcome(addOwner(db.operator, SECOND))).toBe("conflict");
  expect(await outcome(addOwner(db.runtime, { ...SECOND, email: "x@example.test" }))).toContain(
    "permission denied",
  );
  expect(await db.count("owners")).toBe(1);
});

test("I07 ownership moves by adding the new owner and removing the old one", async () => {
  first = await people(db).owner();
  const { principalId } = await addOwner(db.operator, SECOND);
  // Someone who has not finished cannot be the one who is left.
  expect(await removes(first.id, first.id)).toBe("last_owner");
  expect(await removes(first.id, principalId)).toBe("succeeded");
  await db.close();
  db = await freshDatabase();
  const next = await second();
  expect(await removes(next.id, first.id)).toBe("succeeded");
  expect(await removes(next.id, next.id)).toBe("last_owner");
  expect(await outcome(people(db).login(first.key))).toBe("invalid_credential");
  expect(await outcome(recoverOwner(db.operator, "owner@example.test", reason))).toBe("not_found");
});

test("A02 of two owners who remove each other at once, one stays", async () => {
  const other = await second();
  const results = await Promise.all([removes(first.id, other.id), removes(other.id, first.id)]);
  expect(results.sort()).toEqual(["not_authorized", "succeeded"]);
  expect(
    await db.count(
      "principals",
      "state = 'active' AND id IN (SELECT principal_id FROM iam.owners)",
    ),
  ).toBe(1);
});

test("I05 one owner recovers while the other goes on, and cannot be left alone by it", async () => {
  const other = await second();
  await recoverOwner(db.operator, SECOND.email, reason);
  expect(await outcome(people(db).login(other.key))).toBe("invalid_credential");
  await people(db).login(first.key);
  expect(await invites(first.id)).toBe("succeeded");
  expect(await removes(first.id, first.id)).toBe("last_owner");
});
