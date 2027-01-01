import { afterEach, beforeEach, expect, test } from "bun:test";
import { assertUnprivileged, WORKER_RIGHTS } from "../../apps/iam/src/database.ts";
import type { SessionEnder } from "../../apps/iam/src/issuer.ts";
import { retryFailedWork } from "../../apps/iam/src/outbox.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { endSession, takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { deliverNext } from "../../apps/iam/src/worker.ts";
import { freshDatabase } from "./database.ts";
import { people } from "./people.ts";
import { world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let calls: string[];
/** What the issuer does with the next call. */
let react: () => void | Promise<void>;
const issuer: SessionEnder = {
  async endSession(sid) {
    await react();
    calls.push(`sid ${sid}`);
  },
  async endConsent() {},
  async endPerson(subject) {
    await react();
    calls.push(`person ${subject}`);
  },
};
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  calls = [];
  react = () => {};
  // Enrollment queues work of its own.
  await db.root`DELETE FROM iam.outbox`;
});
afterEach(() => db.close());

const deliver = () => deliverNext(db.worker, issuer);
const rows = () => db.root`SELECT * FROM iam.outbox ORDER BY created_at`;
/** Leaves out the second delivery, for tests that follow one entry. */
const onlyFirst = () => db.root`DELETE FROM iam.outbox WHERE due_at > created_at`;
const digest = (session: string) => new Bun.CryptoHasher("sha256").update(session).digest();
/** Signs in and records the issuer's name for it, as completing a login does. */
async function signIn(sid: string, key = w.robin.key) {
  const session = await people(db).login(key);
  const [row] = await db.root`SELECT s.id, s.authentication_event_id AS event FROM iam.sessions s
    WHERE digest = ${digest(session)}`;
  await db.root`INSERT INTO iam.provider_sessions VALUES (${sid}, ${row.id}, ${row.event}, ${db.clock.now()})`;
  return { session, id: row.id as string };
}
/** Signs in and out again, which queues the end of that session at the issuer. */
const signOut = async (sid: string) => endSession(db.runtime, (await signIn(sid)).session);

test("O04 a sign-out ends exactly that session at the issuer", async () => {
  const phone = await signIn("phone");
  await signIn("laptop");
  await endSession(db.runtime, phone.session);
  await onlyFirst();
  expect(await deliver()).toBe("delivered");
  expect(calls).toEqual(["sid phone"]);
  expect(await deliver()).toBe("idle");
  const [row] = await rows();
  expect(row).toMatchObject({ attempts: 1, last_outcome: "delivered", failed_at: null });
  expect(row.delivered_at).not.toBeNull();
});

test("O04 a session the issuer has since tied to a new sign-in is left alone", async () => {
  const old = await signIn("shared");
  await endSession(db.runtime, old.session);
  const fresh = await people(db).login(w.robin.key);
  await db.root`UPDATE iam.provider_sessions SET session_id = (SELECT id FROM iam.sessions
    WHERE digest = ${digest(fresh)}) WHERE provider_sid = 'shared'`;
  expect(await deliver()).toBe("delivered");
  expect(calls).toEqual([]);
});

test("O04 suspension ends everything of the person, a lost key only its own sessions", async () => {
  await signIn("robins");
  await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "suspended");
  expect(await deliver()).toBe("delivered");
  expect(calls).toEqual([`person ${w.robin.id}`]);
  calls = [];
  await signIn("first-key", w.boss.key);
  const keys = await db.root`SELECT c.id, c.id = s.credential_id AS used FROM iam.credentials c
    CROSS JOIN iam.sessions s JOIN iam.provider_sessions v ON v.session_id = s.id AND v.provider_sid = 'first-key'
    WHERE c.principal_id = ${w.boss.id}`;
  const used = keys.find((k: { used: boolean }) => k.used).id;
  await db.force(`UPDATE iam.credentials SET revoked_at = now() WHERE id = '${used}'`);
  await db.root`INSERT INTO iam.outbox (event_type, payload, created_at, due_at) VALUES
    ('credential.revoked', ${{ principalId: w.boss.id, credentialId: used }}, ${db.clock.now()}, ${db.clock.now()})`;
  expect(await deliver()).toBe("delivered");
  expect(calls).toEqual(["sid first-key"]);
});

test("A02 a crash after delivery is retried once the lease ends", async () => {
  await signOut("one");
  // The process dies between the issuer's answer and the record of it.
  const reached = Promise.withResolvers<void>();
  react = () => {
    calls.push("answered, then died");
    reached.resolve();
    return new Promise<void>(() => {});
  };
  void deliver();
  await reached.promise;
  react = () => {};
  expect(await deliver()).toBe("idle");
  db.clock.advance(MINUTE);
  expect(await deliver()).toBe("delivered");
  expect(calls).toEqual(["answered, then died", "sid one"]);
});

test("two workers never deliver the same work at once", async () => {
  for (const sid of ["a", "b", "c"]) await signOut(sid);
  react = () => Bun.sleep(50);
  const results = await Promise.all(Array.from({ length: 6 }, deliver));
  expect(results.filter((r) => r === "delivered")).toHaveLength(3);
  expect(calls.sort()).toEqual(["sid a", "sid b", "sid c"]);
});

test("a late answer does not overwrite what a later attempt recorded", async () => {
  await signOut("slow");
  await onlyFirst();
  const gate = Promise.withResolvers<void>();
  react = async () => {
    await gate.promise;
    throw new Error("timed out");
  };
  const lines: { revocation: string }[] = [];
  const log = (line: object) => lines.push(line as { revocation: string });
  const late = deliverNext(db.worker, issuer, log);
  await Bun.sleep(100);
  db.clock.advance(MINUTE);
  react = () => {};
  expect(await deliver()).toBe("delivered");
  gate.resolve();
  // The log is where failures are looked for, so it says what was recorded.
  expect(await late).toBe("superseded");
  expect(lines.map((line) => line.revocation)).toEqual(["superseded"]);
  expect((await rows())[0]).toMatchObject({ last_outcome: "delivered", failed_at: null });
});

test("one session the issuer cannot end does not keep the others open", async () => {
  const { session, id } = await signIn("broken");
  await db.root`INSERT INTO iam.provider_sessions SELECT sid, session_id, authentication_event_id, created_at
    FROM iam.provider_sessions, unnest(ARRAY['good', 'fine']) sid WHERE session_id = ${id}`;
  await endSession(db.runtime, session);
  await onlyFirst();
  const picky: SessionEnder = {
    ...issuer,
    async endSession(sid) {
      if (sid === "broken") throw new Error("status 500");
      calls.push(sid);
    },
  };
  expect(await deliverNext(db.worker, picky)).toBe("retry");
  expect(calls.sort()).toEqual(["fine", "good"]);
});

test("a late failure does not disturb an attempt that is still running", async () => {
  await signOut("slow");
  await onlyFirst();
  const gates: PromiseWithResolvers<void>[] = [];
  react = () => {
    const gate = Promise.withResolvers<void>();
    gates.push(gate);
    return gate.promise;
  };
  const first = deliver();
  while (gates.length < 1) await Bun.sleep(5);
  db.clock.advance(MINUTE);
  const second = deliver();
  while (gates.length < 2) await Bun.sleep(5);
  const [leased] = await rows();
  gates[0]?.reject(new Error("late"));
  await first;
  expect((await rows())[0]).toEqual(leased);
  gates[1]?.resolve();
  expect(await second).toBe("delivered");
});

test("O04 what the issuer stored just after the first delivery is ended by a second one", async () => {
  await signOut("racing");
  expect(await deliver()).toBe("delivered");
  db.clock.advance(10 * MINUTE);
  expect(await deliver()).toBe("idle");
  db.clock.advance(MINUTE);
  expect(await deliver()).toBe("delivered");
  expect(await deliver()).toBe("idle");
  expect(calls).toEqual(["sid racing", "sid racing"]);
});

test("failed work names itself in the log, and the operator can queue it again", async () => {
  await signOut("later");
  await db.root`UPDATE iam.outbox SET attempts = 10`;
  const lines: object[] = [];
  expect(await deliverNext(db.worker, issuer, (line) => lines.push(line))).toBe("failed");
  const [{ id }] = await db.root`SELECT id FROM iam.outbox WHERE failed_at IS NOT NULL`;
  expect(lines).toEqual([
    { revocation: "failed", id, type: "session.ended", attempts: 11, outcome: "abandoned" },
  ]);
  await expect(retryFailedWork(db.runtime)).rejects.toThrow("permission denied");
  expect(await retryFailedWork(db.operator)).toBe(1);
  expect(await deliver()).toBe("delivered");
  expect(calls).toEqual(["sid later"]);
  expect(await retryFailedWork(db.operator)).toBe(0);
  const audited =
    await db.root`SELECT 1 FROM iam.audit_events WHERE event_type = 'revocation.retried'`;
  expect(audited).toHaveLength(1);
});

test("a count at its end is given up like any other, and holds nothing up", async () => {
  await signOut("first");
  await onlyFirst();
  await db.root`UPDATE iam.outbox SET attempts = 2147483647`;
  db.clock.advance(1000);
  await signOut("second");
  expect([await deliver(), await deliver()]).toEqual(["failed", "delivered"]);
  expect(calls).toEqual(["sid second"]);
  expect(await retryFailedWork(db.operator)).toBe(1);
  expect(await deliver()).toBe("delivered");
});

test("failures back off, then stay visible as failed, and never block other work", async () => {
  await signOut("broken");
  await onlyFirst();
  react = () => {
    throw new Error("secret detail");
  };
  expect(await deliver()).toBe("retry");
  expect(await deliver()).toBe("idle");
  const waits: number[] = [];
  let result = "retry";
  while (result === "retry") {
    const [{ due_at }] = await rows();
    waits.push(due_at.getTime() - db.clock.now().getTime());
    db.clock.advance(waits.at(-1) ?? 0);
    result = await deliver();
  }
  expect(result).toBe("failed");
  expect(waits.length).toBe(9);
  expect(waits.every((wait, i) => i === 0 || wait >= (waits[i - 1] ?? 0))).toBe(true);
  expect(Math.max(...waits)).toBeLessThanOrEqual(15 * MINUTE);
  const [row] = await rows();
  expect(row).toMatchObject({ attempts: 10, last_outcome: "unavailable" });
  expect(row.failed_at).not.toBeNull();
  react = () => {};
  await signOut("fine");
  expect(await deliver()).toBe("delivered");
  expect(calls).toEqual(["sid fine"]);
});

test("unknown work is not guessed at", async () => {
  await db.root`INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
    VALUES ('something.else', '{}', ${db.clock.now()}, ${db.clock.now()})`;
  expect(await deliver()).toBe("retry");
  expect(calls).toEqual([]);
  expect((await rows())[0].last_outcome).toBe("unknown_work");
});

test("B02 the worker's role reaches the queue, the issuer's session names and the age of what it deletes, nothing else", async () => {
  await assertUnprivileged(db.worker.sql, WORKER_RIGHTS);
  for (const statement of [
    "SELECT * FROM iam.sessions",
    "SELECT digest FROM iam.sessions",
    "SELECT * FROM iam.principals",
    "SELECT * FROM iam.rp_sessions",
    "SELECT * FROM iam.audit_events",
    "INSERT INTO iam.outbox (event_type, payload, created_at, due_at) VALUES ('x', '{}', now(), now())",
    "UPDATE iam.outbox SET payload = '{}'",
    "DELETE FROM iam.outbox",
    "UPDATE iam.provider_sessions SET session_id = session_id",
    "SELECT * FROM iam.changes",
    "UPDATE iam.changes SET applied_at = now()",
    "SELECT challenge_digest FROM iam.used_challenges",
    "SELECT application_id FROM iam.used_challenges",
    "UPDATE iam.used_challenges SET created_at = now()",
    "INSERT INTO iam.used_challenges (created_at) VALUES (now())",
  ])
    await expect(db.worker.sql.unsafe(statement), statement).rejects.toThrow("permission denied");
});

test("the worker refuses to start if it can read more than it needs", async () => {
  const accepted: string[] = [];
  for (const grant of [
    "SELECT ON iam.principals",
    "SELECT (digest) ON iam.sessions",
    "SELECT ON iam.audit_events",
    "SELECT (challenge_digest) ON iam.used_challenges",
    "SELECT ON iam.provider_sessions",
  ]) {
    await db.root.unsafe(`GRANT ${grant} TO iam_worker`);
    await assertUnprivileged(db.worker.sql, WORKER_RIGHTS).then(
      () => accepted.push(grant),
      (error) => expect(error.message).toContain("more rights"),
    );
    await db.root.unsafe(`REVOKE ${grant} FROM iam_worker`);
    // Revoking a whole table takes its columns along.
    if (grant.endsWith("provider_sessions"))
      await db.root.unsafe(`GRANT SELECT (provider_sid, session_id, authentication_event_id)
        ON iam.provider_sessions TO iam_worker`);
  }
  expect(accepted).toEqual([]);
  await assertUnprivileged(db.worker.sql, WORKER_RIGHTS);
});
