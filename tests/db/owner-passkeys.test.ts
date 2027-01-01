import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { addOwner, initialize, recoverOwner, redeem } from "../../apps/iam/src/enrollment.ts";
import { migrate } from "../../apps/iam/src/migrate.ts";
import { ownerPasskeys, requireOwnerPasskeys } from "../../apps/iam/src/owner-passkeys.ts";
import {
  enrollmentState,
  finishEnrollment,
  revokeCredential,
} from "../../apps/iam/src/passkeys.ts";
import { resolveSession, resumeWithin, takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { SoftAuthenticator } from "./authenticator.ts";
import { connect, freshDatabase, outcome } from "./database.ts";
import { people } from "./people.ts";
import { undoSince } from "./undo.ts";

const FIRST = { email: "owner@example.test", displayName: "Owner" };
const SECOND = { email: "second@example.test", displayName: "Second" };
const REASON = "The only key was lost";
const MIGRATIONS = join(import.meta.dir, "../../migrations/iam");
let db: Awaited<ReturnType<typeof freshDatabase>>;
let folk: ReturnType<typeof people>;
beforeEach(async () => {
  db = await freshDatabase();
  folk = people(db);
});
afterEach(() => db.close());

interface Owner {
  id: string;
  keys: SoftAuthenticator[];
}
/** Uses a code of the operator with so many passkeys, and presses Finish. */
async function setUp(issued: { principalId: string; secret: string }, count: number) {
  const { session } = await redeem(db.runtime, issued.secret);
  const keys = Array.from({ length: count }, () => new SoftAuthenticator());
  for (const key of keys) await folk.enroll(session, key);
  const finished = await outcome(finishEnrollment(db.runtime, session));
  return { id: issued.principalId, keys, session, finished };
}
const first = async (count: number) => setUp(await initialize(db.operator, FIRST), count);
const second = async (count: number) => setUp(await addOwner(db.operator, SECOND), count);
const state = async (id: string) =>
  (await db.root`SELECT state FROM iam.principals WHERE id = ${id}`)[0].state;
const installation = async () =>
  (await db.root`SELECT state, owner_passkeys FROM iam.installation`)[0];
const live = (id: string) =>
  db.count("credentials", `principal_id = '${id}' AND revoked_at IS NULL`);
const idOf = async (key: SoftAuthenticator) =>
  (await db.root`SELECT id FROM iam.credentials WHERE credential_id = ${key.id}`)[0].id as string;
const keyOf = (owner: Owner, index = 0) => owner.keys[index] as SoftAuthenticator;
/** Revokes one of the owner's passkeys the way the profile does, confirmed with another or itself. */
async function prepared(owner: Owner, index: number, using = index) {
  const credentialId = await idOf(keyOf(owner, index));
  const by = keyOf(owner, using);
  const session = await folk.login(by);
  const proven = await folk.stepUp(session, by, { purpose: "revoke_key", credentialId });
  return () => outcome(revokeCredential(db.runtime, proven, credentialId));
}
const revokes = async (owner: Owner, index: number, using = index) =>
  (await prepared(owner, index, using))();
/** As the service's own database role, past every check of the service. */
const directly = (statement: string) =>
  db.runtime.sql.unsafe(statement).then(
    () => "done",
    (error) => String(error.message),
  );
const revokeAll = (id: string) =>
  `UPDATE iam.credentials SET revoked_at = now() WHERE principal_id = '${id}'`;
const resumes = (actor: string, id: string) =>
  outcome(
    db.runtime.sql.begin((tx) => resumeWithin(tx, db.clock.now(), actor, id, "Back from leave")),
  );
const suspends = (actor: string, id: string) =>
  outcome(takeOutOfService(db.runtime, actor, id, "suspended"));

describe("W2-1 one passkey and Finish", () => {
  test("make an owner and the installation active, and neither does alone", async () => {
    const { principalId: id, secret } = await initialize(db.operator, FIRST);
    const { session } = await redeem(db.runtime, secret);
    expect(await outcome(finishEnrollment(db.runtime, session))).toBe("last_credential");
    const key = new SoftAuthenticator();
    expect(await folk.enroll(session, key)).toEqual({ remaining: 0 });
    expect([await state(id), (await installation()).state]).toEqual(["pending", "pending"]);
    expect(await outcome(folk.login(key))).toBe("invalid_credential");
    await finishEnrollment(db.runtime, session);
    expect([await state(id), (await installation()).state]).toEqual(["active", "active"]);
    expect(await resolveSession(db.runtime, session)).toBeNull();
    expect(await outcome(folk.login(key))).toBe("succeeded");
    expect(await outcome(finishEnrollment(db.runtime, session))).toBe("invalid_session");
  });

  test("an owner who pauses can add a spare in the same session", async () => {
    const { principalId, secret } = await initialize(db.operator, FIRST);
    const { session } = await redeem(db.runtime, secret);
    const keys = [new SoftAuthenticator(), new SoftAuthenticator()] as const;
    for (const key of keys) expect(await folk.enroll(session, key)).toEqual({ remaining: 0 });
    await finishEnrollment(db.runtime, session);
    for (const key of keys) expect(await outcome(folk.login(key))).toBe("succeeded");
    expect(await live(principalId)).toBe(2);
  });

  test("the service's database role cannot do it without a passkey", async () => {
    const { principalId: id } = await initialize(db.operator, FIRST);
    const active = `UPDATE iam.principals SET state = 'active' WHERE id = '${id}'`;
    expect(await directly(active)).toContain("more passkeys");
    expect(
      await directly("UPDATE iam.installation SET state = 'active', activated_at = now()"),
    ).toContain("no owner is ready");
  });
});

describe("W2-2 the last passkey of an active owner", () => {
  test("stays, in the service and in the database, also when another owner is ready", async () => {
    const one = await first(1);
    expect(await revokes(one, 0)).toBe("last_credential");
    expect(await directly(revokeAll(one.id))).toContain("needs a passkey");
    const two = await second(1);
    expect(two.finished).toBe("succeeded");
    expect(await revokes(one, 0)).toBe("last_credential");
    for (const { id } of [one, two]) {
      expect(await directly(revokeAll(id))).toContain("needs a passkey");
      expect(await live(id)).toBe(1);
    }
  });

  test("stays when one statement revokes them all", async () => {
    const one = await first(3);
    await second(1);
    expect(await directly(revokeAll(one.id))).toContain("needs a passkey");
    expect(await live(one.id)).toBe(3);
  });

  test("stays when the owner removes two from two browsers at once", async () => {
    const one = await first(2);
    await second(1);
    const attempts = await Promise.all([prepared(one, 0), prepared(one, 1)]);
    const results = await Promise.all(attempts.map((attempt) => attempt()));
    // The winner may have ended the other one's session with its passkey.
    expect(results.filter((result) => result === "succeeded")).toHaveLength(1);
    expect(await live(one.id)).toBe(1);
  });

  test("stays when the database role revokes two at once without the service's lock", async () => {
    const one = await first(2);
    await second(1);
    const ids = await Promise.all(one.keys.map(idOf));
    const results = await Promise.all(
      ids.map((id) =>
        db.runtime.sql
          .begin(async (tx) => {
            await tx`UPDATE iam.credentials SET revoked_at = now() WHERE id = ${id}`;
            await tx`SELECT pg_sleep(0.1)`;
            return "done";
          })
          .catch((error: Error) => error.message),
      ),
    );
    expect(results.sort()).toEqual(["an owner needs a passkey", "done"]);
    expect(await live(one.id)).toBe(1);
  });

  test("two owners who each remove one at once both keep what they need", async () => {
    await initialize(db.operator, FIRST).then((issued) => setUp(issued, 2));
    const two = await second(2);
    await requireOwnerPasskeys(db.operator, 2);
    const [one] = await db.root`SELECT principal_id AS id FROM iam.owners
      WHERE principal_id <> ${two.id}`;
    const attempts = [one.id as string, two.id].map((id) =>
      directly(`UPDATE iam.credentials SET revoked_at = now() WHERE id =
        (SELECT id FROM iam.credentials WHERE principal_id = '${id}' ORDER BY id LIMIT 1)`),
    );
    expect((await Promise.all(attempts)).sort()).toEqual(["done", "last owner"]);
  });

  test("a spare can go, and a replacement is added before the old one is removed", async () => {
    const one = await first(1);
    const next = new SoftAuthenticator();
    const session = await folk.stepUp(await folk.login(keyOf(one)), keyOf(one), {
      purpose: "add_key",
    });
    await folk.enroll(session, next);
    expect(await revokes({ ...one, keys: [keyOf(one), next] }, 0, 1)).toBe("succeeded");
    expect(await outcome(folk.login(keyOf(one)))).toBe("invalid_credential");
    expect(await outcome(folk.login(next))).toBe("succeeded");
  });
});

describe("W2-3 how many an owner needs", () => {
  test("is one, and only the offline role changes it", async () => {
    await first(1);
    expect(await installation()).toMatchObject({ owner_passkeys: 1 });
    expect(await directly("UPDATE iam.installation SET owner_passkeys = 1")).toContain(
      "permission denied",
    );
    expect(await outcome(requireOwnerPasskeys(db.runtime, 2))).toContain("permission denied");
    await expect(
      db.worker.sql`UPDATE iam.installation SET owner_passkeys = 2`.execute(),
    ).rejects.toThrow("permission denied");
    expect(await requireOwnerPasskeys(db.operator, 2)).toBe("done");
    expect(await installation()).toMatchObject({ owner_passkeys: 2 });
  });

  test("is a whole number from 1 to 5, and a refusal changes nothing", async () => {
    await first(1);
    for (const wrong of [0, 6, -1, 1.5, Number.NaN])
      expect(await outcome(requireOwnerPasskeys(db.operator, wrong)), `${wrong}`).toBe(
        "invalid_input",
      );
    for (const wrong of [0, 6, null])
      await expect(
        db.operator.sql`UPDATE iam.installation SET owner_passkeys = ${wrong}`.execute(),
      ).rejects.toThrow("violates");
    expect(await installation()).toMatchObject({ owner_passkeys: 1 });
    for (const right of [5, 1])
      expect(await requireOwnerPasskeys(db.operator, right), `${right}`).toBe("done");
  });

  test("cannot be read or changed before there is an installation", async () => {
    expect(await outcome(ownerPasskeys(db.operator))).toBe("not_found");
    expect(await outcome(requireOwnerPasskeys(db.operator, 2))).toBe("not_found");
  });

  test("is audited with both numbers, and only when it changes", async () => {
    await first(1);
    expect(await requireOwnerPasskeys(db.operator, 1)).toBe("nothing");
    expect(await requireOwnerPasskeys(db.operator, 2)).toBe("done");
    const events = await db.root`SELECT actor_kind, outcome, details FROM iam.audit_events
      WHERE event_type = 'owner.passkeys_changed'`;
    expect([...events]).toEqual([
      { actor_kind: "operator", outcome: "success", details: { from: 1, to: 2 } },
    ]);
  });

  test("is refused if it is not what was shown any more", async () => {
    const one = await first(2);
    await second(1);
    expect(await ownerPasskeys(db.operator)).toEqual({
      needed: 1,
      active: 2,
      fewer: [0, 1, 2, 2, 2],
    });
    await revokes(one, 0, 1);
    for (const shown of [
      { needed: 1, fewer: 1 },
      { needed: 2, fewer: 2 },
    ])
      expect(await outcome(requireOwnerPasskeys(db.operator, 2, shown))).toBe("stale_version");
    expect(await installation()).toMatchObject({ owner_passkeys: 1 });
    expect(await requireOwnerPasskeys(db.operator, 2, { needed: 1, fewer: 2 })).toBe("done");
  });

  test("holds for the first owner, a further one and recovery", async () => {
    const issued = await initialize(db.operator, FIRST);
    await requireOwnerPasskeys(db.operator, 2);
    const redeemed = await redeem(db.runtime, issued.secret);
    const attempt = async (session: string, id: string) => {
      const view = await resolveSession(db.runtime, session);
      if (!view) throw new Error("no session");
      const key = new SoftAuthenticator();
      expect(await folk.enroll(session, key)).toEqual({ remaining: 1 });
      expect(await enrollmentState(db.runtime, view)).toMatchObject({ needed: 2, remaining: 1 });
      expect(await outcome(finishEnrollment(db.runtime, session))).toBe("last_credential");
      expect(
        await directly(`UPDATE iam.principals SET state = 'active' WHERE id = '${id}'`),
      ).toContain("more passkeys");
      expect(await outcome(folk.login(key))).toBe("invalid_credential");
      expect(await folk.enroll(session, new SoftAuthenticator())).toEqual({ remaining: 0 });
      await finishEnrollment(db.runtime, session);
      expect(await outcome(folk.login(key))).toBe("succeeded");
    };
    await attempt(redeemed.session, issued.principalId);
    const further = await addOwner(db.operator, SECOND);
    await attempt((await redeem(db.runtime, further.secret)).session, further.principalId);
    const again = await recoverOwner(db.operator, SECOND.email, REASON);
    await attempt((await redeem(db.runtime, again.secret)).session, again.principalId);
  });

  test("counts at Finish, whatever it was when the passkey was added", async () => {
    const { secret } = await initialize(db.operator, FIRST);
    const { session } = await redeem(db.runtime, secret);
    await folk.enroll(session, new SoftAuthenticator());
    const waiting = db.operator.sql.begin(async (tx) => {
      await tx`UPDATE iam.installation SET owner_passkeys = 2`;
      await tx`SELECT pg_sleep(0.2)`;
    });
    await Bun.sleep(50);
    // The change holds the lock, so Finish waits for it and then sees it.
    expect(await outcome(finishEnrollment(db.runtime, session))).toBe("last_credential");
    await waiting;
  });
});

describe("W2-4 owners with fewer than a raised number", () => {
  test("go on, cannot revoke, and do not count as ready", async () => {
    const [one, two] = [await first(2), await second(1)];
    await requireOwnerPasskeys(db.operator, 3);
    for (const owner of [one, two])
      expect(await outcome(folk.login(keyOf(owner)))).toBe("succeeded");
    expect(await revokes(one, 0, 1)).toBe("last_credential");
    expect(await directly(revokeAll(one.id))).toContain("needs a passkey");
    for (const [actor, target] of [
      [one, two],
      [two, one],
    ] as const) {
      expect(await suspends(actor.id, target.id)).toBe("last_owner");
      expect(await outcome(takeOutOfService(db.runtime, actor.id, target.id, "removed"))).toBe(
        "last_owner",
      );
      for (const next of ["suspended", "removed"])
        expect(
          await directly(`UPDATE iam.principals SET state = '${next}' WHERE id = '${target.id}'`),
        ).toBe("last owner");
    }
    // Once the first one has enough, the other can go.
    const session = await folk.stepUp(await folk.login(keyOf(one)), keyOf(one), {
      purpose: "add_key",
    });
    await folk.enroll(session, new SoftAuthenticator());
    expect(await suspends(one.id, two.id)).toBe("succeeded");
  });

  test("below it, an owner cannot revoke even if another one is ready", async () => {
    const one = await first(2);
    await second(3);
    await requireOwnerPasskeys(db.operator, 3);
    expect(await revokes(one, 0, 1)).toBe("last_credential");
    const [id] = await Promise.all(one.keys.map(idOf));
    expect(
      await directly(`UPDATE iam.credentials SET revoked_at = now() WHERE id = '${id}'`),
    ).toContain("needs a passkey");
  });

  test("the last owner who is ready keeps that many", async () => {
    const one = await first(2);
    await second(1);
    await requireOwnerPasskeys(db.operator, 2);
    expect(await revokes(one, 0, 1)).toBe("last_owner");
  });

  test("come back from a suspension with one, but not with none", async () => {
    const [one, two] = [await first(3), await second(1)];
    expect(await suspends(one.id, two.id)).toBe("succeeded");
    await requireOwnerPasskeys(db.operator, 3);
    expect(await resumes(one.id, two.id)).toBe("succeeded");
    expect(await outcome(folk.login(keyOf(two)))).toBe("succeeded");

    expect(await suspends(one.id, two.id)).toBe("succeeded");
    expect(await directly(revokeAll(two.id))).toBe("done");
    expect(
      await directly(`UPDATE iam.principals SET state = 'active' WHERE id = '${two.id}'`),
    ).toContain("more passkeys");
  });

  test("a suspension is no way around the number for someone who never finished", async () => {
    const one = await first(3);
    await requireOwnerPasskeys(db.operator, 3);
    const two = await second(1);
    expect(two.finished).toBe("last_credential");
    const suspend = `UPDATE iam.principals SET state = 'suspended' WHERE id = '${two.id}'`;
    expect(await directly(suspend)).toContain("not set up");
    await recoverOwner(db.operator, SECOND.email, REASON);
    expect(await directly(suspend)).toContain("not set up");
    expect(await state(one.id)).toBe("active");
  });

  test("lowering it again is always possible", async () => {
    const [one, two] = [await first(1), await second(1)];
    await requireOwnerPasskeys(db.operator, 5);
    expect(await suspends(one.id, two.id)).toBe("last_owner");
    expect(await requireOwnerPasskeys(db.operator, 1)).toBe("done");
    expect(await suspends(one.id, two.id)).toBe("succeeded");
  });
});

describe("W2-5 the update from 0024", () => {
  /** Takes the migration back, does something, and makes it again. */
  const across = async (before: () => Promise<unknown>) => {
    const { sql, names } = await undoSince("0025_owner_passkeys.sql");
    await db.root.unsafe(sql);
    await before();
    const [{ name }] = await db.root`SELECT current_database() AS name`;
    const migrator = await connect("iam_migrate", name, 1);
    try {
      expect(await migrate(migrator, MIGRATIONS)).toEqual(names);
    } finally {
      await migrator.close();
    }
  };
  const everything = async () =>
    JSON.stringify([
      await db.root`SELECT * FROM iam.principals ORDER BY id`,
      await db.root`SELECT * FROM iam.credentials ORDER BY id`,
      await db.root`SELECT * FROM iam.owners ORDER BY principal_id`,
      await db.root`SELECT state, recovery_epoch, activated_at FROM iam.installation`,
    ]);

  test("leaves owners as they are, and one is enough from then on", async () => {
    const one = await first(2);
    const before = await everything();
    await across(async () => {
      expect(await everything()).toBe(before);
    });
    expect(await everything()).toBe(before);
    expect(await installation()).toMatchObject({ owner_passkeys: 1 });
    expect(await revokes(one, 0, 1)).toBe("succeeded");
    expect((await second(1)).finished).toBe("succeeded");
  });

  test("taken back, it asks for two again, and who has one goes on but is not ready", async () => {
    const [one, two] = [await first(1), await second(2)];
    await across(async () => {
      expect(await outcome(folk.login(keyOf(one)))).toBe("succeeded");
      const ready = async (id: string) =>
        (await db.runtime.sql`SELECT iam.other_owner_ready(${id}) AS ready`)[0].ready;
      expect([await ready(one.id), await ready(two.id)]).toEqual([true, false]);
      expect(
        await directly(`UPDATE iam.principals SET state = 'suspended' WHERE id = '${two.id}'`),
      ).toBe("last owner");
    });
  });

  test("what the service before it writes still works", async () => {
    const { principalId: id, secret } = await initialize(db.operator, FIRST);
    const { session } = await redeem(db.runtime, secret);
    for (let count = 0; count < 2; count++) await folk.enroll(session, new SoftAuthenticator());
    // It activates an owner itself, with the second passkey.
    await db.runtime.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(hashtext('iam-administration'))`;
      await tx`UPDATE iam.principals SET state = 'active', version = version + 1 WHERE id = ${id}`;
      await tx`UPDATE iam.installation SET state = 'active', activated_at = now()
        WHERE state = 'pending'`;
    });
    expect([await state(id), (await installation()).state]).toEqual(["active", "active"]);
  });
});
