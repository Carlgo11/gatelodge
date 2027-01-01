import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  cancelInvitation,
  initialize,
  invite,
  redeem,
  reissueInvitation,
  rotateBootstrap,
} from "../../apps/iam/src/enrollment.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { freshDatabase, outcome } from "./database.ts";

const OWNER = { email: "owner@example.test", displayName: "Owner" };
let db: Awaited<ReturnType<typeof freshDatabase>>;
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(() => db.close());
const count = async (table: string, where = "true") => {
  const [row] = await db.root.unsafe(`SELECT count(*)::int AS n FROM iam.${table} WHERE ${where}`);
  return row.n as number;
};

/** An owner who is already active, for tests that start after bootstrap. */
async function activeOwner(): Promise<string> {
  const { principalId } = await initialize(db.operator, OWNER);
  await db.force(`UPDATE iam.principals SET state = 'active' WHERE id = '${principalId}';
    UPDATE iam.installation SET state = 'active', activated_at = now()`);
  return principalId;
}

describe("I01 bootstrap", () => {
  test("concurrent initialization creates one pending owner", async () => {
    const attempts = Array.from({ length: 8 }, () => outcome(initialize(db.operator, OWNER)));
    const results = (await Promise.all(attempts)).sort();
    expect(results).toEqual([...Array(7).fill("already_initialized"), "succeeded"]);
    expect(await count("principals", "state = 'pending'")).toBe(1);
    expect([await count("owners"), await count("invitations")]).toEqual([1, 1]);
    expect(await count("installation", "state = 'pending'")).toBe(1);
    expect(
      await count(
        "audit_events",
        "event_type = 'installation.initialized' AND outcome = 'success'",
      ),
    ).toBe(1);
  });

  test("cannot run again, even after every principal is gone from service", async () => {
    await initialize(db.operator, OWNER);
    await db.force("UPDATE iam.principals SET state = 'removed'");
    expect(await outcome(initialize(db.operator, { ...OWNER, email: "second@example.test" }))).toBe(
      "already_initialized",
    );
  });

  test("the running service cannot initialize or assign an owner", async () => {
    await expect(initialize(db.runtime, OWNER)).rejects.toThrow("permission denied");
    const id = await activeOwner();
    await expect(
      db.runtime.sql`INSERT INTO iam.owners VALUES (${id}, now())`.execute(),
    ).rejects.toThrow("permission denied");
    await expect(db.runtime.sql`DELETE FROM iam.installation`.execute()).rejects.toThrow(
      "permission denied",
    );
  });

  test("rotation replaces an unfinished bootstrap only", async () => {
    const first = await initialize(db.operator, OWNER);
    const used = await redeem(db.runtime, first.secret);
    expect(used.session).toHaveLength(43);
    const second = await rotateBootstrap(db.operator);
    expect(second.principalId).toBe(first.principalId);
    expect(await count("sessions", "revoked_at IS NULL")).toBe(0);
    expect(await outcome(redeem(db.runtime, first.secret))).toBe("invalid_invitation");
    expect(await outcome(redeem(db.runtime, second.secret))).toBe("succeeded");

    await db.force("UPDATE iam.installation SET state = 'active', activated_at = now()");
    expect(await outcome(rotateBootstrap(db.operator))).toBe("not_pending");
  });

  test("the secret is never stored", async () => {
    const { secret } = await initialize(db.operator, OWNER);
    expect(secret).toHaveLength(43);
    const rows = await db.root`SELECT i::text AS a FROM iam.invitations i
      UNION ALL SELECT e::text FROM iam.audit_events e`;
    const text = JSON.stringify(rows);
    expect(text).not.toContain(secret);
    expect(text).not.toContain(Buffer.from(secret).toString("hex"));
  });
});

describe("I02 invitations", () => {
  const robin = {
    displayName: "Robin",
    kind: "member",
    email: "robin@example.test",
  } as const;

  test("two parallel redemptions give exactly one restricted session", async () => {
    const { secret } = await invite(db.runtime, await activeOwner(), robin);
    const attempts = Array.from({ length: 6 }, () => outcome(redeem(db.runtime, secret)));
    const results = (await Promise.all(attempts)).sort();
    expect(results).toEqual([...Array(5).fill("invalid_invitation"), "succeeded"]);
    expect(await count("sessions")).toBe(1);
    expect(await count("sessions", "kind = 'enrollment'")).toBe(1);
  });

  test("reused, canceled, replaced and unknown invitations fail", async () => {
    const owner = await activeOwner();
    const used = await invite(db.runtime, owner, robin);
    await redeem(db.runtime, used.secret);
    expect(await outcome(redeem(db.runtime, used.secret))).toBe("invalid_invitation");

    const next = await reissueInvitation(db.runtime, owner, used.principalId);
    expect(await count("sessions", "revoked_at IS NULL")).toBe(0);
    const replacement = await reissueInvitation(db.runtime, owner, used.principalId);
    expect(await outcome(redeem(db.runtime, next.secret))).toBe("invalid_invitation");
    await cancelInvitation(db.runtime, owner, used.principalId);
    expect(await outcome(redeem(db.runtime, replacement.secret))).toBe("invalid_invitation");
    for (const secret of ["", "x", "A".repeat(43)])
      expect(await outcome(redeem(db.runtime, secret))).toBe("invalid_invitation");
  });

  test("expires exactly after 15 minutes", async () => {
    const owner = await activeOwner();
    const a = await invite(db.runtime, owner, robin);
    const b = await invite(db.runtime, owner, {
      ...robin,
      email: "sam@example.test",
    });
    db.clock.advance(15 * MINUTE - 1);
    expect(await outcome(redeem(db.runtime, a.secret))).toBe("succeeded");
    db.clock.advance(1);
    expect(await outcome(redeem(db.runtime, b.secret))).toBe("invalid_invitation");
  });

  test("a guest needs an active sponsor and a finite expiry", async () => {
    const owner = await activeOwner();
    const guest = {
      displayName: "Guest",
      kind: "sponsored_guest",
      email: "guest@example.test",
    } as const;
    const expiresAt = new Date(db.clock.now().getTime() + 60 * MINUTE);
    const sponsor = (await invite(db.runtime, owner, robin)).principalId;
    for (const bad of [
      guest,
      { ...guest, sponsorId: owner },
      { ...guest, expiresAt },
      { ...guest, sponsorId: owner, expiresAt: db.clock.now() },
      { ...guest, sponsorId: sponsor, expiresAt },
      { ...robin, email: "x@example.test", sponsorId: owner },
    ])
      expect(await outcome(invite(db.runtime, owner, bad))).toBe("invalid_input");

    const invited = await invite(db.runtime, owner, { ...guest, sponsorId: owner, expiresAt });
    await db.root.unsafe(`ALTER TABLE iam.principals DISABLE TRIGGER guard_owner;
      UPDATE iam.principals SET state = 'suspended' WHERE email = 'owner@example.test'`);
    expect(await outcome(redeem(db.runtime, invited.secret))).toBe("invalid_invitation");
  });

  test("only an active owner can invite, and addresses are unique", async () => {
    const owner = await activeOwner();
    const { principalId } = await invite(db.runtime, owner, robin);
    const sam = { ...robin, email: "sam@example.test" };
    expect(await outcome(invite(db.runtime, principalId, sam))).toBe("not_authorized");
    expect(await outcome(invite(db.runtime, crypto.randomUUID(), sam))).toBe("not_authorized");
    expect(
      await outcome(invite(db.runtime, owner, { ...robin, email: "ROBIN@example.test" })),
    ).toBe("invalid_input");
    expect(await count("principals")).toBe(2);
  });
});
