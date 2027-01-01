import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { connectDatabase } from "../../apps/iam/src/database.ts";
import {
  distrustRestored,
  initialize,
  invite,
  recoverOwner,
  redeem,
  rotateBootstrap,
} from "../../apps/iam/src/enrollment.ts";
import { requireOwnerPasskeys } from "../../apps/iam/src/owner-passkeys.ts";
import { beginLogin, finishEnrollment, revokeCredential } from "../../apps/iam/src/passkeys.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { resolveSession, takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { SoftAuthenticator, LOGIN_SITE as site } from "./authenticator.ts";
import { freshDatabase, outcome, whileLocked } from "./database.ts";
import { anotherOwner } from "./owners.ts";
import { people } from "./people.ts";

const OWNER = { email: "owner@example.test", displayName: "Owner" };
const REASON = "Both keys lost, identity checked in person";
let db: Awaited<ReturnType<typeof freshDatabase>>;
let folk: ReturnType<typeof people>;
beforeEach(async () => {
  db = await freshDatabase();
  folk = people(db);
});
afterEach(() => db.close());

async function owner() {
  const { principalId, secret } = await initialize(db.operator, OWNER);
  const { session } = await redeem(db.runtime, secret);
  const keys = [new SoftAuthenticator(), new SoftAuthenticator()] as const;
  for (const key of keys) await folk.enroll(session, key);
  await finishEnrollment(db.runtime, session);
  return { id: principalId, keys };
}
async function invited(ownerId: string, username: string) {
  const { principalId, secret } = await invite(db.runtime, ownerId, {
    displayName: username,
    kind: "member",
    email: `${username}@example.test`,
  });
  return { id: principalId, session: (await redeem(db.runtime, secret)).session };
}
async function member(ownerId: string, username: string) {
  const { id, session } = await invited(ownerId, username);
  const key = new SoftAuthenticator();
  await folk.enroll(session, key);
  await finishEnrollment(db.runtime, session);
  return { id, key };
}
async function memberWithTwoKeys(ownerId: string, username: string) {
  const { id, key } = await member(ownerId, username);
  const spare = new SoftAuthenticator();
  await folk.enroll(await folk.stepUp(await folk.login(key), key, { purpose: "add_key" }), spare);
  return { id, keys: [key, spare] as const };
}
const credentialId = async (key: SoftAuthenticator) =>
  (await db.root`SELECT id FROM iam.credentials WHERE credential_id = ${key.id}`)[0].id as string;
const count = async (table: string, where: string) =>
  (await db.root.unsafe(`SELECT count(*)::int AS n FROM iam.${table} WHERE ${where}`))[0]
    .n as number;

const whileWaiting = <T>(lock: string, attempt: () => Promise<T>, change: () => Promise<unknown>) =>
  whileLocked(db.root, lock, attempt, change);
const ADMINISTRATION = "SELECT pg_advisory_xact_lock(hashtext('iam-administration'))";

describe("I05 the service cannot block owner recovery", () => {
  // Recovery adds one to these, so the largest value would make it fail.
  const COUNTERS = ["session_epoch", "version"].flatMap((column) =>
    ["2147483647", "-1", `${column} + 2`].map((v) => `UPDATE iam.principals SET ${column} = ${v}`),
  );
  const UNRECOVERABLE = [
    "UPDATE iam.principals SET state = 'removed'",
    "UPDATE iam.principals SET state = 'active'",
    "UPDATE iam.principals SET expires_at = '2020-01-01'",
    ...COUNTERS,
  ];
  const runtime = (statement: string) =>
    db.runtime.sql.unsafe(statement).then(
      () => "done",
      () => "refused",
    );

  test("a pending owner stays recoverable", async () => {
    await initialize(db.operator, OWNER);
    for (const statement of [
      ...UNRECOVERABLE,
      "UPDATE iam.installation SET state = 'active', activated_at = now()",
    ])
      expect(await runtime(statement), statement).toBe("refused");
    const { secret } = await rotateBootstrap(db.operator);
    expect(await outcome(redeem(db.runtime, secret))).toBe("succeeded");
  });

  test("a recovering owner stays recoverable", async () => {
    await owner();
    await recoverOwner(db.operator, "owner@example.test", REASON);
    for (const statement of UNRECOVERABLE)
      expect(await runtime(statement), statement).toBe("refused");
    // Suspension is reversible, so recovery must cope with it and with an old expiry.
    await db.force("UPDATE iam.principals SET state = 'suspended', expires_at = '2020-01-01'");
    const { secret } = await recoverOwner(db.operator, "owner@example.test", REASON);
    expect(await outcome(redeem(db.runtime, secret))).toBe("succeeded");
  });

  test("counters that were driven up to where integers end stop neither recovery nor a restore", async () => {
    await owner();
    const END = 2147483647;
    await db.force(`UPDATE iam.principals SET version = ${END}, session_epoch = ${END}`);
    const { secret } = await recoverOwner(db.operator, "owner@example.test", REASON);
    const { session } = await redeem(db.runtime, secret);
    const key = new SoftAuthenticator();
    await folk.enroll(session, key);
    await finishEnrollment(db.runtime, session);
    expect(await resolveSession(db.runtime, await folk.login(key))).not.toBeNull();
    expect(await outcome(distrustRestored(db.operator))).toBe("succeeded");
  });

  test("an active owner and a pristine installation stay recoverable", async () => {
    const person = `INSERT INTO iam.principals (id, email, display_name, kind, state, webauthn_handle, created_at)
      VALUES (gen_random_uuid(), 'squatter@example.test', 'x', 'member', 'pending', sha256('x'), now())`;
    expect(await runtime(person)).toBe("refused");
    await owner();
    for (const statement of COUNTERS) expect(await runtime(statement), statement).toBe("refused");
    expect(await outcome(recoverOwner(db.operator, "owner@example.test", REASON))).toBe(
      "succeeded",
    );
  });

  test("audit numbering belongs to the database", async () => {
    const { keys } = await owner();
    expect(
      await runtime(`INSERT INTO iam.audit_events OVERRIDING SYSTEM VALUE
        SELECT 1000 + g, now(), 'x', 'operator', NULL, NULL, 'success', NULL, gen_random_uuid(), '{}' FROM generate_series(1, 5) g`),
    ).toBe("refused");
    expect(await outcome(folk.login(keys[0]))).toBe("succeeded");
  });

  test("finished facts cannot be undone and owner invitations stay offline", async () => {
    const { id, keys } = await owner();
    const spare = await credentialId(keys[0]);
    await recoverOwner(db.operator, "owner@example.test", REASON);
    for (const statement of [
      "UPDATE iam.credentials SET revoked_at = NULL",
      "UPDATE iam.credentials SET revoked_at = '2040-01-01'",
      "UPDATE iam.sessions SET revoked_at = NULL",
      "UPDATE iam.invitations SET redeemed_at = NULL",
      "UPDATE iam.ceremonies SET claimed_at = NULL",
    ])
      expect(await runtime(statement), statement).toBe("refused");
    for (const purpose of ["enrollment", "bootstrap", "recovery"])
      expect(
        await runtime(`INSERT INTO iam.invitations (id, principal_id, purpose, digest, created_at, expires_at)
          VALUES (gen_random_uuid(), '${id}', '${purpose}', sha256('x'), now(), now() + interval '1 day')`),
        purpose,
      ).toBe("refused");
    expect(await count("credentials", `id = '${spare}' AND revoked_at IS NULL`)).toBe(0);
  });
});

describe("A02 concurrent changes", () => {
  test("two owners cannot both leave service", async () => {
    const { id } = await owner();
    const second = await anotherOwner(db, id);
    const results = await Promise.all([
      outcome(takeOutOfService(db.runtime, id, second.id, "suspended")),
      outcome(takeOutOfService(db.runtime, second.id, id, "suspended")),
    ]);
    expect(results.filter((r) => r === "succeeded")).toHaveLength(1);
    expect(await count("principals", "state = 'active'")).toBe(1);
  });

  test("a person cannot remove all their keys from two browsers at once", async () => {
    const { id } = await owner();
    for (let round = 0; round < 5; round++) {
      const { id: personId, keys } = await memberWithTwoKeys(id, `robin${round}`);
      const [a, b] = keys;
      const [idA, idB] = [await credentialId(a), await credentialId(b)];
      const fromA = await folk.stepUp(await folk.login(a), a, {
        purpose: "revoke_key",
        credentialId: idB,
      });
      const fromB = await folk.stepUp(await folk.login(b), b, {
        purpose: "revoke_key",
        credentialId: idA,
      });
      const results = await Promise.all([
        outcome(revokeCredential(db.runtime, fromA, idB)),
        outcome(revokeCredential(db.runtime, fromB, idA)),
      ]);
      expect(results.filter((r) => r === "succeeded")).toHaveLength(1);
      expect(
        await count("credentials", `principal_id = '${personId}' AND revoked_at IS NULL`),
      ).toBe(1);
    }
  });

  test("the database keeps the keys an owner needs even without the application lock", async () => {
    const { keys } = await owner();
    await requireOwnerPasskeys(db.operator, 2);
    const extra = new SoftAuthenticator();
    await folk.enroll(
      await folk.stepUp(await folk.login(keys[0]), keys[0], { purpose: "add_key" }),
      extra,
    );
    const ids = await Promise.all([...keys, extra].map(credentialId));
    await Promise.all(
      ids.map((key) =>
        db.runtime.sql
          .begin(async (tx) => {
            await tx`UPDATE iam.credentials SET revoked_at = now() WHERE id = ${key}`;
            await tx`SELECT pg_sleep(0.05)`;
          })
          .catch(() => undefined),
      ),
    );
    expect(await count("credentials", "revoked_at IS NULL")).toBe(2);
  });

  test("suspension never loses to concurrent verification", async () => {
    const { id } = await owner();
    for (let round = 0; round < 12; round++) {
      const robin = await member(id, `robin${round}`);
      const sessions = [
        await folk.login(robin.key),
        await folk.login(robin.key),
        await folk.login(robin.key),
      ];
      const others = sessions.map((session) =>
        folk.stepUp(session, robin.key, { purpose: "add_key" }).catch(() => undefined),
      );
      await Bun.sleep(round % 6);
      expect(await outcome(takeOutOfService(db.runtime, id, robin.id, "suspended"))).toBe(
        "succeeded",
      );
      await Promise.all(others);
      expect(await count("sessions", `principal_id = '${robin.id}' AND revoked_at IS NULL`)).toBe(
        0,
      );
    }
  });

  test("recovery waits for a sign-in in progress and then ends it", async () => {
    const { id, keys } = await owner();
    // Holding the key's row makes both sides queue in the order that used to deadlock.
    let recovery: Promise<string> | undefined;
    const session = await whileWaiting(
      `SELECT 1 FROM iam.credentials WHERE id = '${await credentialId(keys[0])}' FOR UPDATE`,
      () => folk.login(keys[0]),
      async () => {
        recovery = outcome(recoverOwner(db.operator, "owner@example.test", REASON));
        await Bun.sleep(100);
      },
    );
    expect(await recovery).toBe("succeeded");
    expect(await resolveSession(db.runtime, session)).toBeNull();
    // Each layer on its own, since any one of them already ends the session.
    expect(await count("sessions", "revoked_at IS NULL")).toBe(0);
    expect(await count("credentials", "revoked_at IS NULL")).toBe(0);
    expect(await count("principals", `id = '${id}' AND session_epoch = 1`)).toBe(1);
    expect(await count("principals", `id = '${id}' AND state = 'recovering'`)).toBe(1);
  });
});

describe("S01 facts are checked again after waiting", () => {
  const state = async (id: string) =>
    (await db.root`SELECT state FROM iam.principals WHERE id = ${id}`)[0].state;

  const changes: [string, (id: string) => Promise<unknown>][] = [
    [
      "ended while waiting",
      (id) =>
        db.operator.sql`UPDATE iam.sessions SET revoked_at = now() WHERE principal_id = ${id}`,
    ],
    ["that expires while waiting", async () => db.clock.advance(15 * MINUTE)],
  ];
  for (const [name, change] of changes)
    test(`an enrollment ${name} adds no key`, async () => {
      const { id, session } = await invited((await owner()).id, "robin");
      const result = await whileWaiting(
        ADMINISTRATION,
        () => outcome(folk.enroll(session, new SoftAuthenticator())),
        () => change(id),
      );
      expect([result, await state(id)]).toEqual(["invalid_session", "pending"]);
    });

  test("a session ended while waiting removes no key", async () => {
    const { id } = await owner();
    const [a, b] = (await memberWithTwoKeys(id, "robin")).keys;
    const target = await credentialId(b);
    const session = await folk.stepUp(await folk.login(a), a, {
      purpose: "revoke_key",
      credentialId: target,
    });
    const result = await whileWaiting(
      ADMINISTRATION,
      () => outcome(revokeCredential(db.runtime, session, target)),
      () => db.operator.sql`UPDATE iam.sessions SET revoked_at = now() WHERE revoked_at IS NULL`,
    );
    expect(result).toBe("invalid_session");
    expect(await outcome(folk.login(b))).toBe("succeeded");
  });
});

describe("refusals", () => {
  const denied = (type: string) =>
    count("audit_events", `event_type = '${type}' AND outcome = 'denied'`);

  test("are audited with their reason", async () => {
    const { id, keys } = await owner();
    await outcome(redeem(db.runtime, "wrong"));
    expect(await denied("invitation.redeemed")).toBe(1);
    await outcome(takeOutOfService(db.runtime, id, id, "removed"));
    expect(await denied("principal.removed")).toBe(1);
    await outcome(
      revokeCredential(db.runtime, await folk.login(keys[0]), await credentialId(keys[1])),
    );
    expect(await denied("credential.revoked")).toBe(1);
    await outcome(folk.enroll((await invited(id, "robin")).session, keys[0]));
    expect(await denied("credential.added")).toBe(1);
    const [row] = await db.root`SELECT actor_id, reason_code FROM iam.audit_events
      WHERE event_type = 'principal.removed'`;
    expect(row).toEqual({ actor_id: id, reason_code: "last_owner" });
  });

  test("by strangers cannot fill the audit log", async () => {
    await owner();
    for (let i = 0; i < 40; i++)
      await Promise.all(Array.from({ length: 5 }, () => outcome(redeem(db.runtime, "wrong"))));
    expect(await denied("invitation.redeemed")).toBeLessThanOrEqual(120);
    db.clock.advance(MINUTE);
    const before = await denied("invitation.redeemed");
    await outcome(redeem(db.runtime, "wrong"));
    expect(await denied("invitation.redeemed")).toBe(before + 1);
  });

  test("abandoned sign-in attempts are cleaned up", async () => {
    for (let i = 0; i < 30; i++) await beginLogin(db.runtime, site);
    db.clock.advance(60 * MINUTE);
    for (let i = 0; i < 5; i++) await beginLogin(db.runtime, site);
    expect(await count("ceremonies", "true")).toBe(5);
  });
});

test("the service does not wait forever behind something that is stuck", async () => {
  const [{ name }] = await db.root`SELECT current_database() AS name`;
  const sql = await connectDatabase({
    host: "postgres",
    port: 5432,
    name,
    user: "iam_runtime",
    passwordFile: "/run/secrets/sso/iam-runtime",
    tls: { mode: "local-plaintext" },
  });
  try {
    expect((await sql`SHOW lock_timeout`)[0].lock_timeout).toBe("5s");
  } finally {
    await sql.close();
  }
});
