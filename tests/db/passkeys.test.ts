import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  initialize,
  invite,
  type NewPerson,
  recoverOwner,
  redeem,
} from "../../apps/iam/src/enrollment.ts";
import { requireOwnerPasskeys } from "../../apps/iam/src/owner-passkeys.ts";
import {
  beginLogin,
  beginRegistration,
  beginStepUp,
  finishEnrollment,
  finishLogin,
  finishRegistration,
  revokeCredential,
} from "../../apps/iam/src/passkeys.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import {
  endSession,
  resolveSession,
  takeOutOfService,
  touchSession,
} from "../../apps/iam/src/sessions.ts";
import { type Faults, SoftAuthenticator, LOGIN_SITE as site } from "./authenticator.ts";
import { freshDatabase, outcome } from "./database.ts";
import { people } from "./people.ts";

const OWNER = { email: "owner@example.test", displayName: "Owner" };
let db: Awaited<ReturnType<typeof freshDatabase>>;
let folk: ReturnType<typeof people>;
beforeEach(async () => {
  db = await freshDatabase();
  folk = people(db);
});
afterEach(() => db.close());

/** A sign-in with everything it answers. `folk.login` gives only the session. */
async function login(key: SoftAuthenticator) {
  const { binding, ceremony, options } = await beginLogin(db.runtime, site);
  const response = key.authenticate(options);
  return finishLogin(db.runtime, site, binding, { ceremony, response });
}
async function pendingOwner() {
  const { principalId, secret } = await initialize(db.operator, OWNER);
  return { id: principalId, session: (await redeem(db.runtime, secret)).session };
}
async function owner() {
  const { id, session } = await pendingOwner();
  const keys = [new SoftAuthenticator(), new SoftAuthenticator()] as const;
  for (const key of keys) await folk.enroll(session, key);
  await finishEnrollment(db.runtime, session);
  return { id, keys, enrollment: session };
}
const newcomer = (username: string): NewPerson => ({
  displayName: username,
  kind: "member",
  email: `${username}@example.test`,
});
async function invited(ownerId: string, username: string, extra: Partial<NewPerson> = {}) {
  const person = { ...newcomer(username), ...extra };
  const { principalId, secret } = await invite(db.runtime, ownerId, person);
  return { id: principalId, session: (await redeem(db.runtime, secret)).session };
}
async function member(
  ownerId: string,
  username: string,
  key = new SoftAuthenticator(),
  extra: Partial<NewPerson> = {},
) {
  const { id, session } = await invited(ownerId, username, extra);
  await folk.enroll(session, key);
  await finishEnrollment(db.runtime, session);
  return { id, key };
}
const state = async (id: string) =>
  (await db.root`SELECT state FROM iam.principals WHERE id = ${id}`)[0].state;
const credentialId = async (key: SoftAuthenticator) =>
  (await db.root`SELECT id FROM iam.credentials WHERE credential_id = ${key.id}`)[0]?.id as string;
const alive = async (session: string) => (await resolveSession(db.runtime, session)) !== null;

describe("I01 owner activation", () => {
  test("needs as many distinct keys as the installation says, and Finish", async () => {
    const { id, session } = await pendingOwner();
    await requireOwnerPasskeys(db.operator, 2);
    const [first, second] = [new SoftAuthenticator(), new SoftAuthenticator()];
    expect(await folk.enroll(session, first)).toEqual({ remaining: 1 });
    expect(await outcome(folk.login(first))).toBe("invalid_credential");
    expect(await outcome(folk.enroll(session, first))).toBe("invalid_credential");
    expect(await state(id)).toBe("pending");
    expect(await folk.enroll(session, second)).toEqual({ remaining: 0 });
    expect(await state(id)).toBe("pending");
    await finishEnrollment(db.runtime, session);
    expect(await state(id)).toBe("active");
    const [row] = await db.root`SELECT state FROM iam.installation`;
    expect(row.state).toBe("active");
    expect(await alive(session)).toBe(false);
    expect(await outcome(folk.login(second))).toBe("succeeded");
  });

  test("the last owner cannot leave service", async () => {
    const { id, keys } = await owner();
    await requireOwnerPasskeys(db.operator, 2);
    for (const next of ["suspended", "removed"] as const)
      expect(await outcome(takeOutOfService(db.runtime, id, id, next))).toBe("last_owner");
    // The database refuses too, whatever the application does.
    const change = (sql: typeof db.root, what: string) =>
      sql.unsafe(`UPDATE iam.principals SET ${what} WHERE id = '${id}'`).execute();
    for (const what of ["state = 'suspended'", "state = 'removed'"])
      await expect(change(db.runtime.sql, what), what).rejects.toThrow("last owner");
    await expect(change(db.root, "expires_at = now()")).rejects.toThrow("last owner");
    // The service cannot rename an owner either, which recovery finds by address.
    for (const [what, why] of [
      ["expires_at = now()", "last owner"],
      ["email = 'x@example.test'", "address of an owner"],
      ["kind = 'sponsored_guest'", "permission denied"],
    ] as const)
      await expect(change(db.runtime.sql, what), what).rejects.toThrow(why);
    await expect(
      db.runtime
        .sql`UPDATE iam.credentials SET revoked_at = now() WHERE credential_id = ${keys[0].id}`.execute(),
    ).rejects.toThrow("last owner");
    let session = await folk.login(keys[0]);
    const target = await credentialId(keys[1]);
    session = await folk.stepUp(session, keys[0], { purpose: "revoke_key", credentialId: target });
    expect(await outcome(revokeCredential(db.runtime, session, target))).toBe("last_owner");
    expect(await state(id)).toBe("active");
  });
});

describe("I02 abandoned enrollment", () => {
  test("gives no way to sign in, and the enrollment session ends", async () => {
    const { id, session } = await invited((await owner()).id, "robin");
    expect((await resolveSession(db.runtime, session))?.kind).toBe("enrollment");
    expect(await outcome(beginStepUp(db.runtime, site, session, { purpose: "add_key" }))).toBe(
      "invalid_session",
    );
    db.clock.advance(15 * MINUTE);
    expect(await alive(session)).toBe(false);
    expect(await outcome(folk.enroll(session, new SoftAuthenticator()))).toBe("invalid_session");
    expect(await state(id)).toBe("pending");
  });
});

describe("I03 ceremonies", () => {
  const faults: [string, Faults][] = [
    ["challenge", { challenge: Buffer.alloc(32).toString("base64url") }],
    ["origin", { origin: "https://demo.example.test" }],
    ["RP ID", { rpId: "example.test" }],
    ["user verification", { userVerified: false }],
  ];
  test.each([...faults, ["type", { type: "webauthn.get" }] as [string, Faults]])(
    "registration with a wrong %s fails and spends the challenge",
    async (_name, fault) => {
      const { id, session } = await pendingOwner();
      const key = new SoftAuthenticator();
      const { ceremony, options } = await beginRegistration(db.runtime, site, session);
      const finish = (broken: Faults) => {
        const response = key.register(options, broken);
        return outcome(
          finishRegistration(db.runtime, site, session, { ceremony, label: "k", response }),
        );
      };
      expect(await finish(fault)).toBe("invalid_credential");
      expect(await finish({})).toBe("invalid_ceremony");
      expect(await credentialId(key)).toBeUndefined();
      expect(await state(id)).toBe("pending");
    },
  );

  test.each([
    ...faults,
    ["type", { type: "webauthn.create" }],
    ["signature", { signature: "corrupt" }],
    ["user handle", { userHandle: Buffer.alloc(32, 7) }],
    ["missing user handle", { userHandle: null }],
  ] as [string, Faults][])(
    "signing in with a wrong %s fails and spends the challenge",
    async (_n, fault) => {
      const { keys } = await owner();
      const { binding, ceremony, options } = await beginLogin(db.runtime, site);
      const finish = (broken: Faults) => {
        const response = keys[0].authenticate(options, broken);
        return outcome(finishLogin(db.runtime, site, binding, { ceremony, response }));
      };
      expect(await finish(fault)).toBe("invalid_credential");
      expect(await finish({})).toBe("invalid_ceremony");
      const [denied] = await db.root`SELECT count(*)::int AS n FROM iam.audit_events
      WHERE event_type = 'authentication.failed' AND outcome = 'denied'`;
      expect(denied.n).toBeGreaterThan(0);
    },
  );

  test("a challenge works once, for two minutes, in its own browser", async () => {
    const { keys } = await owner();
    const start = () => beginLogin(db.runtime, site);
    const finish = (begun: Awaited<ReturnType<typeof start>>, binding = begun.binding) => {
      const response = keys[0].authenticate(begun.options);
      return outcome(
        finishLogin(db.runtime, site, binding, { ceremony: begun.ceremony, response }),
      );
    };
    const raced = await start();
    const results = await Promise.all(Array.from({ length: 6 }, () => finish(raced)));
    expect(results.sort()).toEqual([...Array(5).fill("invalid_ceremony"), "succeeded"]);

    const [a, b] = [await start(), await start()];
    expect(await finish(a, b.binding)).toBe("invalid_ceremony");
    expect(await finish(a)).toBe("succeeded");
    db.clock.advance(2 * MINUTE);
    expect(await finish(b)).toBe("invalid_ceremony");
  });

  test("a registration ceremony cannot be answered from another session or as a login", async () => {
    const { id, keys } = await owner();
    const robin = (await invited(id, "robin")).session;
    const sam = (await invited(id, "sam")).session;
    const begun = await beginRegistration(db.runtime, site, robin);
    const response = new SoftAuthenticator().register(begun.options);
    const answer = { ceremony: begun.ceremony, label: "k", response };
    expect(await outcome(finishRegistration(db.runtime, site, sam, answer))).toBe(
      "invalid_ceremony",
    );
    const assertion = { ceremony: begun.ceremony, response: keys[0].authenticate(begun.options) };
    expect(await outcome(finishLogin(db.runtime, site, robin, assertion))).toBe("invalid_ceremony");
  });

  test("a used credential cannot register to a second account, even after revocation", async () => {
    const { id } = await owner();
    const robin = await member(id, "robin");
    expect(await outcome(member(id, "sam", robin.key))).toBe("invalid_credential");
    await takeOutOfService(db.runtime, id, robin.id, "removed");
    expect(await outcome(member(id, "kim", robin.key))).toBe("invalid_credential");
  });
});

describe("I04 credentials", () => {
  test("zero counters stay valid and a counting key cannot go backwards", async () => {
    const { id, keys } = await owner();
    for (let i = 0; i < 3; i++) expect(await outcome(folk.login(keys[0]))).toBe("succeeded");
    const { key } = await member(id, "robin", new SoftAuthenticator(5));
    expect(await outcome(folk.login(key))).toBe("succeeded");
    key.counter = 3;
    expect(await outcome(folk.login(key))).toBe("invalid_credential");
    key.counter = 5;
    expect(await outcome(folk.login(key))).toBe("invalid_credential");
    expect(await outcome(folk.login(key))).toBe("succeeded");
  });

  test("two assertions with the same counter have one winner", async () => {
    const { id } = await owner();
    const { key } = await member(id, "robin", new SoftAuthenticator(5));
    const attempts = Array.from({ length: 5 }, async () => {
      const { binding, ceremony, options } = await beginLogin(db.runtime, site);
      key.counter = 5;
      const response = key.authenticate(options);
      return outcome(finishLogin(db.runtime, site, binding, { ceremony, response }));
    });
    const results = (await Promise.all(attempts)).sort();
    expect(results).toEqual([...Array(4).fill("invalid_credential"), "succeeded"]);
  });

  test("adding a key needs a fresh, unused proof from this session", async () => {
    const { id } = await owner();
    const { key } = await member(id, "robin");
    const session = await folk.login(key);
    const extra = new SoftAuthenticator();
    expect(await outcome(folk.enroll(session, extra))).toBe("proof_required");

    const proven = await folk.stepUp(session, key, { purpose: "add_key" });
    expect(await alive(session)).toBe(false);
    const other = await folk.login(key);
    expect(await outcome(folk.enroll(other, extra))).toBe("proof_required");
    expect(await outcome(folk.enroll(proven, extra))).toBe("succeeded");
    expect(await outcome(folk.enroll(proven, new SoftAuthenticator()))).toBe("proof_required");
    expect(await outcome(folk.login(extra))).toBe("succeeded");

    const late = await folk.stepUp(proven, key, { purpose: "add_key" });
    db.clock.advance(5 * MINUTE);
    expect(await outcome(folk.enroll(late, new SoftAuthenticator()))).toBe("proof_required");
  });

  test("one proof adds one key, even in parallel", async () => {
    const { id } = await owner();
    const { key } = await member(id, "robin");
    const proven = await folk.stepUp(await folk.login(key), key, { purpose: "add_key" });
    const begun = await Promise.all(
      Array.from({ length: 4 }, () => beginRegistration(db.runtime, site, proven)),
    );
    const results = await Promise.all(
      begun.map(({ ceremony, options }) => {
        const response = new SoftAuthenticator().register(options);
        const answer = { ceremony, label: "k", response };
        return outcome(finishRegistration(db.runtime, site, proven, answer));
      }),
    );
    expect(results.sort()).toEqual([...Array(3).fill("proof_required"), "succeeded"]);
  });

  test("a step-up accepts only the signed-in person's key", async () => {
    const { id, keys } = await owner();
    const robin = await member(id, "robin");
    const session = await folk.login(robin.key);
    expect(await outcome(folk.stepUp(session, keys[0], { purpose: "add_key" }))).toBe(
      "invalid_credential",
    );
  });

  test("a revoked key stops working and ends its sessions", async () => {
    const { id } = await owner();
    const robin = await member(id, "robin");
    let session = await folk.login(robin.key);
    const spare = new SoftAuthenticator();
    session = await folk.stepUp(session, robin.key, { purpose: "add_key" });
    await folk.enroll(session, spare);
    const spareSession = await folk.login(spare);
    const target = await credentialId(robin.key);
    const spareId = await credentialId(spare);

    expect(await outcome(revokeCredential(db.runtime, spareSession, target))).toBe(
      "proof_required",
    );
    let proven = await folk.stepUp(spareSession, spare, {
      purpose: "revoke_key",
      credentialId: target,
    });
    expect(await outcome(revokeCredential(db.runtime, proven, spareId))).toBe("proof_required");
    expect(await outcome(revokeCredential(db.runtime, proven, target))).toBe("succeeded");
    expect([await alive(session), await alive(proven)]).toEqual([false, true]);
    expect(await outcome(folk.login(robin.key))).toBe("invalid_credential");

    proven = await folk.stepUp(proven, spare, { purpose: "revoke_key", credentialId: spareId });
    expect(await outcome(revokeCredential(db.runtime, proven, spareId))).toBe("last_credential");
  });

  test("another person's key cannot be named as a target", async () => {
    const { id, keys } = await owner();
    const robin = await member(id, "robin");
    const session = await folk.login(robin.key);
    const target = { purpose: "revoke_key", credentialId: await credentialId(keys[0]) } as const;
    expect(await outcome(beginStepUp(db.runtime, site, session, target))).toBe("not_found");
  });

  test("a stale session epoch fails", async () => {
    const { id, keys } = await owner();
    const session = await folk.login(keys[0]);
    expect(await alive(session)).toBe(true);
    await db.root`UPDATE iam.principals SET session_epoch = session_epoch + 1 WHERE id = ${id}`;
    expect(await alive(session)).toBe(false);
  });
});

describe("I05 owner recovery", () => {
  test("keeps the identity and ends everything issued before", async () => {
    const { id, keys } = await owner();
    let session = await folk.login(keys[0]);
    session = await folk.stepUp(session, keys[0], { purpose: "add_key" });
    const reason = "Both keys lost, identity checked in person";
    expect(await outcome(recoverOwner(db.operator, "owner@example.test", "short"))).toBe(
      "invalid_input",
    );
    expect(await outcome(recoverOwner(db.operator, "nobody@example.test", reason))).toBe(
      "not_found",
    );
    await expect(recoverOwner(db.runtime, "owner@example.test", reason)).rejects.toThrow(
      /permission denied|an owner needs a passkey/,
    );

    const first = await recoverOwner(db.operator, "owner@example.test", reason);
    const second = await recoverOwner(db.operator, "owner@example.test", reason);
    expect(second.principalId).toBe(id);
    expect(await alive(session)).toBe(false);
    expect(await outcome(folk.enroll(session, new SoftAuthenticator()))).toBe("invalid_session");
    expect(await outcome(folk.login(keys[1]))).toBe("invalid_credential");
    expect(await outcome(redeem(db.runtime, first.secret))).toBe("invalid_invitation");
    expect(await outcome(invite(db.runtime, id, newcomer("robin")))).toBe("not_authorized");

    const enrollment = (await redeem(db.runtime, second.secret)).session;
    expect(await outcome(folk.enroll(enrollment, keys[0]))).toBe("invalid_credential");
    const fresh = new SoftAuthenticator();
    expect(await folk.enroll(enrollment, fresh)).toEqual({ remaining: 0 });
    expect(await outcome(folk.login(fresh))).toBe("invalid_credential");
    await finishEnrollment(db.runtime, enrollment);
    expect(await outcome(folk.login(fresh))).toBe("succeeded");
    const [event] = await db.root`SELECT details FROM iam.audit_events
      WHERE event_type = 'owner.recovery_started' AND outcome = 'success' ORDER BY sequence LIMIT 1`;
    expect(event.details).toEqual({ reason });
  });
});

describe("S01 sessions", () => {
  test("expire exactly at the idle limit, which deliberate use extends", async () => {
    const session = await folk.login((await owner()).keys[0]);
    db.clock.advance(30 * MINUTE - 1);
    expect(await alive(session)).toBe(true);
    await touchSession(db.runtime, site.sessions, session);
    db.clock.advance(30 * MINUTE - 1);
    expect(await alive(session)).toBe(true);
    // Looking did not extend it.
    db.clock.advance(1);
    expect(await alive(session)).toBe(false);
    await touchSession(db.runtime, site.sessions, session);
    expect(await alive(session)).toBe(false);
  });

  test("expire exactly at the absolute limit, whatever the use", async () => {
    const { session, expiresAt } = await login((await owner()).keys[0]);
    const start = db.clock.now().getTime();
    expect(expiresAt.getTime() - start).toBe(480 * MINUTE);
    for (let i = 0; i < 23; i++) {
      db.clock.advance(20 * MINUTE);
      await touchSession(db.runtime, site.sessions, session);
      expect(await alive(session)).toBe(true);
    }
    db.clock.advance(20 * MINUTE - 1);
    expect(await alive(session)).toBe(true);
    db.clock.advance(1);
    expect(await alive(session)).toBe(false);
  });

  test("end with the account, and a guest's with the sponsor", async () => {
    const { id } = await owner();
    const sponsor = await member(id, "sponsor");
    const expiresAt = new Date(db.clock.now().getTime() + 20 * MINUTE);
    const extra = { kind: "sponsored_guest" as const, sponsorId: sponsor.id, expiresAt };
    const guest = await member(id, "guest", new SoftAuthenticator(), extra);
    const signedIn = await login(guest.key);
    expect(signedIn.expiresAt).toEqual(expiresAt);
    await db.root`UPDATE iam.principals SET state = 'suspended' WHERE id = ${sponsor.id}`;
    expect(await alive(signedIn.session)).toBe(false);
    expect(await outcome(folk.login(guest.key))).toBe("invalid_credential");
    await db.root`UPDATE iam.principals SET state = 'active' WHERE id = ${sponsor.id}`;
    expect(await alive(signedIn.session)).toBe(true);
    db.clock.advance(20 * MINUTE);
    expect(await alive(signedIn.session)).toBe(false);
    expect(await outcome(folk.login(guest.key))).toBe("invalid_credential");
  });

  test("identifiers rotate, and use does not refresh the authentication time", async () => {
    const { keys } = await owner();
    const first = await folk.login(keys[0]);
    const second = await folk.login(keys[0]);
    expect(first).not.toBe(second);
    const before = (await resolveSession(db.runtime, first))?.authenticatedAt;
    db.clock.advance(10 * MINUTE);
    expect((await resolveSession(db.runtime, first))?.authenticatedAt).toEqual(before as Date);
    const rotated = await folk.stepUp(first, keys[0], { purpose: "add_key" });
    expect([await alive(first), await alive(rotated), await alive(second)]).toEqual([
      false,
      true,
      true,
    ]);
  });

  test("signing in replaces the browser's old session, and signing out ends it", async () => {
    const { keys } = await owner();
    const old = await folk.login(keys[0]);
    const next = await folk.login(keys[0], old);
    expect([await alive(old), await alive(next)]).toEqual([false, true]);
    await endSession(db.runtime, next);
    expect(await alive(next)).toBe(false);
  });

  test("a replaced session is audited and queued for remote cleanup", async () => {
    const { id, keys } = await owner();
    const session = await folk.login(keys[0]);
    const { key } = await member(id, "robin");
    await folk.login(key, session);
    const [row] = await db.root`SELECT
      (SELECT count(*)::int FROM iam.outbox WHERE event_type = 'session.ended' AND due_at = created_at) AS queued,
      (SELECT count(*)::int FROM iam.audit_events WHERE event_type = 'session.ended') AS audited`;
    expect(row).toEqual({ queued: 1, audited: 1 });
  });

  test("a person can end only their own sessions", async () => {
    const { id, keys } = await owner();
    const robin = await member(id, "robin");
    const mine = await folk.login(robin.key);
    const other = await folk.login(robin.key);
    const owners = await folk.login(keys[0]);
    const idOf = async (s: string) => (await resolveSession(db.runtime, s))?.id ?? "";
    expect(await outcome(endSession(db.runtime, mine, await idOf(owners)))).toBe("not_found");
    await endSession(db.runtime, mine, await idOf(other));
    expect([await alive(mine), await alive(other), await alive(owners)]).toEqual([
      true,
      false,
      true,
    ]);
  });

  test("suspension blocks at once and removal is final", async () => {
    const { id } = await owner();
    const robin = await member(id, "robin");
    const session = await folk.login(robin.key);
    expect(await outcome(takeOutOfService(db.runtime, robin.id, id, "suspended"))).toBe(
      "not_authorized",
    );
    await takeOutOfService(db.runtime, id, robin.id, "suspended");
    expect(await alive(session)).toBe(false);
    expect(await outcome(folk.login(robin.key))).toBe("invalid_credential");
    await takeOutOfService(db.runtime, id, robin.id, "removed");
    await expect(
      db.runtime.sql`UPDATE iam.principals SET state = 'active' WHERE id = ${robin.id}`.execute(),
    ).rejects.toThrow("removed is terminal");
    // The name is free again, but it belongs to a new identity.
    expect((await member(id, "robin")).id).not.toBe(robin.id);
  });
});

describe("A02 and A04 storage", () => {
  test("a failed audit write undoes the change", async () => {
    const { id } = await owner();
    await db.root.unsafe("REVOKE INSERT ON iam.audit_events FROM iam_runtime");
    await expect(invite(db.runtime, id, newcomer("robin"))).rejects.toThrow("permission denied");
    const [row] = await db.root`SELECT count(*)::int AS n FROM iam.principals`;
    expect(row.n).toBe(1);
  });

  test("the service cannot rewrite its audit history", async () => {
    await owner();
    for (const statement of [
      "UPDATE iam.audit_events SET outcome = 'denied'",
      "DELETE FROM iam.audit_events",
      "TRUNCATE iam.audit_events",
    ])
      await expect(db.runtime.sql.unsafe(statement).execute(), statement).rejects.toThrow(
        "permission denied",
      );
  });

  test("no session secret or challenge is stored", async () => {
    const { keys, enrollment } = await owner();
    const { binding, ceremony, options } = await beginLogin(db.runtime, site);
    const response = keys[0].authenticate(options);
    const { session } = await finishLogin(db.runtime, site, binding, { ceremony, response });
    let dump = "";
    for (const table of [
      "sessions",
      "ceremonies",
      "invitations",
      "audit_events",
      "authentication_events",
    ])
      dump += JSON.stringify(await db.root.unsafe(`SELECT t::text FROM iam.${table} t`));
    expect(dump.length).toBeGreaterThan(1000);
    for (const secret of [enrollment, binding, session, options.challenge])
      for (const form of [
        secret,
        Buffer.from(secret).toString("hex"),
        Buffer.from(secret, "base64url").toString("hex"),
      ])
        expect(dump).not.toContain(form);
  });
});
