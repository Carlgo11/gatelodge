import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { check } from "../../apps/iam/src/access.ts";
import {
  cancelInvitation,
  initialize,
  invite,
  redeem,
  reissueInvitation,
  resetPerson,
} from "../../apps/iam/src/enrollment.ts";
import { showMyApps } from "../../apps/iam/src/myself.ts";
import {
  finishEnrollment,
  renameCredential,
  revokeCredential,
} from "../../apps/iam/src/passkeys.ts";
import {
  beginPasswordSetup,
  finishPasswordSetup,
  requireMatchingKey,
  signInWithPassword,
  Vault,
} from "../../apps/iam/src/passwords.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { listSessions, resolveSession, takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { SoftAuthenticator, LOGIN_SITE as site } from "./authenticator.ts";
import { freshDatabase, outcome, whileLocked } from "./database.ts";
import { AuthenticatorApp, PASSWORD, people, vault } from "./people.ts";
import { world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let owner: string;
let folk: ReturnType<typeof people>;
beforeEach(async () => {
  db = await freshDatabase();
  folk = people(db);
});
afterEach(() => db.close());

const invited = async (username: string) => {
  const issued = await invite(db.runtime, owner, {
    displayName: username,
    kind: "member",
    email: `${username}@example.test`,
  });
  return { id: issued.principalId, ...(await redeem(db.runtime, issued.secret)) };
};
type Person = { email: string; app: AuthenticatorApp };
const typed = ({ email, app }: Person) => ({
  email,
  password: PASSWORD,
  code: app.code(db.clock.now()),
});
const enter = (who: Person, change: object = {}, previous?: string) =>
  signInWithPassword(db.runtime, site, vault, { ...typed(who), ...change }, previous);
const LIVE_LOGIN = "kind = 'login' AND revoked_at IS NULL";
/** Starts the setup of a password in an enrollment session. */
const beginSetup = async (session: string) => {
  const view = await resolveSession(db.runtime, session);
  if (!view) throw new Error("no session");
  return beginPasswordSetup(db.runtime, vault, view, "Test");
};
const count = async (table: string, where = "true") =>
  (await db.root.unsafe(`SELECT count(*)::int AS n FROM iam.${table} WHERE ${where}`))[0].n;
const start = async () => {
  owner = (await folk.owner()).id;
};
const reason = "The phone was lost";

describe("K02 setting up a password", () => {
  test("needs a code from the app first, so no password exists without one", async () => {
    await start();
    const { session } = await invited("sam");
    const { setup } = await beginSetup(session);
    const input = { setup, password: PASSWORD, code: "000000" };
    const finish = (change: object, in_ = session) =>
      outcome(finishPasswordSetup(db.runtime, vault, in_, { ...input, ...change }));
    expect(await finish({})).toBe("invalid_credential");
    expect(await finish({ setup: "AAAA" })).toBe("invalid_credential");
    expect(await outcome(finishEnrollment(db.runtime, session))).toBe("last_credential");
    expect([
      await count("credentials", "kind = 'password'"),
      await count("password_secrets"),
    ]).toEqual([0, 0]);
  });

  test("a setup opens only in the session it was made for", async () => {
    await start();
    const [sam, kim] = [await invited("sam"), await invited("kim")];
    const { setup, secret } = await beginSetup(sam.session);
    const input = {
      setup,
      password: PASSWORD,
      code: new AuthenticatorApp(secret).code(db.clock.now()),
    };
    expect(await outcome(finishPasswordSetup(db.runtime, vault, kim.session, input))).toBe(
      "invalid_credential",
    );
    expect(await outcome(finishPasswordSetup(db.runtime, vault, sam.session, input))).toBe(
      "succeeded",
    );
  });

  test("refuses weak passwords", async () => {
    await start();
    const { session } = await invited("samantha");
    for (const weak of [
      "short",
      "elevenchars",
      "aaaaaaaaaaaaaaaa",
      "samantha-2030-x",
      "x".repeat(129),
    ])
      expect(await outcome(folk.setPassword(session, weak)), weak).toBe("weak_password");
    expect(await outcome(folk.setPassword(session, "blå tåg i snön ❄"))).toBe("succeeded");
    expect(await outcome(folk.setPassword(session))).toBe("conflict");
  });

  test("an owner never gets one, and it does not count as an owner's key", async () => {
    const key = new SoftAuthenticator();
    const issued = await initialize(db.operator, {
      email: "owner@example.test",
      displayName: "Owner",
    });
    const { session } = await redeem(db.runtime, issued.secret);
    await folk.enroll(session, key);
    expect(await outcome(folk.setPassword(session))).toBe("not_authorized");
    await expect(
      db.runtime.sql`INSERT INTO iam.credentials (id, kind, principal_id, label, created_at)
        VALUES (${crypto.randomUUID()}, 'password', ${issued.principalId}, 'x', now())`,
    ).rejects.toThrow("owners use passkeys only");
    expect(await outcome(finishEnrollment(db.runtime, session))).toBe("last_credential");
    expect(await count("principals", "state = 'active'")).toBe(0);
  });

  test("nothing readable is stored or logged", async () => {
    await start();
    const sam = await folk.passwordPerson(owner, "sam");
    await outcome(enter(sam, { email: "typed-by-mistake" }));
    const [row] = await db.root`SELECT password_hash, totp_secret FROM iam.password_secrets`;
    expect(row.password_hash).toStartWith("$argon2id$");
    const other = new Vault(new Uint8Array(32).fill(8));
    const [{ id }] = await db.root`SELECT id FROM iam.credentials WHERE kind = 'password'`;
    expect(() => other.open(row.totp_secret, `totp:${id}`)).toThrow();
    expect(() => vault.open(row.totp_secret, "totp:other")).toThrow();
    const log = JSON.stringify(await db.root`SELECT e::text FROM iam.audit_events e`);
    for (const secret of [PASSWORD, "typed-by-mistake", "sam@example.test"])
      expect(log).not.toContain(secret);
  });
});

describe("K01 signing in", () => {
  test("works with the email address, however it is typed, and is listed", async () => {
    await start();
    const sam = await folk.passwordPerson(owner, "sam");
    const { session } = await enter(sam, { email: " Sam@Example.test " });
    const view = await resolveSession(db.runtime, session);
    expect(view?.method).toBe("password");
    if (view) expect(await listSessions(db.runtime, view)).toHaveLength(1);
    db.clock.advance(30_000);
    expect(await outcome(enter(sam, { email: "sam" }))).toBe("invalid_credential");
    expect(await outcome(enter(sam))).toBe("succeeded");
  });

  test("each code works once, also in parallel", async () => {
    await start();
    const sam = await folk.passwordPerson(owner, "sam");
    const results = await Promise.all([1, 2, 3].map(() => outcome(enter(sam))));
    expect(results.sort()).toEqual(["invalid_credential", "invalid_credential", "succeeded"]);
    // A replay is not a wrong guess.
    expect(await count("password_secrets", "wrong_codes = 0")).toBe(1);
  });

  test("ten wrong codes after the right password lock it, and only those count", async () => {
    await start();
    const sam = await folk.passwordPerson(owner, "sam", new SoftAuthenticator());
    const wrong = () => ({ code: sam.app.wrongCode(db.clock.now()) });
    for (let i = 0; i < 12; i++) await outcome(enter(sam, { password: "wrong horse battery" }));
    for (let i = 0; i < 9; i++) await outcome(enter(sam, wrong()));
    expect(await outcome(enter(sam))).toBe("succeeded");
    for (let i = 0; i < 10; i++) await outcome(enter(sam, wrong()));
    db.clock.advance(60 * MINUTE);
    expect(await outcome(enter(sam))).toBe("invalid_credential");
    expect(await count("audit_events", "event_type = 'credential.locked'")).toBe(1);
  });

  test("never continues a passkey session, so its evidence cannot come back", async () => {
    await start();
    const key = new SoftAuthenticator();
    const sam = await folk.passwordPerson(owner, "sam", key);
    for (const idle of [0, 31 * MINUTE]) {
      const strong = await folk.login(key);
      const before = await count("sessions", LIVE_LOGIN);
      const [{ id }] = await db.root`SELECT id FROM iam.sessions WHERE kind = 'login'
        AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`;
      db.clock.advance(30_000 + idle);
      const weak = await enter(sam, {}, strong);
      expect(weak.sessionId).not.toBe(id);
      expect(await count("sessions", `id = '${id}' AND revoked_at IS NOT NULL`)).toBe(1);
      expect(await count("sessions", LIVE_LOGIN)).toBe(before);
      // Stronger evidence does continue it.
      const again = await folk.login(key, weak.session);
      expect((await resolveSession(db.runtime, again))?.id).toBe(weak.sessionId);
      db.clock.advance(30_000);
    }
  });

  test("two sign-ins at once in one browser leave one session", async () => {
    await start();
    const key = new SoftAuthenticator();
    const sam = await folk.passwordPerson(owner, "sam", key);
    const strong = await folk.login(key);
    const before = await count("sessions", LIVE_LOGIN);
    db.clock.advance(30_000);
    await whileLocked(
      db.root,
      "SELECT 1 FROM iam.password_secrets FOR UPDATE",
      () => enter(sam, {}, strong),
      // Renews the session, so the cookie the other sign-in started with names nothing any more.
      () => folk.login(key, strong),
    );
    expect(await count("sessions", LIVE_LOGIN)).toBe(before);
  });

  test("a wrong key file looks like any other failure, and is on record", async () => {
    await start();
    const sam = await folk.passwordPerson(owner, "sam");
    db.clock.advance(30_000);
    const other = new Vault(new Uint8Array(32).fill(8));
    expect(await outcome(signInWithPassword(db.runtime, site, other, typed(sam)))).toBe(
      "invalid_credential",
    );
    expect(await count("audit_events", "event_type = 'credential.unreadable'")).toBe(1);
    await requireMatchingKey(db.runtime, vault);
    await expect(requireMatchingKey(db.runtime, other)).rejects.toThrow("passwords.keyFile");
  });

  test("something that cannot be an address is an ordinary failure", async () => {
    await start();
    const input = { email: "sam\0@example.test", password: PASSWORD, code: "123456" };
    expect(await outcome(signInWithPassword(db.runtime, site, vault, input))).toBe(
      "invalid_credential",
    );
  });

  test("needs an active, unexpired account", async () => {
    const w = await world(db);
    owner = w.boss.id;
    const sam = await folk.passwordPerson(owner, "sam");
    await db.force(
      `UPDATE iam.principals SET expires_at = '${db.clock.now().toISOString()}' WHERE email = 'sam@example.test'`,
    );
    expect(await outcome(enter(sam))).toBe("invalid_credential");
  });
});

describe("I06 wiping a setup and inviting again", () => {
  test("ends everything, keeps the person and erases the password", async () => {
    const w = await world(db);
    owner = w.boss.id;
    const key = new SoftAuthenticator();
    const sam = await folk.passwordPerson(owner, "sam", key);
    await w.group("sams", [["application.open", w.demo.admission]], [[sam.id]]);
    const { session } = await w.open(key);
    const weak = (await enter(sam)).session;
    const issued = await resetPerson(db.runtime, owner, sam.id, reason);
    expect(issued.principalId).toBe(sam.id);
    expect(await resolveSession(db.runtime, session)).toBeNull();
    expect(await resolveSession(db.runtime, weak)).toBeNull();
    db.clock.advance(30_000);
    expect(await outcome(folk.login(key))).toBe("invalid_credential");
    expect(await outcome(enter(sam))).toBe("invalid_credential");
    const mine = `principal_id = '${sam.id}' AND revoked_at IS NULL`;
    expect(await count("credentials", mine)).toBe(0);
    expect(await count("memberships", mine)).toBe(0);
    expect(await count("password_secrets")).toBe(0);
    expect(await count("outbox", "event_type = 'principal.access_ended'")).toBeGreaterThan(0);
    // The same person starts over.
    const enrollment = (await redeem(db.runtime, issued.secret)).session;
    const next = new SoftAuthenticator();
    await folk.enroll(enrollment, next);
    await finishEnrollment(db.runtime, enrollment);
    expect((await resolveSession(db.runtime, await folk.login(next)))?.principalId).toBe(sam.id);
  });

  test("only an owner can, with a reason, and never to an owner", async () => {
    await start();
    const sam = await folk.passwordPerson(owner, "sam");
    const kim = await folk.passwordPerson(owner, "kim");
    const reset = (actor: string, id: string, why = reason) =>
      outcome(resetPerson(db.runtime, actor, id, why));
    expect(await reset(kim.id, sam.id)).toBe("not_authorized");
    expect(await reset(owner, owner)).toBe("not_found");
    expect(await reset(owner, sam.id, "x".repeat(501))).toBe("invalid_input");
    expect(await outcome(enter(sam))).toBe("succeeded");
  });

  test("also reaches someone who was suspended, and nobody who was removed", async () => {
    await start();
    const sam = await folk.passwordPerson(owner, "sam");
    await takeOutOfService(db.runtime, owner, sam.id, "suspended");
    expect(await outcome(resetPerson(db.runtime, owner, sam.id, reason))).toBe("succeeded");
    await takeOutOfService(db.runtime, owner, sam.id, "removed");
    expect(await outcome(resetPerson(db.runtime, owner, sam.id, reason))).toBe("not_found");
    // The address is free for someone new.
    const next = { displayName: "Sam", kind: "member" as const };
    expect(await outcome(invite(db.runtime, owner, { ...next, email: sam.email }))).toBe(
      "succeeded",
    );
  });

  test("what an earlier invitation set up does not survive the next one", async () => {
    await start();
    for (const [name, next] of Object.entries({ reissueInvitation, cancelInvitation })) {
      const { id, session } = await invited(`sam-${name.slice(0, 3)}`);
      const key = new SoftAuthenticator();
      await folk.enroll(session, key);
      await folk.setPassword(session);
      await next(db.runtime, owner, id);
      expect(await count("credentials", `principal_id = '${id}' AND revoked_at IS NULL`)).toBe(0);
      expect(await count("password_secrets")).toBe(0);
    }
  });

  test("an email address belongs to one person, whatever its case", async () => {
    await start();
    await invited("sam");
    const kim = { displayName: "Kim", kind: "member" as const };
    for (const email of [
      "SAM@example.test",
      "no-at",
      "a b@example.test",
      "x@y",
      "a@b.test, c@d.test",
      // Lookalikes, and letters that browsers refuse in an address field.
      "s\u0430m@example.test",
      "kim\u200b@example.test",
      "\u202ekim@example.test",
      "andr\u00e9@example.test",
      "kim@-example.test",
    ])
      expect(await outcome(invite(db.runtime, owner, { ...kim, email })), email).toBe(
        "invalid_input",
      );
  });
});

test("K03 a password session sees its applications, and renames nothing", async () => {
  await start();
  const sam = await folk.passwordPerson(owner, "sam", new SoftAuthenticator());
  const { session } = await enter(sam);
  expect((await showMyApps(db.runtime, session)).name).toBe("sam");
  const [key] =
    await db.root`SELECT id FROM iam.credentials WHERE principal_id = ${sam.id} LIMIT 1`;
  expect(await outcome(renameCredential(db.runtime, session, key.id, "Mine"))).toBe(
    "proof_required",
  );
});

test("K03 a password can be removed with a passkey, which stays", async () => {
  await start();
  const key = new SoftAuthenticator();
  const sam = await folk.passwordPerson(owner, "sam", key);
  const [password] = await db.root`SELECT id FROM iam.credentials WHERE kind = 'password'`;
  const target = { purpose: "revoke_key", credentialId: password.id } as const;
  const session = await folk.stepUp(await folk.login(key), key, target);
  await revokeCredential(db.runtime, session, password.id);
  expect(await count("password_secrets")).toBe(0);
  expect(await outcome(enter(sam))).toBe("invalid_credential");
  expect(await outcome(folk.login(key))).toBe("succeeded");
});

test("K03 a password session cannot verify an operation, even with a passkey at hand", async () => {
  const w = await world(db, { demo: { methods: ["passkey", "password"] } });
  owner = w.boss.id;
  const key = new SoftAuthenticator();
  const sam = await folk.passwordPerson(owner, "sam", key);
  const grants: [string, string][] = [
    ["application.open", w.demo.admission],
    ["project.deploy", w.staging],
  ];
  await w.group("sams", grants, [[sam.id]]);
  const { session } = await enter(sam);
  const { reference } = await w.open(key, "demo", session);
  const decision = await check(db.runtime, w.policy, "demo", reference, {
    action: "deploy",
    resourceId: w.staging,
    change: { version: "1.2.3" },
  });
  if (decision.outcome !== "step_up") throw new Error(decision.outcome);
  const target = { purpose: "operation", operationId: decision.operation } as const;
  expect(await outcome(folk.stepUp(session, key, target))).toBe("proof_required");
});
