import { afterEach, beforeEach, expect, test } from "bun:test";
import { join } from "node:path";
import { check } from "../../apps/iam/src/access.ts";
import { signOutStates } from "../../apps/iam/src/directory.ts";
import {
  distrustRestored,
  invite,
  recoverOwner,
  redeem,
  reissueInvitation,
} from "../../apps/iam/src/enrollment.ts";
import { finishEnrollment } from "../../apps/iam/src/passkeys.ts";
import { signInWithPassword } from "../../apps/iam/src/passwords.ts";
import { readLoaded } from "../../apps/iam/src/restored.ts";
import { resolveSession, takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { readStatus } from "../../apps/iam/src/status.ts";
import { deliverNext } from "../../apps/iam/src/worker.ts";
import { SoftAuthenticator, LOGIN_SITE as site } from "./authenticator.ts";
import { freshDatabase, outcome } from "./database.ts";
import { anotherOwner } from "./owners.ts";
import { PASSWORD, people, vault } from "./people.ts";
import { world } from "./world.ts";

const MIGRATIONS = join(import.meta.dir, "../../migrations/iam");
let db: Awaited<ReturnType<typeof freshDatabase>>;
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(() => db.close());

test("R01 nothing from a restored database opens anything", async () => {
  const w = await world(db);
  const folk = people(db);
  await w.group(
    "Readers",
    [
      ["application.open", w.demo.admission],
      ["project.read", w.staging],
    ],
    [[w.robin.id]],
  );
  const sam = await folk.passwordPerson(w.boss.id, "sam");
  const kim = await folk.person(w.boss.id, "kim");
  await takeOutOfService(db.runtime, w.boss.id, kim.id, "suspended");
  const lee = await folk.person(w.boss.id, "lee");
  await takeOutOfService(db.runtime, w.boss.id, lee.id, "removed");
  const base = { displayName: "Max", kind: "member", email: "max@example.test" } as const;
  const waiting = await invite(db.runtime, w.boss.id, base);
  const { session: enrolling } = await redeem(
    db.runtime,
    (await invite(db.runtime, w.boss.id, { ...base, email: "pat@example.test" })).secret,
  );
  const { session, reference } = await w.open(w.robin.key);
  const decide = () =>
    check(db.runtime, w.policy, "demo", reference, {
      action: "project.read",
      resourceId: w.staging,
    });
  expect(await outcome(decide())).toBe("succeeded");

  expect(await distrustRestored(db.operator)).toEqual({ count: 6, suspendedOwners: [] });

  expect(await db.count("ceremonies", "claimed_at IS NULL OR proof_used_at IS NULL")).toBe(0);
  expect(await outcome(decide())).toBe("invalid_session");
  for (const secret of [session, enrolling])
    expect(await resolveSession(db.runtime, secret)).toBeNull();
  for (const key of [w.boss.key, w.robin.key, kim.key])
    expect(await outcome(folk.login(key))).toBe("invalid_credential");
  const typed = { email: sam.email, password: PASSWORD, code: sam.app.code(db.clock.now()) };
  expect(await outcome(signInWithPassword(db.runtime, site, vault, typed))).toBe(
    "invalid_credential",
  );
  expect(await outcome(redeem(db.runtime, waiting.secret))).toBe("invalid_invitation");
  expect(await db.count("password_secrets")).toBe(0);
  for (const table of ["credentials", "sessions", "rp_sessions", "memberships"])
    expect(await db.count(table, "revoked_at IS NULL"), table).toBe(0);
  expect(await db.count("invitations", "revoked_at IS NULL AND redeemed_at IS NULL")).toBe(0);
  // What a person was before still shows, so that an owner decides about each of them.
  const states = await db.root`SELECT split_part(email, '@', 1) || ' ' || state AS line
    FROM iam.principals ORDER BY 1`;
  expect(states.map(({ line }: { line: string }) => line)).toEqual([
    "kim suspended",
    "lee removed",
    "max pending",
    "owner recovering",
    "pat pending",
    "robin pending",
    "sam pending",
  ]);
  // The issuer may remember anyone, also whoever was removed.
  const [{ named }] = await db.root`SELECT count(DISTINCT payload->>'principalId')::int AS named
    FROM iam.outbox WHERE event_type = 'principal.access_ended' AND delivered_at IS NULL
      AND created_at = ${db.clock.now()}`;
  expect(named).toBe(7);
  expect(
    await db.count(
      "audit_events",
      "event_type = 'installation.restored' AND actor_kind = 'operator'",
    ),
  ).toBe(1);
});

test("R01 afterwards the owner recovers offline and lets people in again one by one", async () => {
  const w = await world(db);
  const folk = people(db);
  await w.admitted("Readers", [[w.robin.id]]);
  await distrustRestored(db.operator);
  const reason = "Restored from a backup";
  const code = await recoverOwner(db.operator, "owner@example.test", reason);
  const { session } = await redeem(db.runtime, code.secret);
  const key = new SoftAuthenticator();
  await folk.enroll(session, key);
  await finishEnrollment(db.runtime, session);
  await folk.login(key);
  const again = await reissueInvitation(db.runtime, w.boss.id, w.robin.id);
  const { session: setup } = await redeem(db.runtime, again.secret);
  const fresh = new SoftAuthenticator();
  await folk.enroll(setup, fresh);
  await finishEnrollment(db.runtime, setup);
  // Signed in, but without the access from before.
  expect(await outcome(w.open(fresh))).toBe("unexpected Error: not admitted");
  expect(await outcome(folk.login(w.robin.key))).toBe("invalid_credential");
});

test("R01 an owner who left after the backup can be removed again", async () => {
  const w = await world(db);
  const folk = people(db);
  const gone = await anotherOwner(db, w.boss.id);
  await distrustRestored(db.operator);
  const leaves = (id: string) => outcome(takeOutOfService(db.runtime, w.boss.id, id, "removed"));
  const code = await recoverOwner(db.operator, "owner@example.test", "Restored from a backup");
  const { session } = await redeem(db.runtime, code.secret);
  await folk.enroll(session, new SoftAuthenticator());
  expect(await leaves(gone.id)).toBe("not_authorized");
  await finishEnrollment(db.runtime, session);
  expect(await leaves(gone.id)).toBe("succeeded");
  expect(await leaves(w.boss.id)).toBe("last_owner");
  const left = "state <> 'removed' AND id IN (SELECT principal_id FROM iam.owners)";
  expect(await db.count("principals", left)).toBe(1);
});

test("R01 the command names an owner who was suspended, before anyone recovers them", async () => {
  const w = await world(db);
  const other = await anotherOwner(db, w.boss.id);
  await takeOutOfService(db.runtime, w.boss.id, other.id, "suspended");
  const { suspendedOwners } = await distrustRestored(db.operator);
  const [row] = await db.root`SELECT email FROM iam.principals WHERE id = ${other.id}`;
  expect(suspendedOwners).toEqual([row.email]);
  const [entry] = await db.root`SELECT details FROM iam.audit_events
    WHERE event_type = 'installation.restored'`;
  expect(entry.details).toEqual({ count: 3, suspendedOwners: [other.id] });
});

test("R01 nothing that waited in the backup is left to do, and running it twice does no harm", async () => {
  const w = await world(db);
  await db.root`INSERT INTO iam.outbox (event_type, payload, created_at, due_at, attempts, failed_at)
    VALUES ('session.ended', '{}', now(), now(), 10, now())`;
  // What a service that somebody took over could leave: work nobody knows, a count at its end, and dates.
  await db.root`INSERT INTO iam.outbox (event_type, payload, created_at, due_at, attempts) VALUES
    ('unknown', '{}', '-infinity', '-infinity', 0),
    ('principal.access_ended', ${{ principalId: w.robin.id }}, now(), '2000-01-01', 2147483647)`;
  await distrustRestored(db.operator);
  expect(await db.count("outbox", "failed_at IS NOT NULL")).toBe(0);
  const ended = new Set<string>();
  const issuer = {
    endSession: async () => {},
    endConsent: async () => {},
    endPerson: async (subject: string) => void ended.add(subject),
  };
  db.clock.advance(12 * 60_000);
  for (let result = ""; result !== "idle"; result = await deliverNext(db.worker, issuer))
    expect(result).toMatch(/^(delivered)?$/);
  expect([...ended].sort()).toEqual([w.boss.id, w.robin.id].sort());
  const { deliveries } = await readStatus(db.operator, MIGRATIONS);
  expect(deliveries).toEqual({ waiting: 0, failed: 0, oldestWaitingSince: null });
  expect((await signOutStates(db.runtime)).waiting).toBe(0);
  expect(await outcome(distrustRestored(db.operator))).toBe("succeeded");
});

test("R01 the login service cannot do this, and an empty database has nothing to end", async () => {
  expect(await outcome(distrustRestored(db.operator))).toBe("not_found");
  await world(db);
  expect(await outcome(distrustRestored(db.runtime))).not.toBe("succeeded");
  // The offline role ends passwords without being able to read one.
  expect(await outcome(db.operator.sql`SELECT password_hash FROM iam.password_secrets`)).toContain(
    "permission denied",
  );
});

test("U4-3 what one load brought back is ended once, and only in the databases of that load", async () => {
  const w = await world(db);
  const other = await anotherOwner(db, w.boss.id);
  await takeOutOfService(db.runtime, w.boss.id, other.id, "suspended");
  const load = crypto.randomUUID();
  const mark = async (database: string, id: string, oid?: number) => {
    const [now] = await db.root`SELECT oid::text FROM pg_database WHERE datname = ${database}`;
    await db.root.unsafe(
      `COMMENT ON DATABASE ${database} IS 'gatelodge restore ${id} ${oid ?? now.oid}'`,
    );
  };
  const [{ name }] = await db.root`SELECT current_database() AS name`;
  const distrust = () => outcome(distrustRestored(db.operator, load));
  try {
    expect(await distrust()).toBe("stale_version");
    await mark(name, load);
    await mark("hydra", crypto.randomUUID());
    expect(await distrust(), "the issuer's database is from another load").toBe("stale_version");
    await mark("hydra", load);
    await mark(name, load, 1);
    expect(await distrust(), "a mark that came along in a dump").toBe("stale_version");
    expect(await db.count("credentials", "revoked_at IS NULL")).toBeGreaterThan(0);

    await mark(name, load);
    expect(await readLoaded(db.operator.sql)).toEqual({ iam: load, hydra: load, ended: false });
    const first = await distrustRestored(db.operator, load);
    expect(first.suspendedOwners).toHaveLength(1);
    expect(await readLoaded(db.operator.sql)).toEqual({ iam: load, hydra: load, ended: true });
    const code = await recoverOwner(db.operator, "owner@example.test", "Restored from a backup");
    const { session } = await redeem(db.runtime, code.secret);
    await people(db).enroll(session, new SoftAuthenticator());
    // Its answer was lost, so it is run again. Whoever has recovered meanwhile keeps their key.
    expect(await distrustRestored(db.operator, load)).toEqual(first);
    expect(await db.count("credentials", "revoked_at IS NULL")).toBe(1);
  } finally {
    await db.root.unsafe("COMMENT ON DATABASE hydra IS NULL");
  }
});
