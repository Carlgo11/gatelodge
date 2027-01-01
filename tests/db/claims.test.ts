import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { openApplication, type Policy } from "../../apps/iam/src/access.ts";
import { prepareChange } from "../../apps/iam/src/changes.ts";
import { eraseWithin, invite } from "../../apps/iam/src/enrollment.ts";
import { retryFailedWork } from "../../apps/iam/src/outbox.ts";
import { PolicyUnavailable } from "../../apps/iam/src/policy.ts";
import { applyCatalog, registerApplication } from "../../apps/iam/src/registry.ts";
import { takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { readStatus } from "../../apps/iam/src/status.ts";
import { deliverNext } from "../../apps/iam/src/worker.ts";
import { freshDatabase, outcome } from "./database.ts";
import { people } from "./people.ts";
import { undoOf } from "./undo.ts";
import { PORTAL, world } from "./world.ts";

const MIGRATIONS = join(import.meta.dir, "../../migrations/iam");
const ROLES = ["admin", "editor"].map((key) => ({ kind: "role", key, label: key }));
const ALL = { name: "name", email: "email", groups: "roles" } as const;
let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let wiki: Awaited<ReturnType<typeof registerApplication>>;
let count = 0;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  wiki = await registerApplication(db.operator, {
    clientId: "wiki",
    name: "Wiki",
    resources: ROLES,
    actions: { role: ["hold"] },
    claims: ALL,
  });
  db.runtime.open = [...db.runtime.open, "wiki"];
});
afterEach(() => db.close());

const role = (key: string) => wiki.resources[key] ?? "";
const member = (...roles: string[]) =>
  w.group(
    "wiki",
    [
      ["application.open", wiki.admission],
      ...roles.map((key): [string, string] => ["role.hold", role(key)]),
    ],
    [[w.robin.id]],
  );
/** Signs in the way consent does, and returns what the issuer would be told. */
const open = async (policy: Policy = w.policy, clientId = "wiki") => {
  const session = await people(db).login(w.robin.key);
  const protection = {
    codeChallenge: `challenge-${++count}`,
    hasNonce: true,
    request: `request-${count}`,
    consentId: `consent-${count}`,
  };
  return openApplication(db.runtime, policy, session, clientId, undefined, true, protection);
};
const answering = (answer: (key: string) => Promise<"allow" | "deny">): Policy => ({
  ...w.policy,
  evaluator: (input) =>
    input.resource.kind === "role" ? answer(input.resource.key) : w.policy.evaluator(input),
});
const decided = async () =>
  (
    await db.root`SELECT details FROM iam.audit_events
      WHERE event_type = 'access.decided' ORDER BY sequence DESC LIMIT 1`
  )[0].details;

describe("CL2 what goes into the ID token", () => {
  test("the name, the address as unproved, and the roles held now", async () => {
    await member("editor");
    const { claims, reference } = await open();
    const [me] = await db.root`SELECT display_name AS name, email FROM iam.principals
      WHERE id = ${w.robin.id}`;
    expect(reference).toBeString();
    expect(claims).toEqual({ ...me, email_verified: false, groups: ["editor"] });
    // Which claims and which roles, and never a name or an address.
    const details = await decided();
    expect(details).toMatchObject({ claims: ["email", "groups", "name"], roles: [role("editor")] });
    expect(JSON.stringify(details)).not.toContain(me.email);
  });

  test("no role is an empty list, and an application without claims gets none", async () => {
    await member();
    expect((await open()).claims).toMatchObject({ groups: [] });
    await w.admitted("demo", [[w.robin.id]]);
    const demo = await open(w.policy, "demo");
    expect([demo.decision.outcome, demo.claims]).toEqual(["allow", {}]);
    expect(await decided()).not.toHaveProperty("claims");
  });

  test("a role that a policy refuses is left out and recorded, and the sign-in goes on", async () => {
    await member("admin", "editor");
    const policy = answering(async (key) => (key === "admin" ? "deny" : "allow"));
    expect((await open(policy)).claims).toMatchObject({ groups: ["editor"] });
    expect(await decided()).toMatchObject({
      roles: [role("editor")],
      refusedRoles: [role("admin")],
    });
  });

  test("without an answer about a role there is no sign-in", async () => {
    await member("admin");
    const silent = answering(() => Promise.reject(new PolicyUnavailable("down")));
    const { decision, reference, claims } = await open(silent);
    expect([decision.outcome, reference, claims]).toEqual(["unavailable", undefined, undefined]);
    expect(await db.count("rp_sessions", "true")).toBe(0);
    expect(await db.count("outbox", "event_type = 'consent.ended'")).toBe(0);
  });

  test("a role taken away while the policy answers is not sent", async () => {
    await member("admin", "editor");
    const slow = answering(async (key) => {
      if (key === "admin")
        await db.root`UPDATE iam.grants SET revoked_at = ${db.clock.now()}
          WHERE resource_id = ${role("admin")}`;
      return "allow";
    });
    expect((await open(slow)).claims).toMatchObject({ groups: ["editor"] });
    expect(await decided()).toMatchObject({ refusedRoles: [] });
  });

  test("claims that change while the policy answers stop that sign-in", async () => {
    await member("admin");
    const slow = answering(async () => {
      await db.root`UPDATE iam.applications SET claims = '{"name":"name"}' WHERE client_id = 'wiki'`;
      return "allow";
    });
    expect(await outcome(open(slow))).toBe("invalid_session");
  });
});

describe("CL3 only the catalog says what is sent", () => {
  const entry = (claims?: object) => ({
    clientId: "wiki",
    name: "Wiki",
    resources: ROLES,
    actions: { role: ["hold"] },
    ...(claims ? { claims } : {}),
  });
  const configured = [{ clientId: "wiki", state: "enabled" as const }];
  const apply = async (claims?: object) => {
    await db.root`UPDATE iam.applications SET enabled = false WHERE client_id IN ('demo', 'other')`;
    return (await applyCatalog(db.operator, configured, [entry(claims)])).map((r) => r.change);
  };

  test("registering applies a change, on the record, and leaving it out sends nothing", async () => {
    await member();
    expect(await apply(ALL)).toEqual(["unchanged"]);
    expect(await apply({ name: "name" })).toEqual(["policy changed"]);
    expect(Object.keys((await open()).claims ?? {})).toEqual(["name"]);
    const [{ details }] = await db.root`SELECT details FROM iam.audit_events
      WHERE event_type = 'application.policy_changed' ORDER BY sequence DESC LIMIT 1`;
    expect(details.policy).toContain("claims=name:name");
    expect(await apply()).toEqual(["policy changed"]);
    expect((await open()).claims).toEqual({});
  });

  test("the service can't change them, the portal gets none, and the migration can be undone", async () => {
    await expect(db.runtime.sql`UPDATE iam.applications SET claims = '{}'`).rejects.toThrow(
      "permission denied",
    );
    await registerApplication(db.operator, {
      clientId: "admin",
      name: "Administration",
      resources: [],
      actions: {},
    });
    await expect(
      db.root`UPDATE iam.applications SET claims = '{"name":"name"}' WHERE client_id = 'admin'`,
    ).rejects.toThrow("administration_gets_no_claims");
    await db.root.unsafe(await undoOf("0027_claims.sql"));
  });
});

test("CL3 whoever gives somebody an address sees where it goes, and whether it was used before", async () => {
  await registerApplication(db.operator, PORTAL);
  const { reference } = await w.open(w.boss.key, "admin");
  const effects = async (type: string, input: object) =>
    (await prepareChange(db.runtime, reference, type, input)).effects.about;
  const sam = { email: "Sam@example.test", displayName: "Sam", kind: "member" };
  const invited = await effects("person.invite", sam);
  expect(invited.receivers).toBe("Wiki");
  expect(invited.usedBefore).toBeUndefined();

  const [{ email }] = await db.root`SELECT email FROM iam.principals WHERE id = ${w.robin.id}`;
  await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "removed");
  const again = await effects("person.invite", { ...sam, email: email.toUpperCase() });
  expect(again.usedBefore).toContain("removed");
  const kim = { email: "kim@example.test", displayName: "Kim", kind: "member" } as const;
  const { principalId } = await invite(db.runtime, w.boss.id, kim);
  const edit = { principalId, displayName: "Kim Two", reason: "Synthetic change" };
  const edited = await effects("person.edit", { ...edit, email });
  expect([edited.receivers, edited.usedBefore]).toEqual(["Wiki", again.usedBefore]);
  expect((await effects("person.edit", { ...edit, email: kim.email })).receivers).toBeUndefined();

  await db.operator
    .sql`UPDATE iam.applications SET claims = '{"name":"name"}' WHERE client_id = 'wiki'`;
  expect((await effects("person.invite", sam)).receivers).toBeUndefined();
});

describe("CL4 what the issuer keeps is deleted", () => {
  const ended: string[] = [];
  const issuer = {
    endSession: async () => {},
    endPerson: async (subject: string) => void ended.push(subject),
    endConsent: async (id: string) => void ended.push(id),
  };
  /** The database dates an entry by its own clock, which is not that of the test. */
  const queued = () =>
    db.root`UPDATE iam.outbox SET queued_at = created_at
      WHERE queued_at < created_at AND created_at < '2100-01-01'`;
  const erase = async () => {
    await queued();
    return outcome(
      db.runtime.sql.begin((tx) => eraseWithin(tx, db.clock.now(), w.boss.id, w.robin.id)),
    );
  };
  const deliverAll = async () => {
    ended.length = 0;
    while ((await deliverNext(db.worker, issuer)) !== "idle");
    return [...ended];
  };

  test("each consent ends when the sign-in behind it can no longer be used", async () => {
    await member();
    await open();
    expect(await deliverAll()).toEqual([]);
    const [{ ends }] = await db.root`SELECT max(absolute_expires_at) AS ends FROM iam.sessions
      WHERE principal_id = ${w.robin.id}`;
    db.clock.advance(ends.getTime() - db.clock.now().getTime() - 1000);
    expect(await deliverAll()).toEqual([]);
    db.clock.advance(1000);
    expect(await deliverAll()).toEqual([`consent-${count}`]);
  });

  test("one that ends before the browser can have returned waits for that", async () => {
    await member();
    const session = await people(db).login(w.robin.key);
    const [{ ends }] = await db.root`SELECT max(absolute_expires_at) AS ends FROM iam.sessions
      WHERE principal_id = ${w.robin.id}`;
    await db.root`UPDATE iam.sessions SET idle_expires_at = absolute_expires_at`;
    db.clock.advance(ends.getTime() - db.clock.now().getTime() - 2000);
    const protection = {
      codeChallenge: "late",
      hasNonce: true,
      request: "late",
      consentId: "late",
    };
    const again = () =>
      openApplication(db.runtime, w.policy, session, "wiki", undefined, true, protection);
    expect((await again()).decision.outcome).toBe("allow");
    // The same page once more adds nothing.
    await again();
    expect(await db.count("outbox", "event_type = 'consent.ended'")).toBe(1);
    db.clock.advance(10 * 60_000);
    expect(await deliverAll()).toEqual([]);
    db.clock.advance(60_000);
    expect(await deliverAll()).toEqual(["late"]);
  });

  test("whatever waits to be tidied up, ending access goes first", async () => {
    await db.root`INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
      SELECT 'consent.ended', jsonb_build_object('principalId', ${w.robin.id}::text, 'consentId', 'c' || i),
        ${db.clock.now()}, ${db.clock.now()} FROM generate_series(1, 20) i`;
    db.clock.advance(1000);
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "suspended");
    expect((await deliverAll())[0]).toBe(w.robin.id);
  });

  test("a deletion that failed blocks erasing only until a later one went through", async () => {
    await member();
    await open();
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "removed");
    await db.root`UPDATE iam.outbox SET failed_at = now(), attempts = 10 WHERE id =
      (SELECT id FROM iam.outbox WHERE event_type = 'principal.access_ended' ORDER BY due_at LIMIT 1)`;
    expect(await erase()).toBe("issuer_remembers");
    db.clock.advance(12 * 60_000);
    await deliverAll();
    expect(await erase()).toBe("succeeded");
  });

  test("a person is erased only after the issuer forgot them", async () => {
    await member();
    await open();
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "removed");
    expect(await erase()).toBe("issuer_remembers");
    expect(await deliverAll()).toEqual([w.robin.id]);
    // The issuer may still store one that was on its way.
    expect(await erase()).toBe("issuer_remembers");
    db.clock.advance(12 * 60_000);
    expect(await deliverAll()).toEqual([w.robin.id]);
    expect(await erase()).toBe("succeeded");
  });

  /** What the login service itself may write. */
  const plant = (at: string) =>
    db.runtime.sql`INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
      VALUES ('consent.ended', ${{ principalId: w.robin.id, consentId: "planted" }}, ${at}, ${at})`;

  test("a date that the service made up does not keep anybody from being erased", async () => {
    await expect(
      db.runtime.sql`INSERT INTO iam.outbox (event_type, payload, created_at, due_at, queued_at)
        VALUES ('x', '{}', now(), now(), now())`,
    ).rejects.toThrow("permission denied");
    for (const at of ["9999-01-01", "infinity"]) await plant(at).catch(() => {});
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "removed");
    await deliverAll();
    db.clock.advance(12 * 60_000);
    await deliverAll();
    expect(await erase()).toBe("succeeded");
  });

  test("the operator frees someone for whom nothing is left that could end what blocks it", async () => {
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "removed");
    await deliverAll();
    db.clock.advance(12 * 60_000);
    await deliverAll();
    await plant("infinity");
    await db.root`UPDATE iam.outbox SET queued_at = ${db.clock.now()} WHERE payload->>'consentId' = 'planted'`;
    expect(await erase()).toBe("issuer_remembers");
    const failed = async () => (await readStatus(db.operator, MIGRATIONS)).deliveries.failed;
    expect(await failed()).toBe(1);
    expect(await retryFailedWork(db.operator)).toBe(1);
    expect(await failed()).toBe(0);
    await deliverAll();
    db.clock.advance(12 * 60_000);
    await deliverAll();
    expect(await retryFailedWork(db.operator)).toBe(0);
    expect(await erase()).toBe("succeeded");
  });
});
