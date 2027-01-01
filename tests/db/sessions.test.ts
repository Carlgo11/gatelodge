import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { recoverOwner } from "../../apps/iam/src/enrollment.ts";
import { disableApplication } from "../../apps/iam/src/lifecycle.ts";
import { revokeCredential } from "../../apps/iam/src/passkeys.ts";
import * as registry from "../../apps/iam/src/registry.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import {
  endSession,
  listSessions,
  resolveSession,
  takeOutOfService,
} from "../../apps/iam/src/sessions.ts";
import { SoftAuthenticator } from "./authenticator.ts";
import { freshDatabase, outcome } from "./database.ts";
import { people } from "./people.ts";
import { callService } from "./service.ts";
import { PORTAL, world } from "./world.ts";

// SSO sessions use the installation's limits, 8 hours and 30 idle minutes here. The applications
// have their own.
const DEMO = { absoluteMinutes: 600, idleMinutes: 120 };
const OTHER = { absoluteMinutes: 60, idleMinutes: 10 };

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let call: ReturnType<typeof callService>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db, { demo: DEMO, other: OTHER });
  call = callService(db.runtime, w.policy);
  const grants: [string, string][] = [
    ["application.open", w.demo.admission],
    ["application.open", w.other.admission],
    ["project.read", w.staging],
    ["project.deploy", w.staging],
    ["project.read", w.elsewhere],
  ];
  await w.group("everyone", grants, [[w.robin.id], [w.boss.id]]);
});
afterEach(() => db.close());

const minutes = (n: number) => db.clock.advance(n * MINUTE);
const read = async (reference: string, app = "demo") => {
  const resourceId = app === "demo" ? w.staging : w.elsewhere;
  const body = { session: reference, action: "read", resourceId };
  const { status, json } = await call("check", body, `${app}-service`);
  return status === 200 ? json.decision : status;
};
const session = (reference: string, what = "", app = "demo") =>
  call(`session${what}`, { session: reference }, `${app}-service`);
const ssoLive = async (secret: string) => (await resolveSession(db.runtime, secret)) !== null;

describe("S04 what keeps the SSO session alive", () => {
  test("an application asking or polling does not", async () => {
    const opened = await w.open(w.robin.key);
    for (let i = 0; i < 3; i++) {
      minutes(10);
      expect(await read(opened.reference)).toBe("allow");
      expect((await session(opened.reference, "/activity")).status).toBe(200);
    }
    expect(await ssoLive(opened.session)).toBe(false);
    // The application's own session goes on.
    expect(await read(opened.reference)).toBe("allow");
  });

  test("looking at it or opening another application does not", async () => {
    const { session: sso } = await w.open(w.robin.key);
    minutes(29);
    expect(await ssoLive(sso)).toBe(true);
    await w.open(w.robin.key, "other", sso);
    minutes(1);
    expect(await ssoLive(sso)).toBe(false);
  });

  test("a verified passkey does, without changing when the person signed in", async () => {
    const { session: sso } = await w.open(w.robin.key);
    minutes(20);
    const rotated = await people(db).stepUp(sso, w.robin.key, { purpose: "add_key" });
    minutes(29);
    expect((await resolveSession(db.runtime, rotated))?.authenticatedAt).toEqual(w.start);
    minutes(1);
    expect(await ssoLive(rotated)).toBe(false);
  });
});

describe("S05 each application has its own limits", () => {
  test("sessions end exactly at the idle limit of their application", async () => {
    const demo = await w.open(w.robin.key);
    const other = await w.open(w.robin.key, "other", demo.session);
    minutes(9);
    expect((await session(other.reference, "/activity", "other")).status).toBe(200);
    minutes(9);
    expect(await read(other.reference, "other")).toBe("allow");
    // Asking is not activity.
    minutes(1);
    expect(await read(other.reference, "other")).toBe(401);
    expect((await session(other.reference, "/activity", "other")).status).toBe(401);
    minutes(100);
    expect(await read(demo.reference)).toBe("allow");
    minutes(1);
    expect(await read(demo.reference)).toBe(401);
  });

  test("activity cannot pass the absolute limit", async () => {
    const { reference } = await w.open(w.robin.key, "other");
    for (let i = 0; i < 6; i++) {
      expect((await session(reference, "/activity", "other")).status).toBe(200);
      minutes(i < 5 ? 9 : 14.9);
    }
    // 59.9 minutes in, but idle for more than ten.
    expect(await read(reference, "other")).toBe(401);
    const fresh = await w.open(w.robin.key, "other");
    for (let i = 0; i < 12; i++) {
      expect((await session(fresh.reference, "/activity", "other")).status).toBe(200);
      minutes(5);
    }
    expect(await read(fresh.reference, "other")).toBe(401);
  });

  test("an application session may outlast the SSO session's absolute limit", async () => {
    const { session: sso, reference } = await w.open(w.robin.key);
    for (let i = 0; i < 9; i++) {
      minutes(60);
      await session(reference, "/activity");
    }
    expect(await ssoLive(sso)).toBe(false);
    expect(await read(reference)).toBe("allow");
    minutes(60);
    expect(await read(reference)).toBe(401);
  });

  test("a shorter limit applies to open sessions and a longer one revives nothing", async () => {
    const { reference } = await w.open(w.robin.key);
    minutes(20);
    await registry.setApplicationPolicy(db.operator, "demo", { ...DEMO, idleMinutes: 15 });
    expect(await read(reference)).toBe(401);
    const second = await w.open(w.robin.key);
    minutes(15);
    await registry.setApplicationPolicy(db.operator, "demo", DEMO);
    expect(await read(reference)).toBe(401);
    expect(await read(second.reference)).toBe(401);
  });

  test("an application reaches only its own session", async () => {
    const demo = await w.open(w.robin.key);
    for (const what of ["", "/activity", "/end"])
      expect((await session(demo.reference, what, "other")).status).toBe(401);
    expect(await read(demo.reference)).toBe("allow");
    const other = await w.open(w.robin.key, "other", demo.session);
    expect((await session(other.reference, "/end", "other")).status).toBe(200);
    expect(await read(other.reference, "other")).toBe(401);
    expect(await read(demo.reference)).toBe("allow");
    expect(await ssoLive(demo.session)).toBe(true);
  });

  test("impossible limits and unknown requirements are refused at registration", async () => {
    const bad: object[] = [
      { ...DEMO, idleMinutes: 0 },
      { ...DEMO, idleMinutes: 601 },
      { ...DEMO, absoluteMinutes: 60 * 24 * 31 },
      { ...DEMO, maxAuthenticationAgeMinutes: 0 },
      { ...DEMO, methods: ["hardware"] as never },
      { ...DEMO, devicePosture: "managed" },
    ];
    for (const [i, policy] of bad.entries()) {
      const definition = { clientId: `bad-${i}`, name: "Bad", resources: [], actions: {}, policy };
      const attempt = registry.registerApplication(db.operator, definition as never);
      expect(await outcome(attempt), JSON.stringify(policy)).toBe("invalid_input");
    }
  });
});

describe("S06 central revocation does not depend on idle limits", () => {
  const idle = async () => {
    const opened = await w.open(w.robin.key);
    minutes(45);
    expect(await ssoLive(opened.session)).toBe(false);
    expect(await read(opened.reference)).toBe("allow");
    return opened;
  };

  test("signing out", async () => {
    const { session: sso, reference } = await idle();
    await endSession(db.runtime, sso);
    expect(await read(reference)).toBe(401);
    expect(await outcome(endSession(db.runtime, sso))).toBe("invalid_session");
  });

  test("ending it from another browser, where it is still listed", async () => {
    const { reference } = await idle();
    const elsewhere = await people(db).login(w.robin.key);
    const view = await resolveSession(db.runtime, elsewhere);
    if (!view) throw new Error("not signed in");
    const listed = await listSessions(db.runtime, view);
    expect(listed).toHaveLength(2);
    const old = listed.find((entry) => !entry.current);
    expect(old?.applications).toEqual(["Demo"]);
    await endSession(db.runtime, elsewhere, old?.id);
    expect(await read(reference)).toBe(401);
  });

  for (const next of ["suspended", "removed"] as const)
    test(`the person being ${next}`, async () => {
      const { reference } = await idle();
      await takeOutOfService(db.runtime, w.boss.id, w.robin.id, next);
      expect(await read(reference)).toBe(401);
    });

  test("owner recovery", async () => {
    const { reference } = await w.open(w.boss.key);
    minutes(45);
    expect(await read(reference)).toBe("allow");
    await recoverOwner(db.operator, "owner@example.test", "Both keys lost");
    expect(await read(reference)).toBe(401);
  });

  test("a raised session epoch alone", async () => {
    const { reference } = await idle();
    await db.root`UPDATE iam.principals SET session_epoch = session_epoch + 1 WHERE id = ${w.robin.id}`;
    expect(await read(reference)).toBe(401);
  });

  test("the key that opened the application, even after signing in with another", async () => {
    const { login, stepUp } = people(db);
    const first = await w.open(w.robin.key);
    // A second key, added through the real ceremony.
    const spare = new SoftAuthenticator();
    const proven = await stepUp(first.session, w.robin.key, { purpose: "add_key" });
    await people(db).enroll(proven, spare);
    minutes(45);
    const renewed = await login(spare, proven);
    const second = await w.open(spare, "demo", renewed);
    const [row] = await db.root`SELECT c.id FROM iam.credentials c
      WHERE principal_id = ${w.robin.id} ORDER BY created_at LIMIT 1`;
    const ready = await stepUp(renewed, spare, { purpose: "revoke_key", credentialId: row.id });
    await revokeCredential(db.runtime, ready, row.id);
    expect(await read(first.reference)).toBe(401);
    expect(await read(second.reference)).toBe("allow");
  });
});

describe("S07 authentication context", () => {
  const evidence = async (reference: string) => (await session(reference)).json.authentication;

  test("a new login renews the SSO session and leaves other applications their evidence", async () => {
    const first = await w.open(w.robin.key);
    minutes(5);
    const renewed = await people(db).login(w.robin.key, first.session);
    const seen = await resolveSession(db.runtime, renewed);
    if (!seen) throw new Error("no session");
    const [listed] = await listSessions(db.runtime, seen);
    expect(listed?.createdAt).toEqual(db.clock.now());
    const second = await w.open(w.robin.key, "demo", renewed);
    const old = { time: "2030-01-01T00:00:00.000Z", acr: "urn:sso:assurance:passkey-verified" };
    expect(await evidence(first.reference)).toEqual({ ...old, amr: ["pop", "user"] });
    expect((await evidence(second.reference)).time).toBe("2030-01-01T00:05:00.000Z");
    // One browser, one session. The identifier rotated.
    expect(await ssoLive(first.session)).toBe(false);
    const [{ n }] = await db.root`SELECT count(*)::int AS n FROM iam.sessions
      WHERE principal_id = ${w.robin.id} AND kind = 'login'`;
    expect(n).toBe(1);
    await endSession(db.runtime, renewed);
    expect([await read(first.reference), await read(second.reference)]).toEqual([401, 401]);
  });

  test("another person signing in ends the previous person's session", async () => {
    const first = await w.open(w.robin.key);
    await people(db).login(w.boss.key, first.session);
    expect(await read(first.reference)).toBe(401);
  });

  test("an ended session is never renewed", async () => {
    const first = await w.open(w.robin.key);
    await endSession(db.runtime, first.session);
    const next = await people(db).login(w.robin.key, first.session);
    expect(await ssoLive(next)).toBe(true);
    expect(await read(first.reference)).toBe(401);
  });

  test("a sensitive change offered before the SSO session went idle can still be verified", async () => {
    const { session: sso, reference } = await w.open(w.robin.key);
    minutes(45);
    const body = {
      session: reference,
      action: "deploy",
      resourceId: w.staging,
      change: { v: "1" },
    };
    const { operation } = (await call("check", body)).json;
    const renewed = await people(db).login(w.robin.key, sso);
    await people(db).stepUp(renewed, w.robin.key, { purpose: "operation", operationId: operation });
    expect((await call("operations", { ...body, operation })).json.decision).toBe("allow");
  });

  test("applications can read limits and evidence without extending anything", async () => {
    const { reference } = await w.open(w.robin.key);
    minutes(30);
    const { json } = await session(reference);
    expect(json).toEqual({
      authentication: {
        time: "2030-01-01T00:00:00.000Z",
        acr: "urn:sso:assurance:passkey-verified",
        amr: ["pop", "user"],
      },
      idleExpiresAt: "2030-01-01T02:00:00.000Z",
      expiresAt: "2030-01-01T10:00:00.000Z",
    });
  });
});

describe("the application catalog", () => {
  const entry = (clientId: string, change: object = {}) => ({
    clientId,
    name: { demo: "Demo", other: "Other" }[clientId] ?? clientId,
    policy: clientId === "demo" ? DEMO : OTHER,
    resources: (clientId === "demo" ? ["staging", "production"] : ["elsewhere"]).map((key) => ({
      kind: "project",
      key,
      label: key,
    })),
    actions: { project: ["read", "deploy"] },
    ...change,
  });
  const listed = (...ids: string[]) =>
    ids.map((clientId) => ({ clientId, state: "enabled" as const }));
  const apply = (entries: object[], configured = ["demo", "other"]) =>
    registry.applyCatalog(db.operator, listed(...configured), entries).then(
      (results) => results.map((result) => result.change),
      (error) => (error.name === "CatalogError" ? error.message : `unexpected ${error}`),
    );

  test("an entry that is wrong in itself changes nothing", async () => {
    const idle = () => db.root`SELECT client_id, session_idle_minutes FROM iam.applications
      ORDER BY client_id`;
    const before = await idle();
    const project = { project: ["read", "deploy"] };
    const thirds = [
      entry("third", { resources: [], actions: { iam: ["read"] } }),
      entry("third", { resources: [{ kind: "file", key: "x", label: "x" }], actions: project }),
    ];
    for (const third of thirds) {
      const catalog = [entry("demo", { policy: OTHER }), third, entry("other")];
      expect(await apply(catalog, ["demo", "third", "other"])).toContain("third:");
      expect(await idle()).toEqual(before);
    }
  });

  test("a new application that wants a resource of another is left out alone", async () => {
    const [taken] = await db.root`SELECT r.id, r.application_id FROM iam.resources r
      WHERE kind = 'project' LIMIT 1`;
    const third = entry("third", {
      resources: [{ id: taken.id, kind: "project", key: "x", label: "x" }],
      actions: { project: ["read", "deploy"] },
    });
    const catalog = [entry("demo", { policy: OTHER }), third, entry("other")];
    expect(await apply(catalog, ["demo", "third", "other"])).toEqual([
      "policy changed",
      expect.stringContaining("belongs to another one"),
      "unchanged",
    ]);
    expect(await db.count("applications", "client_id = 'third'")).toBe(0);
    const [still] = await db.root`SELECT application_id FROM iam.resources WHERE id = ${taken.id}`;
    expect(still.application_id).toBe(taken.application_id);
  });

  test("an application that is taken out of use no longer needs to be listed", async () => {
    expect(await apply([entry("demo")], ["demo"])).toContain("other is registered but not listed");
    await disableApplication(db.operator, "other");
    expect(await apply([entry("demo")], ["demo"])).toEqual(["unchanged"]);
  });

  test("registers what is new, applies changed policies and repeats safely", async () => {
    const third = entry("third", { resources: [], policy: { maxAuthenticationAgeMinutes: 15 } });
    const all = [entry("demo"), entry("other"), third];
    const configured = ["demo", "other", "third"];
    expect(await apply(all, configured)).toEqual(["unchanged", "unchanged", "registered"]);
    expect(await apply(all, configured)).toEqual(["unchanged", "unchanged", "unchanged"]);
    const shorter = [entry("demo", { policy: OTHER }), entry("other"), third];
    expect(await apply(shorter, configured)).toEqual(["policy changed", "unchanged", "unchanged"]);
  });

  test("O05 only the catalog makes a nonce optional, on the record, and changes it back", async () => {
    const nonce = async () =>
      (await db.root`SELECT nonce FROM iam.applications WHERE client_id = 'demo'`)[0].nonce;
    const last = async () =>
      (
        await db.root`SELECT event_type AS type, details->'policy' AS policy FROM iam.audit_events
          ORDER BY sequence DESC LIMIT 1`
      )[0];
    expect(await nonce()).toBe("required");
    const both = [entry("demo", { nonce: "optional" }), entry("other")];
    expect(await apply(both)).toEqual(["policy changed", "unchanged"]);
    expect(await apply(both)).toEqual(["unchanged", "unchanged"]);
    expect(await nonce()).toBe("optional");
    expect(await last()).toMatchObject({
      type: "application.policy_changed",
      policy: expect.arrayContaining(["nonce=optional"]),
    });
    // A change of something else says what still holds.
    await registry.setApplicationPolicy(db.operator, "demo", DEMO);
    expect(await nonce()).toBe("optional");
    expect((await last()).policy).toContain("nonce=optional");
    expect(await apply([entry("demo"), entry("other")])).toEqual(["policy changed", "unchanged"]);
    expect(await nonce()).toBe("required");
    expect((await last()).policy).toContain("nonce=required");
    expect(await apply([entry("demo", { nonce: "never" }), entry("other")])).toContain(
      "Invalid catalog",
    );
    const third = entry("third", { resources: [], nonce: "optional" });
    const configured = ["demo", "other", "third"];
    expect(await apply([entry("demo"), entry("other"), third], configured)).toContain("registered");
    expect((await last()).policy).toContain("nonce=optional");
  });

  test("O06 only the catalog lets a sign-in repeat a challenge, and only without a nonce", async () => {
    const both = (change: object) => [entry("demo", change), entry("other")];
    const last = async () =>
      (
        await db.root`SELECT details->'policy' AS policy FROM iam.audit_events
          ORDER BY sequence DESC LIMIT 1`
      )[0].policy;
    const wanted = { nonce: "optional", challenge: "session" };
    expect(await apply(both(wanted))).toEqual(["policy changed", "unchanged"]);
    expect(await last()).toContain("challenge=session");
    expect(await apply(both(wanted))).toEqual(["unchanged", "unchanged"]);
    await registry.setApplicationPolicy(db.operator, "demo", DEMO);
    expect(await last()).toContain("challenge=session");
    const refused = "demo: challenge session goes only with nonce: optional";
    expect(await apply(both({ challenge: "session" }))).toContain(refused);
    expect(await apply(both({}))).toEqual(["policy changed", "unchanged"]);
    expect(await last()).toContain("challenge=once");
    for (const sql of [db.root, db.operator.sql])
      await expect(
        sql`UPDATE iam.applications SET challenge = 'session' WHERE nonce = 'required'`,
      ).rejects.toThrow("repeated_only_without_nonce");
    await expect(db.runtime.sql`UPDATE iam.applications SET challenge = 'session'`).rejects.toThrow(
      "permission denied",
    );
  });

  test("O05 the portal always has to send a nonce", async () => {
    const portal = (change: object = {}) => ({ ...PORTAL, ...change });
    const configured = ["demo", "other", "admin"];
    const withPortal = (change?: object) =>
      apply([entry("demo"), entry("other"), portal(change)], configured);
    const refused = "admin: nonce the portal always needs a nonce";
    expect(await withPortal({ nonce: "optional" })).toContain(refused);
    expect(await withPortal()).toContain("registered");
    expect(await withPortal({ nonce: "optional" })).toContain(refused);
    expect(await withPortal({ nonce: "required" })).toEqual(Array(3).fill("unchanged"));
    for (const sql of [db.root, db.operator.sql])
      await expect(
        sql`UPDATE iam.applications SET nonce = 'optional' WHERE client_id = 'admin'`,
      ).rejects.toThrow("administration_needs_nonce");
    await expect(db.runtime.sql`UPDATE iam.applications SET nonce = 'optional'`).rejects.toThrow(
      "permission denied",
    );
  });

  test("refuses to run when catalog, configuration and registry disagree", async () => {
    expect(await apply([entry("demo")])).toContain("other is not in the catalog");
    expect(await apply([entry("demo")], ["demo"])).toContain("other is registered but not listed");
    expect(await apply([entry("demo"), entry("other"), entry("new")])).toContain(
      "new is not in the configuration",
    );
    const moved = entry("demo", { resources: [] });
    expect(await apply([moved, entry("other")])).toContain(
      "the resource project production is registered but missing here",
    );
    expect(
      await apply([entry("demo", { policy: { posture: "managed" } }), entry("other")]),
    ).toContain("Invalid catalog");
    // A line break would look like one more right where an owner confirms.
    expect(await apply([entry("demo", { name: "Demo\nOther" }), entry("other")])).toContain(
      "Invalid catalog",
    );
  });

  test("refuses every difference it would not apply", async () => {
    const other = entry("other");
    for (const [name, change] of Object.entries({
      "another action": { actions: { project: ["read", "deploy", "destroy"] } },
      "an action less": { actions: { project: ["read"] } },
      "another name": { name: "Renamed" },
      "another label": {
        resources: ["staging", "production"].map((key) => ({ kind: "project", key, label: "New" })),
      },
    })) {
      // Those that share a kind have to list the same actions.
      const shared = "actions" in change ? entry("other", change) : other;
      expect(await apply([entry("demo", change), shared]), name).toContain("demo: ");
    }
    await disableApplication(db.operator, "demo");
    expect(await apply([entry("demo", { name: "Renamed" }), other])).toEqual([
      expect.stringContaining("disabled by an operator, so nothing changed"),
      "unchanged",
    ]);
  });

  test("only the offline role can apply it", async () => {
    const attempt = registry.applyCatalog(db.runtime, listed("demo", "other", "third"), [
      entry("demo"),
      entry("other"),
      entry("third", { resources: [] }),
    ]);
    await expect(attempt).rejects.toThrow("permission denied");
  });
});
