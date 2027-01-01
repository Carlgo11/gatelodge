import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  applyOperation,
  check,
  openApplication,
  type Policy,
  recordApplicationActivity,
} from "../../apps/iam/src/access.ts";
import { listPeople } from "../../apps/iam/src/directory.ts";
import { disableApplication, enableApplication } from "../../apps/iam/src/lifecycle.ts";
import { showMyApps } from "../../apps/iam/src/myself.ts";
import { signInWithPassword } from "../../apps/iam/src/passwords.ts";
import {
  openWithMethods,
  registerApplication,
  setApplicationPolicy,
} from "../../apps/iam/src/registry.ts";
import type { SignalSource } from "../../apps/iam/src/signals.ts";
import { LOGIN_SITE } from "./authenticator.ts";
import { freshDatabase, outcome } from "./database.ts";
import { people, vault } from "./people.ts";
import { PORTAL, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  await w.group(
    "operators",
    [
      ["application.open", w.demo.admission],
      ["project.read", w.staging],
      ["project.deploy", w.staging],
    ],
    [[w.robin.id]],
  );
});
afterEach(() => db.close());

const read = () => ({ action: "read", resourceId: w.staging });
const deploy = () => ({ action: "deploy", resourceId: w.staging, change: { version: "1.2.3" } });
const ask = async (reference: string, policy: Policy = w.policy, target = read()) =>
  (await check(db.runtime, policy, "demo", reference, target)).outcome;
const lastSignals = async () =>
  (
    await db.root`SELECT details->'signals' AS signals FROM iam.audit_events
      WHERE event_type = 'access.decided' ORDER BY sequence DESC LIMIT 1`
  )[0].signals;
/** Robin asks to deploy and verifies with the passkey for exactly that. */
async function verified() {
  const { session, reference } = await w.open(w.robin.key);
  const decision = await check(db.runtime, w.policy, "demo", reference, deploy());
  if (decision.outcome !== "step_up") throw new Error(decision.outcome);
  const { operation } = decision;
  const target = { purpose: "operation", operationId: operation } as const;
  const rotated = await people(db).stepUp(session, w.robin.key, target);
  const apply = (policy = w.policy) =>
    applyOperation(db.runtime, policy, "demo", reference, operation, deploy());
  return { session: rotated, reference, apply };
}
const applied = () => db.count("operations", "applied_at IS NOT NULL");
const spent = () => db.count("ceremonies", "purpose = 'operation' AND proof_used_at IS NOT NULL");

describe("X01 a faulty signal source", () => {
  type Answer = Awaited<ReturnType<SignalSource["read"]>>;
  const declared = {
    name: "country",
    provider: "Test",
    maxAgeSeconds: 60,
    attributes: {
      code: { type: "text" },
      seen: { type: "texts", optional: true },
      distance: { type: "number", optional: true },
      note: { type: "text", optional: true },
    },
  } as const;
  const source = (answer: () => unknown, age = 0): SignalSource => ({
    ...declared,
    read: async ({ now }) =>
      ({ observedAt: new Date(now.getTime() - age * 1000), facts: answer() }) as Answer,
  });
  /** Everything needs to come from Sweden. */
  const inSweden = (...sources: SignalSource[]): Policy => ({
    revision: "r1",
    digest: "expected",
    sources,
    evaluator: async ({ signals }) =>
      (signals.country as { code?: string } | undefined)?.code === "SE" ? "allow" : "deny",
  });

  test("an answer of the wrong shape or size is left out", async () => {
    const { reference } = await w.open(w.robin.key);
    expect(await ask(reference, inSweden(source(() => ({ code: "SE", seen: ["a"] }))))).toBe(
      "allow",
    );
    const answers: Record<string, unknown> = {
      text: "SE",
      "a list": Object.assign(["SE"], { code: "SE" }),
      "a nested fact": { code: "SE", from: { header: "x" } },
      "a mixed list": { code: "SE", seen: ["a", 1] },
      "a number that is none": { code: "SE", distance: Number.NaN },
      "a date": { code: "SE", at: new Date() },
      "a missing fact": { seen: ["a"] },
      "a fact nobody declared": { code: "SE", at: "home" },
      "another type than declared": { code: "SE", distance: "12" },
      "too much": { code: "SE", note: "x".repeat(100_000) },
      "too many facts": {
        code: "SE",
        ...Object.fromEntries(Array.from({ length: 5000 }, (_, i) => [`f${i}`, i])),
      },
    };
    for (const [name, answer] of Object.entries(answers)) {
      expect(await ask(reference, inSweden(source(() => answer))), name).toBe("deny");
      expect(await lastSignals(), name).toEqual(["now", "local", "signIn"]);
    }
  });

  test("X02 an observation that is too old, from the future or without a time is left out", async () => {
    const { reference } = await w.open(w.robin.key);
    const known = () => ({ code: "SE" });
    for (const [age, decision] of [
      [60, "allow"],
      [61, "deny"],
      // A source may look after the moment the question is about.
      [-0.4, "allow"],
      [-5, "deny"],
    ] as const)
      expect(await ask(reference, inSweden(source(known, age))), `${age}`).toBe(decision);
    for (const answer of [known(), { facts: known() }, { observedAt: "now", facts: known() }]) {
      const untimed = { ...declared, read: async () => answer as unknown as Answer };
      expect(await ask(reference, inSweden(untimed)), JSON.stringify(answer)).toBe("deny");
    }
  });

  test("a flood from one source does not stop decisions that need nothing from it", async () => {
    const { reference } = await w.open(w.robin.key);
    const flood = source(() => ({ code: "x".repeat(20_000_000) }));
    expect(await ask(reference, { ...w.policy, sources: [flood] })).toBe("allow");
  });

  test("a right answer that comes too late does not count, not even while the policy is asked", async () => {
    const { reference } = await w.open(w.robin.key);
    const late: SignalSource = {
      ...declared,
      read: ({ now }) => Bun.sleep(600).then(() => ({ observedAt: now, facts: { code: "SE" } })),
    };
    const policy = inSweden(late);
    const patient: Policy = {
      ...policy,
      evaluator: async (input) => {
        await Bun.sleep(300);
        return policy.evaluator(input);
      },
    };
    expect(await ask(reference, patient)).toBe("deny");
  });

  test("without it no application opens and no better evidence is asked for", async () => {
    const { session, reference } = await w.open(w.robin.key);
    // Old enough for a new sign-in to be offered, if that could help.
    db.clock.advance(2 * 60_000);
    const known = await db.count("rp_sessions");
    const broken = source(() => {
      throw new Error("down");
    });
    for (const sources of [[], [broken]]) {
      const policy = inSweden(...sources);
      const opened = await openApplication(db.runtime, policy, session, "demo");
      expect(opened).toEqual({ decision: { id: expect.any(String), outcome: "deny" } });
      expect(await ask(reference, policy, deploy())).toBe("deny");
    }
    expect(await db.count("rp_sessions")).toBe(known);
    expect(await db.count("operations")).toBe(0);
  });

  test("turned off after a passkey confirmed a change, it leaves the change undone", async () => {
    const { apply } = await verified();
    expect((await apply(inSweden())).outcome).toBe("deny");
    expect([await applied(), await spent()]).toEqual([0, 0]);
    expect((await apply(inSweden(source(() => ({ code: "SE" }))))).outcome).toBe("allow");
  });
});

test("X01 a policy evaluator that answers anything but allow gives nothing", async () => {
  const { session, reference, apply } = await verified();
  const known = await db.count("rp_sessions");
  const answers = [true, "ALLOW", { effect: "allow" }, undefined];
  const evaluators = [
    ...answers.map((answer) => async () => answer),
    async () => {
      throw new TypeError("broken");
    },
  ] as Policy["evaluator"][];
  for (const evaluator of evaluators) {
    const policy = { revision: "r1", digest: "expected", evaluator };
    const open = async () =>
      (await openApplication(db.runtime, policy, session, "demo")).decision.outcome;
    for (const attempt of [
      () => ask(reference, policy),
      () => ask(reference, policy, deploy()),
      async () => (await apply(policy)).outcome,
      open,
    ])
      expect(await attempt().catch((error) => error.name)).toMatch(/^(deny|TypeError)$/);
  }
  expect([await applied(), await spent()]).toEqual([0, 0]);
  expect(await db.count("rp_sessions")).toBe(known);
  expect(await db.count("operations")).toBe(1);
});

describe("X01 evidence this build cannot judge", () => {
  // As a later or changed build could have left it behind.
  const LOOSE = `ALTER TABLE iam.authentication_events
      DROP CONSTRAINT authentication_events_method_check,
      DROP CONSTRAINT authentication_events_user_verified_check;
    ALTER TABLE iam.credentials DROP CONSTRAINT credentials_kind_check,
      DROP CONSTRAINT credentials_shape`;
  beforeEach(async () => {
    await db.root.unsafe(LOOSE);
  });

  for (const [name, change] of [
    ["a method it does not know", "method = 'retina'"],
    ["a check with another meaning", "assurance_version = 0"],
    ["a passkey without user verification", "user_verified = false"],
  ])
    test(`${name} opens nothing and satisfies no privileged check`, async () => {
      await registerApplication(db.operator, PORTAL);
      const portal = await w.open(w.boss.key, "admin");
      const { session, reference, apply } = await verified();
      expect(await outcome(listPeople(db.runtime, portal.reference))).toBe("succeeded");
      // The application lists the method, so only the evidence itself stands in the way.
      await db.force(`UPDATE iam.authentication_events SET ${change};
        UPDATE iam.applications SET allowed_methods = '{passkey,retina}' WHERE client_id = 'demo'`);
      db.clock.advance(60_000);
      const sessions = () =>
        db.root`SELECT id, idle_expires_at, revoked_at FROM iam.rp_sessions ORDER BY id`;
      const before = await sessions();

      const { stepUp } = people(db);
      const attempts: Record<string, () => Promise<unknown>> = {
        portal: () => listPeople(db.runtime, portal.reference),
        "a change in the portal": () => stepUp(portal.session, w.boss.key, { purpose: "add_key" }),
        "step-up": () => stepUp(session, w.robin.key, { purpose: "add_key" }),
        "own page": () => showMyApps(db.runtime, session),
        open: () => openApplication(db.runtime, w.policy, session, "demo"),
        activity: () => recordApplicationActivity(db.runtime, "demo", reference),
      };
      for (const [what, attempt] of Object.entries(attempts))
        expect(await outcome(attempt()), what).toBe("invalid_session");
      for (const attempt of [() => ask(reference), apply])
        await expect(attempt()).rejects.toThrow("Unknown authentication event");
      expect(await sessions()).toEqual(before);
      expect([await applied(), await spent()]).toEqual([0, 0]);

      // A new passkey check is all it takes.
      const again = await people(db).login(w.robin.key, session);
      expect(await ask((await w.open(w.robin.key, "demo", again)).reference)).toBe("allow");
    });

  test("a credential of another kind does not sign in as a passkey", async () => {
    await db.force(
      `UPDATE iam.credentials SET kind = 'retina' WHERE principal_id = '${w.robin.id}'`,
    );
    expect(await outcome(people(db).login(w.robin.key))).toBe("invalid_credential");
  });
});

test("X01 an application cannot come back with a method that was turned off", async () => {
  await setApplicationPolicy(db.operator, "demo", { methods: ["passkey", "password"] });
  const sam = await people(db).passwordPerson(w.boss.id, "sam");
  await w.group(
    "sams",
    [
      ["application.open", w.demo.admission],
      ["project.read", w.staging],
    ],
    [[sam.id]],
  );
  const code = sam.app.code(db.clock.now());
  const input = { email: sam.email, password: "correct horse battery", code };
  const { session } = await signInWithPassword(db.runtime, LOGIN_SITE, vault, input);
  const { decision, reference = "" } = await openApplication(db.runtime, w.policy, session, "demo");
  expect(decision.outcome).toBe("allow");

  await disableApplication(db.operator, "demo");
  // Passwords are turned off now, and nothing stops the start.
  expect((await openWithMethods(db.runtime, ["passkey"])).closed).toEqual([]);
  const configured = [
    { clientId: "demo", state: "enabled" },
    { clientId: "other", state: "enabled" },
  ] as const;
  // The file still accepts passwords, as the database does.
  const project = (key: string) => ({ kind: "project", key, label: key });
  const actions = { project: ["read", "deploy"] };
  const demo = {
    ...{ clientId: "demo", name: "Demo", actions },
    policy: { methods: ["passkey", "password"] },
  };
  const catalog = [
    { ...demo, resources: ["staging", "production"].map(project) },
    { clientId: "other", name: "Other", resources: [project("elsewhere")], actions },
  ];
  const settings = { configured, catalog, methods: ["passkey"] as const };
  await expect(enableApplication(db.operator, settings, "demo")).rejects.toThrow(
    "password is not turned on",
  );
  expect(await ask(reference)).toBe("deny");
});
