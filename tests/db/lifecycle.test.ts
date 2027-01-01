import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { cp, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applyOperation, openApplication } from "../../apps/iam/src/access.ts";
import { applyChange, describeOperation, prepareChange } from "../../apps/iam/src/changes.ts";
import type { Configured } from "../../apps/iam/src/config.ts";
import {
  listApplications,
  listChoices,
  showApplication,
  showPerson,
} from "../../apps/iam/src/directory.ts";
import { addGrant, giveDirectly } from "../../apps/iam/src/groups.ts";
import {
  applyApplications,
  disableApplication,
  enableApplication,
  planApplications,
  planChanges,
  removeApplication,
  unfinishedApplications,
} from "../../apps/iam/src/lifecycle.ts";
import { migrate } from "../../apps/iam/src/migrate.ts";
import { showMyApps } from "../../apps/iam/src/myself.ts";
import type { ApplicationState } from "../../apps/iam/src/operator-answers.ts";
import { operatorAnswer } from "../../apps/iam/src/operator-answers.ts";
import {
  applyCatalog,
  openWithMethods,
  registerApplication,
  setApplicationPolicy,
} from "../../apps/iam/src/registry.ts";
import type { Context } from "../../apps/iam/src/runtime.ts";
import { readStatus } from "../../apps/iam/src/status.ts";
import { config } from "./browser.ts";
import { connect, freshDatabase, letIn, outcome } from "./database.ts";
import { people } from "./people.ts";
import { callService } from "./service.ts";
import { undoOf } from "./undo.ts";
import { command, PORTAL, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  await registerApplication(db.operator, PORTAL);
});
afterEach(() => db.close());

const MIGRATIONS = join(import.meta.dir, "../../migrations/iam");
const project = (key: string, label = key) => ({ kind: "project", key, label });
const actions = { project: ["read", "deploy"] };
const demo = (change: object = {}) => ({
  ...{ clientId: "demo", name: "Demo", actions },
  resources: [project("staging"), project("production")],
  ...change,
});
const other = (change: object = {}) => ({
  ...{ clientId: "other", name: "Other", actions, resources: [project("elsewhere")] },
  ...change,
});
const states = (all: Partial<Record<string, ApplicationState>> = {}): Configured[] =>
  Object.entries({ demo: "enabled", other: "enabled", admin: "enabled", ...all } as const).map(
    ([clientId, state = "enabled"]) => ({ clientId, state }),
  );
/** What the files say. A state is written into both, as the chart does. */
const settings = (all: Partial<Record<string, ApplicationState>> = {}, more: object[] = []) => ({
  configured: states(all),
  catalog: [demo(), other(), ...more, PORTAL].map((entry) => {
    const state = all[(entry as { clientId: string }).clientId];
    return state ? { ...entry, state } : entry;
  }),
  methods: ["passkey"] as const,
});
const register = ({ configured, catalog }: ReturnType<typeof settings>) =>
  applyCatalog(db.operator, configured, catalog);
const changeOf = async (clientId: string, from: Promise<{ clientId: string; change: string }[]>) =>
  (await from).find((one) => one.clientId === clientId)?.change;
const refusal = (attempt: Promise<unknown>) =>
  attempt.then(
    () => "succeeded",
    (error) => (error?.name === "CatalogError" ? error.message : `${error?.code ?? error}`),
  );
const stateOf = async (clientId: string) => {
  const all = await planApplications(db.operator, settings());
  return all.find((one) => one.clientId === clientId)?.database;
};
/** Robin and the owner in both applications. Robin also has one right directly. */
async function used() {
  const team = await w.group(
    "everyone",
    [
      ["application.open", w.demo.admission],
      ["application.open", w.other.admission],
      ["project.deploy", w.staging],
      ["project.read", w.elsewhere],
    ],
    [[w.robin.id], [w.boss.id]],
  );
  await db.runtime.sql.begin(async (tx) => {
    await giveDirectly(tx, w.start, w.boss.id, {
      principalId: w.robin.id,
      rights: [{ permission: "project.read", resourceId: w.staging, validFrom: w.start }],
      access: ["Demo, staging: read"],
      reason: "Synthetic assignment",
      validFrom: w.start,
    });
  });
  const { session, reference } = await w.open(w.robin.key);
  const { reference: elsewhere } = await w.open(w.robin.key, "other", session);
  return { team, session, reference, elsewhere };
}
const asking = (context: Context, reference: string, app: "demo" | "other" = "demo") => {
  const call = callService(context, w.policy);
  const resourceId = app === "demo" ? w.staging : w.elsewhere;
  return call("check", { session: reference, action: "read", resourceId }, `${app}-service`);
};
const decisionOf = async (...given: Parameters<typeof asking>) => {
  const { status, json } = await asking(...given);
  return status === 200 ? json.decision : status;
};

describe("U2-6 settings and database both have to say enabled", () => {
  const closed: [string, readonly string[]][] = [
    [
      "removed",
      letIn({ clientId: "demo", state: "removed" }, { clientId: "other", state: "enabled" }),
    ],
    [
      "disabled",
      letIn({ clientId: "demo", state: "disabled" }, { clientId: "other", state: "enabled" }),
    ],
    ["missing", letIn({ clientId: "other", state: "enabled" })],
  ];
  for (const [name, open] of closed)
    test(`${name} in the settings: every way in is closed at once, in this application only`, async () => {
      const { session, reference, elsewhere } = await used();
      const context = { ...db.runtime, open };
      expect(await decisionOf(db.runtime, reference)).toBe("allow");

      expect(await decisionOf(context, reference)).not.toBe("allow");
      expect(await decisionOf(context, elsewhere, "other")).toBe("allow");
      const call = callService(context, w.policy);
      const about = { session: reference };
      expect((await call("session", about)).status).not.toBe(200);
      expect((await call("session/activity", about)).status).not.toBe(200);
      const opened = await openApplication(context, w.policy, session, "demo");
      expect([opened.decision.outcome, opened.reference]).toEqual(["deny", undefined]);
      const [last] = await db.root`SELECT reason_code AS reason FROM iam.audit_events
        ORDER BY sequence DESC LIMIT 1`;
      expect(last.reason).toBe("application_disabled");
      const mine = await showMyApps(context, session);
      expect(JSON.stringify(mine)).not.toContain("Demo");
      expect(JSON.stringify(mine)).toContain("Other");
      // The settings are all there is against it.
      expect(await decisionOf(db.runtime, reference)).toBe("allow");
    });

  test("the portal works without an entry, and shows what is closed", async () => {
    await used();
    const context = { ...db.runtime, open: letIn() };
    const session = await people(db).login(w.boss.key);
    const { decision } = await openApplication(context, w.policy, session, "admin");
    expect(decision.outcome).toBe("allow");
    const { reference } = await w.open(w.boss.key, "admin");
    const all = await listApplications(context, reference);
    expect(all.map(({ clientId, enabled, people }) => [clientId, enabled, people])).toEqual(
      expect.arrayContaining([
        ["demo", false, 0],
        ["other", false, 0],
      ]),
    );
    expect(await showApplication(context, reference, "demo")).toMatchObject({ enabled: false });
    const person = await showPerson(context, reference, w.robin.id);
    expect(JSON.stringify(person)).not.toContain('"enabled":true');
    // A change of access still can be made, and does not claim that it opens anything.
    const made = await prepareChange(context, reference, "access.give", {
      principalId: w.robin.id,
      rights: [{ permission: "project.deploy", resourceId: w.production }],
      ...{ validFrom: null, validUntil: null, reason: "Synthetic change" },
    });
    expect(made.effects.people[0]?.gains ?? []).toEqual([]);
    expect(await outcome(applyChange(context, reference, made.id))).toBe("proof_required");
  });

  test("an operation that was asked for before can neither be confirmed nor done", async () => {
    const { session, reference } = await used();
    const target = { action: "deploy", resourceId: w.staging };
    const change = { version: "1" };
    const call = callService(db.runtime, w.policy);
    const { status, json } = await call("check", { session: reference, ...target, change });
    expect([status, json.operation]).toEqual([200, expect.any(String)]);
    const context = { ...db.runtime, open: letIn({ clientId: "demo", state: "removed" }) };
    const shown = describeOperation(db.runtime, session, json.operation);
    expect(await outcome(shown)).toBe("succeeded");
    expect(await outcome(describeOperation(context, session, json.operation))).not.toBe(
      "succeeded",
    );
    const step = { purpose: "operation", operationId: json.operation } as const;
    const closedPeople = people({ ...db, runtime: context });
    expect(await outcome(closedPeople.stepUp(session, w.robin.key, step))).toBe("not_found");
    const confirmed = await people(db).stepUp(session, w.robin.key, step);
    expect(confirmed).toBeTruthy();
    const applied = applyOperation(context, w.policy, "demo", reference, json.operation, {
      ...target,
      change,
    });
    const attempt = await applied.then(
      ({ outcome }) => outcome,
      (error) => error.code,
    );
    expect(attempt).not.toBe("allow");
  });

  test("the settings never enable what the operator disabled", async () => {
    const { reference } = await used();
    expect(await disableApplication(db.operator, "demo")).toBe("done");
    expect(await disableApplication(db.operator, "demo")).toBe("nothing");
    const answer = register(settings({}, []));
    expect(await changeOf("demo", answer)).toContain("disabled by an operator");
    expect(await changeOf("other", answer)).toBe("unchanged");
    await applyApplications(db.operator, settings());
    expect(await stateOf("demo")).toBe("disabled");
    expect(await decisionOf(db.runtime, reference)).not.toBe("allow");
  });
});

describe("U2-4 one application stops neither an upgrade nor the others", () => {
  const third = { clientId: "third", name: "Third", resources: [], actions: {} };
  const withThird = (all: Partial<Record<string, ApplicationState>> = {}) =>
    settings({ third: "enabled", ...all }, [third]);

  test("disabled by the operator, with other settings than registered", async () => {
    await disableApplication(db.operator, "demo");
    const wanted = withThird();
    wanted.catalog[0] = demo({ name: "Renamed" });
    const answer = register(wanted);
    expect(await changeOf("demo", answer)).toContain("disabled by an operator");
    expect(await changeOf("third", answer)).toBe("registered");
  });

  test("disabled in the settings: it is registered if new, and else keeps its state", async () => {
    const answer = register(withThird({ demo: "disabled", third: "disabled" }));
    expect(await changeOf("demo", answer)).toBe("unchanged");
    expect(await changeOf("third", answer)).toBe("registered");
    expect([await stateOf("demo"), await stateOf("third")]).toEqual(["enabled", "enabled"]);
    const wanted = withThird({ demo: "disabled" });
    wanted.catalog[0] = demo({ name: "Renamed", state: "disabled" });
    expect(await changeOf("demo", register(wanted))).toContain("left as it is");
    // Nor does a new one that can't be registered, because its resource belongs to another.
    const taken = { ...project("x"), id: w.staging };
    const fourth = { clientId: "fourth", name: "Fourth", state: "disabled", actions };
    const more = withThird({ fourth: "disabled" });
    more.catalog.push({ ...fourth, resources: [taken] } as never);
    expect(await changeOf("fourth", register(more))).toContain("belongs to another one");
  });

  /** Everything between the two, seen from both orders of the files. */
  const conflicting = (all: Partial<Record<string, ApplicationState>>, last: boolean) => {
    const wanted = withThird(all);
    const third = {
      ...{ clientId: "third", name: "Third", resources: [project("own")] },
      ...{ actions: { project: ["read", "erase"] }, state: all.third ?? "enabled" },
    };
    const rest = wanted.catalog.filter((one) => (one as typeof third).clientId !== "third");
    wanted.catalog = (last ? [...rest, third] : [third, ...rest]) as never;
    return wanted;
  };

  test("disabled in the settings, with other actions for a kind that others have too", async () => {
    for (const last of [false, true]) {
      const wanted = conflicting({ third: "disabled" }, last);
      // Twice, because what the first run stores is what the second one compares with.
      for (let run = 0; run < 2; run++) {
        const answer = register(wanted);
        expect(await changeOf("demo", answer)).toBe("unchanged");
        expect(await changeOf("third", answer)).toContain("lists other actions than demo");
      }
      const { result, applications } = await applyApplications(db.operator, wanted);
      expect(result).toBe("nothing");
      expect(applications.find(({ clientId }) => clientId === "third")).toMatchObject({
        database: null,
        changes: expect.arrayContaining([
          { what: expect.stringContaining("other actions than demo"), refused: true },
        ]),
      });
      await disableApplication(db.operator, "demo");
      expect(await enableApplication(db.operator, wanted, "demo")).toBe("done");
    }
  });

  test("enabling asks only whether this one fits together with those that are open", async () => {
    await disableApplication(db.operator, "demo");
    const broken = settings();
    broken.catalog[1] = other({ policy: { methods: ["passkey", "password"] } });
    expect(await enableApplication(db.operator, broken, "demo")).toBe("done");
    await disableApplication(db.operator, "demo");
    for (const last of [false, true])
      expect(
        await refusal(enableApplication(db.operator, conflicting({}, last), "demo")),
      ).toContain("lists other actions than third");
    expect(await stateOf("demo")).toBe("disabled");
  });

  test("the rules of one that is disabled in the settings still follow them", async () => {
    await setApplicationPolicy(db.operator, "demo", {
      ...{ absoluteMinutes: 1000, idleMinutes: 1000 },
    });
    const { reference } = await used();
    const wanted = settings({ demo: "disabled" });
    wanted.catalog[0] = demo({
      ...{ name: "Renamed", state: "disabled", resources: [project("staging")] },
      policy: { absoluteMinutes: 10, idleMinutes: 5 },
    });
    const said = await changeOf("demo", register(wanted));
    for (const part of ["policy changed", "left as it is", "Renamed", "production"])
      expect(said).toContain(part);
    const [row] = await db.root`SELECT name, session_absolute_minutes AS absolute,
      session_idle_minutes AS idle FROM iam.applications WHERE client_id = 'demo'`;
    expect(row).toEqual({ name: "Demo", absolute: 10, idle: 5 });
    // The file says enabled again, and what was open before follows the new limits too.
    expect(await decisionOf(db.runtime, reference)).toBe("allow");
    db.clock.advance(11 * 60_000);
    expect(await decisionOf(db.runtime, reference)).not.toBe("allow");
  });

  test("a new one that wants other actions for the kind of a closed one stops only itself", async () => {
    const wanted = withThird({ demo: "disabled", other: "disabled", fourth: "enabled" });
    for (const entry of wanted.catalog as { clientId: string; actions: object }[])
      if (entry.clientId === "third") entry.actions = { project: ["read", "erase"] };
    wanted.catalog.push({
      clientId: "fourth",
      name: "Fourth",
      resources: [],
      actions: {},
    } as never);
    const results = await register(wanted);
    expect(results.filter(({ refused }) => refused)).toEqual([
      { clientId: "third", refused: true, change: expect.stringContaining("project") },
    ]);
    expect(await changeOf("fourth", Promise.resolve(results))).toBe("registered");
    expect(await db.count("applications", "client_id = 'third'")).toBe(0);
  });

  test("a new one with a resource ID that is taken stops only itself", async () => {
    const taken = {
      ...{ clientId: "heir", name: "Heir", actions },
      resources: [{ ...project("x"), id: w.staging }],
    };
    const wanted = (all: Partial<Record<string, ApplicationState>>) => {
      const given = withThird({ ...all, heir: "enabled" });
      given.catalog.push({ ...taken, state: "enabled" } as never);
      return given;
    };
    const heir = (await register(wanted({}))).find(({ clientId }) => clientId === "heir");
    expect(heir).toMatchObject({ refused: true, change: expect.stringContaining("project x") });
    await removeApplication(db.operator, states({ demo: "removed" }), "demo");
    const results = await register(wanted({ demo: "removed" }));
    expect(results.filter(({ refused }) => refused)).toEqual([
      { clientId: "heir", refused: true, change: expect.stringContaining("project x") },
    ]);
    expect(await changeOf("third", Promise.resolve(results))).toBe("unchanged");
    expect(await db.count("applications", "client_id = 'heir'")).toBe(0);
  });

  test("disabled in the settings, with a sign-in method that is turned off", async () => {
    const wanted = withThird({ demo: "disabled" });
    wanted.catalog[0] = demo({ state: "disabled", policy: { methods: ["passkey", "password"] } });
    const answer = register(wanted);
    expect(await changeOf("third", answer)).toBe("registered");
    // It comes back only without that method.
    await disableApplication(db.operator, "demo");
    wanted.configured = states({ third: "enabled" });
    wanted.catalog[0] = demo({ policy: { methods: ["passkey", "password"] } });
    expect(await refusal(enableApplication(db.operator, wanted, "demo"))).toContain(
      "password is not turned on",
    );
  });

  test("removed in the settings, whatever else its file still says", async () => {
    const wanted = withThird({ demo: "removed", gone: "removed" });
    wanted.catalog[0] = { clientId: "demo", state: "removed", name: 7 } as never;
    wanted.catalog.push({ clientId: "gone", state: "removed" } as never);
    const answer = register(wanted);
    expect(await changeOf("third", answer)).toBe("registered");
    expect(await changeOf("demo", answer)).toContain("remove-application");
    expect(await changeOf("gone", answer)).toBe("removed");
    // Not turned off by this, and never registered.
    expect(await stateOf("demo")).toBe("enabled");
    expect(await db.count("applications", "client_id = 'gone'")).toBe(0);
  });

  test("U2-5 removed in the database but wanted again: refused, and the others go on", async () => {
    await removeApplication(db.operator, states({ demo: "removed" }), "demo");
    const results = await register(withThird());
    expect(results.filter(({ refused }) => refused)).toEqual([
      { clientId: "demo", refused: true, change: expect.stringContaining("Give it a new one") },
    ]);
    expect(await changeOf("third", Promise.resolve(results))).toBe("registered");
    expect(await stateOf("demo")).toBe("removed");
  });

  test("the two files have to agree", async () => {
    const wanted = settings({ demo: "removed" });
    expect(await refusal(applyCatalog(db.operator, states(), wanted.catalog))).toContain(
      "demo: state is another one in the configuration",
    );
  });
});

describe("applying the settings", () => {
  const changed = () => {
    const wanted = settings();
    wanted.catalog[0] = demo({
      name: "Renamed",
      policy: { idleMinutes: 5 },
      resources: [project("staging", "New"), project("production"), project("spare")],
      actions: { project: ["read", "deploy", "destroy"] },
    });
    // The action is shared by both.
    wanted.catalog[1] = other({ actions: { project: ["read", "deploy", "destroy"] } });
    return wanted;
  };

  test("the plan names an entry that the configuration lacks", async () => {
    const wanted = settings();
    wanted.catalog.push({ clientId: "stray", name: "Stray", resources: [], actions: {} } as never);
    const plan = await planApplications(db.operator, wanted);
    expect(plan.find(({ clientId }) => clientId === "stray")).toEqual({
      ...{ clientId: "stray", settings: null, database: null, openSessions: 0, grants: 0 },
      changes: expect.arrayContaining([{ what: "is not in the configuration", refused: true }]),
    });
  });

  test("the plan says what would change and changes nothing", async () => {
    await used();
    const plan = await planApplications(db.operator, changed());
    const { changes, ...rest } = plan.find(({ clientId }) => clientId === "demo") ?? {};
    expect(rest).toEqual({
      ...{ clientId: "demo", settings: "enabled", database: "enabled" },
      ...{ openSessions: 1, grants: 3 },
    });
    const said = changes?.map(({ what }) => what).join("\n");
    for (const part of [
      "Demo to Renamed",
      "project spare is added",
      "staging to New",
      "project.destroy is added",
      "idleMinutes changes",
    ])
      expect(said).toContain(part);
    expect(changes?.some(({ refused }) => refused)).toBe(false);
    expect(await planApplications(db.operator, changed())).toEqual(plan);
  });

  test("U2-1 applies only the plan that was shown", async () => {
    const { digest } = await planChanges(db.operator, changed());
    const more = changed();
    const [, demo] = more.catalog as { policy?: object }[];
    if (demo) demo.policy = { ...demo.policy, absoluteMinutes: 43_200 };
    expect(await refusal(applyApplications(db.operator, more, digest))).toContain(
      "Nothing changed",
    );
    // Whoever signs in meanwhile does not stand in the way.
    await used();
    expect((await planChanges(db.operator, changed())).digest).toBe(digest);
    expect((await applyApplications(db.operator, changed(), digest)).result).toBe("done");
    // The database is not what the plan showed any more.
    expect(await refusal(applyApplications(db.operator, changed(), digest))).toContain("plan");
  });

  test("applies names, resources and actions, on the record, and then has nothing to do", async () => {
    // Registration alone doesn't.
    expect(await refusal(register(changed()))).toContain("Nothing changed");
    const first = await applyApplications(db.operator, changed());
    expect(first.result).toBe("done");
    expect(first.applications.flatMap(({ changes }) => changes)).toEqual([]);
    expect((await applyApplications(db.operator, changed())).result).toBe("nothing");
    const [last] = await db.root`SELECT details FROM iam.audit_events
      WHERE event_type = 'application.changed' ORDER BY sequence LIMIT 1`;
    expect(last.details.changes.join()).toContain("Demo to Renamed");
    const [label] = await db.root`SELECT label FROM iam.resources WHERE id = ${w.demo.admission}`;
    expect(label.label).toBe("Renamed");
    expect(await changeOf("demo", register(changed()))).toBe("unchanged");
  });

  test("an application that can't be changed stays whole as it was, and the others go on", async () => {
    const wanted = settings();
    wanted.catalog[0] = demo({ name: "Renamed", resources: [project("staging")] });
    wanted.catalog[1] = other({ name: "Also renamed" });
    const { result, applications } = await applyApplications(db.operator, wanted);
    expect(result).toBe("done");
    const left = applications.find(({ clientId }) => clientId === "demo")?.changes ?? [];
    expect(left).toContainEqual({ refused: true, what: expect.stringContaining("production") });
    const names = await db.root`SELECT name FROM iam.applications ORDER BY client_id`;
    expect([...names].map(({ name }) => name)).toEqual(["Administration", "Demo", "Also renamed"]);
  });
});

describe("enabling again", () => {
  const strict = () => {
    const wanted = settings();
    wanted.catalog[0] = demo({ name: "Renamed", policy: { idleMinutes: 5 } });
    return wanted;
  };
  beforeEach(async () => {
    await used();
    await disableApplication(db.operator, "demo");
  });

  test("brings the rules of the settings with it, in the same transaction", async () => {
    expect(await enableApplication(db.operator, strict(), "demo")).toBe("done");
    const [row] = await db.root`SELECT name, enabled, session_idle_minutes AS idle
      FROM iam.applications WHERE client_id = 'demo'`;
    expect(row).toEqual({ name: "Renamed", enabled: true, idle: 5 });
    expect(await enableApplication(db.operator, strict(), "demo")).toBe("nothing");
  });

  test("also of one that is open already, and never says that nothing was left", async () => {
    expect(await enableApplication(db.operator, settings(), "demo")).toBe("done");
    const enabled = () => db.count("audit_events", "event_type = 'application.enabled'");
    const before = await enabled();
    const wanted = strict();
    // What can't be made is no reason to keep the older rules.
    wanted.catalog[0] = { ...wanted.catalog[0], resources: [project("staging")] } as never;
    const shown = { openSessions: 9, grants: 9 };
    expect(await enableApplication(db.operator, wanted, "demo", shown)).toBe("done");
    const [row] = await db.root`SELECT name, session_idle_minutes AS idle
      FROM iam.applications WHERE client_id = 'demo'`;
    expect(row).toEqual({ name: "Demo", idle: 5 });
    expect(await enableApplication(db.operator, wanted, "demo")).toBe("nothing");
    expect(await enabled()).toBe(before);
    wanted.catalog[0] = demo({ policy: { idleMinutes: 0 } });
    expect(await refusal(enableApplication(db.operator, wanted, "demo"))).toContain("idleMinutes");
  });

  test("is refused, and changes nothing, if that can't be", async () => {
    const missing = settings();
    missing.catalog[0] = demo({ policy: { idleMinutes: 5 }, resources: [project("staging")] });
    expect(await refusal(enableApplication(db.operator, missing, "demo"))).toContain("production");
    for (const state of ["disabled", "removed"] as const)
      expect(
        await refusal(enableApplication(db.operator, settings({ demo: state }), "demo")),
      ).toContain(`the settings say ${state}`);
    const absent = settings();
    absent.configured = absent.configured.filter(({ clientId }) => clientId !== "demo");
    expect(await refusal(enableApplication(db.operator, absent, "demo"))).toContain(
      "not in the settings",
    );
    expect(await stateOf("demo")).toBe("disabled");
    expect(await db.count("applications", "session_idle_minutes = 5")).toBe(0);
  });

  test("is refused if more comes back with it than a plan showed", async () => {
    const attempt = (openSessions: number, grants: number) =>
      refusal(enableApplication(db.operator, settings(), "demo", { openSessions, grants }));
    expect(await attempt(0, 3)).toContain("1 open sessions and 3 grants");
    expect(await attempt(1, 2)).toContain("not what was expected");
    expect(await attempt(1, 3)).toBe("succeeded");
  });
});

describe("U2-9 removing an application", () => {
  const gone = states({ demo: "removed" });
  const live = async (table: string) => {
    const by =
      table === "grants"
        ? "SELECT a.client_id FROM iam.grants x JOIN iam.resources r ON r.id = x.resource_id JOIN iam.applications a ON a.id = r.application_id"
        : "SELECT a.client_id FROM iam.rp_sessions x JOIN iam.applications a ON a.id = x.application_id";
    const rows: { client_id: string }[] = await db.root.unsafe(`${by} WHERE x.revoked_at IS NULL`);
    return rows.map(({ client_id }) => client_id).sort();
  };

  test("ends its grants, the direct ones too, and its sessions, and nothing of another", async () => {
    const { reference, elsewhere } = await used();
    expect(await live("grants")).toEqual(["demo", "demo", "demo", "other", "other"]);
    expect(await removeApplication(db.operator, gone, "demo")).toEqual({
      ...{ result: "done", sessions: 1, grants: 3 },
    });
    expect(await live("grants")).toEqual(["other", "other"]);
    expect(await live("rp_sessions")).toEqual(["other"]);
    const [event] = await db.root`SELECT event_type AS type, details, target_id AS target
      FROM iam.audit_events ORDER BY sequence DESC LIMIT 1`;
    expect(event).toMatchObject({
      type: "application.removed",
      details: { sessions: 1, grants: 3 },
    });
    expect(event.target).toBeTruthy();
    expect(await decisionOf(db.runtime, reference)).not.toBe("allow");
    expect(await decisionOf(db.runtime, elsewhere, "other")).toBe("allow");

    const before = await db.count("audit_events");
    expect((await removeApplication(db.operator, gone, "demo")).result).toBe("nothing");
    expect(await db.count("audit_events")).toBe(before);
    expect((await removeApplication(db.operator, states({ new: "removed" }), "new")).result).toBe(
      "nothing",
    );
  });

  test("only if the settings say so, and never the portal", async () => {
    await used();
    for (const configured of [states(), states({ demo: "disabled" }), []])
      expect(await refusal(removeApplication(db.operator, configured, "demo"))).toContain(
        "state: removed first",
      );
    const portal = states({ admin: "removed" });
    expect(await refusal(removeApplication(db.operator, portal, "admin"))).toContain("first");
    expect(await refusal(disableApplication(db.operator, "admin"))).toContain(
      "can't be turned off",
    );
    expect(await live("grants")).toHaveLength(5);
  });

  test("is final, also for whoever has the database role", async () => {
    await removeApplication(db.operator, gone, "demo");
    expect(await refusal(enableApplication(db.operator, settings(), "demo"))).toContain(
      "was removed",
    );
    for (const change of [
      "removed_at = NULL",
      "removed_at = NULL, enabled = true",
      "enabled = true",
      "removed_at = now()",
    ])
      for (const sql of [db.operator.sql, db.root])
        await expect(
          sql.unsafe(`UPDATE iam.applications SET ${change} WHERE client_id = 'demo'`),
        ).rejects.toThrow();
    await expect(
      db.operator
        .sql`UPDATE iam.applications SET enabled = false, removed_at = now() WHERE client_id = 'admin'`,
    ).rejects.toThrow("administration_stays");
  });

  test("nobody can be given anything in it, whichever role asks", async () => {
    const { team } = await used();
    await removeApplication(db.operator, gone, "demo");
    const grants = await db.count("grants");
    // An earlier service does not know that it was removed, and writes this.
    for (const sql of [db.runtime.sql, db.root])
      await expect(grantAgain(sql, team.groupId, w.production)).rejects.toThrow("removed");
    const [{ version }] = await db.root`SELECT version FROM iam.groups WHERE id = ${team.groupId}`;
    const on = { groupId: team.groupId, version, reason: "Synthetic", validFrom: w.start };
    const attempt = addGrant(db.runtime, command(w.boss.id), {
      ...{ ...on, permission: "project.read", resourceId: w.production },
    });
    expect(await outcome(attempt)).toBe("invalid_input");
    expect(await db.count("grants")).toBe(grants);
  });

  test("a change that was confirmed before gives nothing afterwards", async () => {
    await used();
    const { session, reference } = await w.open(w.boss.key, "admin");
    const change = await prepareChange(db.runtime, reference, "access.give", {
      principalId: w.robin.id,
      rights: [{ permission: "project.deploy", resourceId: w.production }],
      ...{ validFrom: null, validUntil: null, reason: "Synthetic change" },
    });
    const step = { purpose: "operation", operationId: change.id } as const;
    await people(db).stepUp(session, w.boss.key, step);
    await removeApplication(db.operator, gone, "demo");
    const grants = await db.count("grants");
    // The settings of this service still let it in, so the database alone is against it.
    expect(await outcome(applyChange(db.runtime, reference, change.id))).not.toBe("succeeded");
    expect(await db.count("grants")).toBe(grants);
  });

  test("the owner no longer meets it, and can give nothing in it", async () => {
    await used();
    const { reference } = await w.open(w.boss.key, "admin");
    await removeApplication(db.operator, gone, "demo");
    const context = {
      ...db.runtime,
      open: letIn({ clientId: "demo", state: "removed" }, { clientId: "other", state: "enabled" }),
    };
    expect(JSON.stringify(await listApplications(context, reference))).not.toContain("demo");
    expect(JSON.stringify(await listChoices(context, reference))).not.toContain(w.staging);
    expect(await outcome(showApplication(context, reference, "demo"))).toBe("not_found");
    const give = prepareChange(context, reference, "access.give", {
      principalId: w.robin.id,
      rights: [{ permission: "project.read", resourceId: w.staging }],
      ...{ validFrom: null, validUntil: null, reason: "Synthetic change" },
    });
    expect(await outcome(give)).not.toBe("succeeded");
  });

  test("a session being opened meanwhile does not survive it", async () => {
    const { session } = await used();
    const results = await Promise.all([
      removeApplication(db.operator, gone, "demo"),
      ...Array.from({ length: 5 }, () => openApplication(db.runtime, w.policy, session, "demo")),
    ]);
    expect(results[0].result).toBe("done");
    expect(await live("rp_sessions")).toEqual(["other"]);
  });

  test("the operator can revoke a grant and set the time, and nothing more", async () => {
    const { team } = await used();
    for (const change of [
      "UPDATE iam.grants SET valid_until = NULL",
      "UPDATE iam.grants SET resource_id = resource_id",
      "UPDATE iam.applications SET client_id = client_id",
      "DELETE FROM iam.grants",
      "DELETE FROM iam.applications",
      "SELECT sha256 FROM public.iam_migrations",
      "INSERT INTO public.iam_migrations (name, sha256) VALUES ('x', 'x')",
    ])
      await expect(db.operator.sql.unsafe(change), change).rejects.toThrow("permission denied");
    await expect(db.runtime.sql`UPDATE iam.applications SET removed_at = now()`).rejects.toThrow(
      "permission denied",
    );
    expect(team.grants).toHaveLength(4);
  });
});

test("U2-5 after an older backup a removed application is closed before any command", async () => {
  const { session, reference, elsewhere } = await used();
  const older = await freshDatabase();
  try {
    // The backup is from now. Then the application is removed, and the backup is what is left.
    await copy(db.root, older.root);
    await removeApplication(db.operator, states({ demo: "removed" }), "demo");
    const open = letIn(
      { clientId: "demo", state: "removed" },
      { clientId: "other", state: "enabled" },
    );
    // Without the file it would be open again, so the test shows what the file does.
    expect(await decisionOf(older.runtime, reference)).toBe("allow");
    const context = { ...older.runtime, open };
    expect(await decisionOf(context, reference)).not.toBe("allow");
    expect(await decisionOf(context, elsewhere, "other")).toBe("allow");
    const opened = await openApplication(context, w.policy, session, "demo");
    expect(opened.reference).toBeUndefined();
    // The start says it, and the documented step ends it for good.
    const configured = states({ demo: "removed" });
    expect(await unfinishedApplications(context, configured)).toEqual({
      ...{ removedInSettingsOnly: ["demo"], notInSettings: [], portalDisabled: false },
    });
    expect((await removeApplication(older.operator, configured, "demo")).result).toBe("done");
    expect((await unfinishedApplications(context, configured)).removedInSettingsOnly).toEqual([]);
    expect((await unfinishedApplications(context, states().slice(2))).notInSettings).toEqual([
      "other",
    ]);
  } finally {
    await older.close();
  }
});

/** A right on another resource, written past every check of the service. */
const grantAgain = (sql: typeof db.root, groupId: string, resourceId: string) =>
  sql`INSERT INTO iam.grants (id, group_id, permission_key, resource_id, kind, valid_from,
      issued_by, reason, created_at)
    SELECT gen_random_uuid(), group_id, permission_key, ${resourceId}, kind, now(), issued_by,
      reason, now() FROM iam.grants
    WHERE group_id = ${groupId} AND resource_id = ${w.staging} LIMIT 1`.execute();

/** Every row of one database into another with the same tables, as a restore does. */
async function copy(from: typeof db.root, to: typeof db.root) {
  const tables: { name: string }[] = await from`SELECT tablename AS name FROM pg_tables
    WHERE schemaname = 'iam' ORDER BY 1`;
  await to.begin(async (tx) => {
    await tx.unsafe("SET LOCAL session_replication_role = replica");
    for (const { name } of tables) {
      await tx.unsafe(`DELETE FROM iam."${name}"`);
      const columns: { name: string }[] = await from`SELECT quote_ident(attname) AS name
        FROM pg_attribute WHERE attrelid = ${`iam.${name}`}::regclass AND attnum > 0
          AND NOT attisdropped AND attgenerated = ''`;
      const list = columns.map((column) => column.name).join(", ");
      const [{ rows }] = await from.unsafe(
        `SELECT coalesce(json_agg(t), '[]')::text AS rows FROM (SELECT ${list} FROM iam."${name}") t`,
      );
      await tx.unsafe(
        `INSERT INTO iam."${name}" (${list}) OVERRIDING SYSTEM VALUE SELECT ${list} FROM json_populate_recordset(NULL::iam."${name}", $1::text::json)`,
        [rows],
      );
    }
    await tx`SELECT setval(pg_get_serial_sequence('iam.audit_events', 'sequence'),
      (SELECT max(sequence) FROM iam.audit_events))`;
  });
}

test("an installation without states goes through the new migration, and registering changes nothing", async () => {
  // A database as the version before left it, with data in it.
  const { team, session, reference } = await used();
  const newer = [
    "0024_removal.sql",
    "0025_owner_passkeys.sql",
    "0026_policy_history.sql",
    "0027_claims.sql",
    "0028_dates.sql",
    "0029_challenges.sql",
  ];
  for (const name of newer.toReversed()) await db.root.unsafe(await undoOf(name));
  // Whoever turned the portal off meant it.
  await db.root`UPDATE iam.applications SET enabled = false WHERE client_id = 'admin'`;
  // It is as it was: nothing of the new version is left in the way.
  await grantAgain(db.runtime.sql, team.groupId, w.production);
  const pending = await readStatus(db.operator, MIGRATIONS);
  expect(pending.pendingMigrations).toBe(6);
  const contents = async () => {
    const rows = await db.root`SELECT client_id, enabled, name FROM iam.applications ORDER BY 1`;
    const [counts] = await db.root`SELECT (SELECT count(*)::int FROM iam.grants) AS grants,
      (SELECT count(*)::int FROM iam.audit_events) AS events`;
    return JSON.stringify([rows, counts]);
  };
  const before = await contents();
  const [{ name }] = await db.root`SELECT current_database() AS name`;
  const migrator = await connect("iam_migrate", name, 1);
  try {
    expect(await migrate(migrator, MIGRATIONS)).toEqual(newer);
  } finally {
    await migrator.close();
  }
  expect(await contents()).toBe(before);
  // What the version before asks and writes still works.
  await db.operator.sql`UPDATE iam.applications SET enabled = true WHERE client_id = 'demo'`;
  expect(await decisionOf(db.runtime, reference)).toBe("allow");
  expect((await openApplication(db.runtime, w.policy, session, "demo")).reference).toBeTruthy();

  const kept = await contents();
  const all = [demo(), other(), PORTAL];
  const results = await applyCatalog(db.operator, states(), all);
  expect(results.map(({ change }) => change)).toEqual([
    ...["unchanged", "unchanged", expect.stringContaining("disabled by an operator")],
  ]);
  expect(await contents()).toBe(kept);
});

test("a portal that is disabled is named at the start, and opens whatever else is wrong", async () => {
  await db.root`UPDATE iam.applications SET enabled = false WHERE client_id = 'admin'`;
  await db.root`UPDATE iam.applications SET name = 'Portal' WHERE client_id = 'admin'`;
  const named = () => unfinishedApplications(db.runtime, states());
  expect(await named()).toMatchObject({ portalDisabled: true, notInSettings: [] });
  expect(await changeOf("admin", register(settings()))).toContain("disabled by an operator");
  expect((await named()).portalDisabled).toBe(true);
  const broken = settings();
  broken.catalog[0] = demo({ policy: { methods: ["password"] }, actions: { project: ["erase"] } });
  broken.catalog[1] = { clientId: "other" } as never;
  expect(await enableApplication(db.operator, broken, "admin")).toBe("done");
  expect((await named()).portalDisabled).toBe(false);
});

test("X01 a method that was turned off closes the applications that still accept it", async () => {
  await used();
  const sam = await people(db).passwordPerson(w.boss.id, "sam");
  await w.admitted("sams", [[sam.id]]);
  const both = settings();
  both.catalog[0] = demo({ policy: { methods: ["passkey", "password"] } });
  await applyCatalog(db.operator, both.configured, both.catalog, ["passkey", "password"]);
  const all = await openWithMethods(db.runtime, ["passkey", "password"]);
  expect(all).toEqual({ open: [...db.runtime.open], closed: [] });

  // The file that comes back says passkeys only, but the database has not heard of it.
  const { open, closed } = await openWithMethods(db.runtime, ["passkey"]);
  expect(closed).toEqual(["demo"]);
  expect(open).toEqual(db.runtime.open.filter((id) => id !== "demo"));
  const { session, reference } = await w.open(w.robin.key);
  const { reference: elsewhere } = await w.open(w.robin.key, "other", session);
  const context = { ...db.runtime, open };
  expect(await decisionOf(context, reference)).not.toBe("allow");
  expect((await openApplication(context, w.policy, session, "demo")).reference).toBeUndefined();
  expect(await decisionOf(context, elsewhere, "other")).toBe("allow");

  // Registering ends it, once the service has started again.
  expect(await changeOf("demo", register(settings()))).toBe("policy changed");
  expect((await openWithMethods(db.runtime, ["passkey"])).closed).toEqual([]);
  // Of the portal nothing may be left to chance.
  await expect(openWithMethods(db.runtime, [])).rejects.toThrow("admin accepts passkey");
});

test("the status names no person and counts what waits", async () => {
  const status = await readStatus(db.operator, MIGRATIONS);
  expect(status).toEqual({
    loaded: { iam: null, hydra: null, ended: false },
    pendingMigrations: 0,
    owners: { active: 1, recovering: 0, bootstrapPending: false },
    deliveries: { waiting: 0, failed: 0, oldestWaitingSince: null },
  });
  // The login service writes these dates, so none of them may take the answer away.
  for (const at of ["-infinity", "0044-03-15 BC", "10000-01-01", "294276-12-31", "infinity"]) {
    await db.runtime.sql`INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
      VALUES ('principal.access_ended', '{}', ${at}::text::timestamptz, '2000-01-01')`;
    const { deliveries } = await readStatus(db.operator, MIGRATIONS);
    expect(deliveries.waiting, at).toBe(1);
    expect(deliveries.oldestWaitingSince, at).toMatch(/^\d{4}-\d\d-\d\dT[\d:.]+Z$/);
    await db.root`DELETE FROM iam.outbox`;
  }
  const folder = await mkdtemp(join(tmpdir(), "newer-"));
  await cp(MIGRATIONS, folder, { recursive: true });
  await Bun.write(join(folder, "9999_later.sql"), "SELECT 1");
  expect((await readStatus(db.operator, folder)).pendingMigrations).toBe(1);
  await rm(folder, { recursive: true });
});

describe("the operator program for other programs", () => {
  let folder = "";
  beforeEach(async () => {
    folder = await mkdtemp(join(tmpdir(), "operator-"));
  });
  afterEach(() => rm(folder, { recursive: true }));
  async function operator(args: string[], all: Partial<Record<string, ApplicationState>> = {}) {
    const [{ name }] = await db.root`SELECT current_database() AS name`;
    const iam = {
      ...config,
      database: { ...config.database, name },
      trustRoots: ["/run/service/ca.pem"],
      clients: config.clients.map((client) => ({
        ...client,
        state: all[client.clientId] ?? "enabled",
      })),
    };
    await Bun.write(join(folder, "iam.json"), JSON.stringify(iam));
    await Bun.write(join(folder, "applications.json"), JSON.stringify(settings(all).catalog));
    const child = Bun.spawn(
      ["bun", join(import.meta.dir, "../../apps/iam/src/operator.ts"), ...args],
      {
        env: {
          PATH: process.env.PATH ?? "",
          SSO_CONFIG: join(folder, "iam.json"),
          SSO_APPLICATIONS: join(folder, "applications.json"),
          SSO_OPERATOR_PASSWORD_FILE: "/run/secrets/sso/iam-operator",
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );
    const [out, err, code] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    const last = out.trimEnd().split("\n").at(-1) ?? "";
    const answer = args.includes("--json") && last ? operatorAnswer.parse(JSON.parse(last)) : null;
    return { out, err, code, answer };
  }

  test("answers every command with one line, and a refusal as well", async () => {
    const steps: [string[], object, string, number][] = [
      [["status"], {}, "done", 0],
      [["plan-applications"], {}, "done", 0],
      [["apply-applications"], {}, "nothing", 0],
      [["enable-application", "demo"], {}, "nothing", 0],
      // Nothing comes back, so there is nothing to expect.
      [["enable-application", "demo", "--expect=9,9"], {}, "nothing", 0],
      [["disable-application", "demo"], {}, "done", 0],
      [["disable-application", "demo"], {}, "nothing", 0],
      [["enable-application", "demo", "--expect=9,9"], {}, "refused", 1],
      [["enable-application", "demo", "--expect=0,0"], {}, "done", 0],
      [["enable-application", "nobody"], {}, "refused", 1],
      [["disable-application", "admin"], {}, "refused", 1],
      [["remove-application", "demo", "--confirm=demo"], {}, "refused", 1],
      [["remove-application", "demo", "--confirm=demo"], { demo: "removed" }, "done", 0],
      [["remove-application", "demo", "--confirm=demo"], { demo: "removed" }, "nothing", 0],
      [["apply-applications"], {}, "refused", 1],
    ];
    for (const [args, all, result, code] of steps) {
      const answer = await operator([...args, "--json"], all);
      const about = `${args.join(" ")}: ${answer.err}`;
      expect(answer.answer, about).toMatchObject({ version: 1, command: args[0], result });
      expect(answer.code, about).toBe(code);
    }
    const said = async (command: string) => (await operator([command, "other"])).out.trim();
    expect(await said("disable-application")).toBe("other: disabled");
    expect(await said("enable-application")).toBe(
      "other: enabled, under the rules of the settings. If the login service closed it at its start, restart that too",
    );
    const plan = await operator(["plan-applications"]);
    expect(plan.out).toContain("demo: settings enabled, database removed");
    const status = await operator(["status", "--json"]);
    expect(status.answer).toMatchObject({ status: { pendingMigrations: 0 } });
    const registering = await operator(["register-applications"]);
    expect([registering.code, registering.out]).toEqual([
      1,
      expect.stringContaining("Give it a new one"),
    ]);
  }, 60_000);

  test("does nothing if it is not used exactly as described", async () => {
    for (const args of [
      ["remove-application", "demo"],
      ["remove-application", "demo", "--confirm=other"],
      ["remove-application", "--json"],
      ["disable-application", "--json"],
      ["disable-application", "demo", "other"],
      ["disable-application", "demo", "--expect=1,1"],
      ["enable-application", "demo", "--expect=1"],
      ["enable-application", "demo", "--force"],
      ["status", "demo"],
      ["register-applications", "--json"],
      ["toString"],
    ])
      expect((await operator(args)).code, args.join(" ")).toBe(2);
    expect(await stateOf("demo")).toBe("enabled");
  }, 60_000);
});
