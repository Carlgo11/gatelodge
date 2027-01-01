import { afterEach, beforeEach, expect, test } from "bun:test";
import { check, openApplication } from "../../apps/iam/src/access.ts";
import { applyChange, describeChange, prepareChange } from "../../apps/iam/src/changes.ts";
import {
  listApplications,
  listChoices,
  listGroups,
  listPeople,
  showApplication,
  showAudit,
  showGroup,
  showPerson,
} from "../../apps/iam/src/directory.ts";
import { addGrant } from "../../apps/iam/src/groups.ts";
import { registerApplication } from "../../apps/iam/src/registry.ts";
import { afterwards, askedFor, becomes } from "../../apps/iam/src/web/confirm.ts";
import { freshDatabase, outcome } from "./database.ts";
import { people } from "./people.ts";
import { command, PORTAL, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let owner: { session: string; reference: string };
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  await registerApplication(db.operator, PORTAL);
  owner = await w.open(w.boss.key, "admin");
});
afterEach(() => db.close());

const reason = "Synthetic change";
const forever = { validFrom: null, validUntil: null, reason };
const reads = () => ({ permission: "project.read", resourceId: w.staging });
const elsewhere = () => ({ permission: "project.read", resourceId: w.elsewhere });
const prepare = (type: string, input: unknown) =>
  prepareChange(db.runtime, owner.reference, type, input);
const tried = (type: string, input: unknown) => outcome(prepare(type, input));
const change = async (type: string, input: unknown) => {
  const { id, effects } = await prepare(type, input);
  owner.session = await people(db).stepUp(owner.session, w.boss.key, {
    purpose: "operation",
    operationId: id,
  });
  const stored = await describeChange(db.runtime, owner.session, id);
  const shown = `${await becomes(stored)} ${await askedFor(stored)}`;
  const made = await applyChange(db.runtime, owner.reference, id);
  return { effects, shown, next: afterwards(stored), ...made };
};
const give = (rights = [reads()], period = forever) =>
  change("access.give", { principalId: w.robin.id, rights, ...period });
const robin = () => showPerson(db.runtime, owner.reference, w.robin.id);
const direct = async () => (await robin()).access.flatMap(({ paths }) => paths);
const asRobin = async (reference?: string) => {
  if (!reference) {
    const session = await people(db).login(w.robin.key);
    ({ reference } = await openApplication(db.runtime, w.policy, session, "demo"));
  }
  if (!reference) return "closed";
  const target = { action: "read", resourceId: w.staging };
  return check(db.runtime, w.policy, "demo", reference, target).then(
    (decision) => decision.outcome,
    (error) => error.code,
  );
};

test("A03 one person gets access without a group, and it ends as one thing", async () => {
  const { effects, shown, next, targetId } = await give();
  expect(effects.about).toEqual({
    access: "Demo\nDemo, staging: read",
    person: "robin <robin@example.test>",
  });
  expect(effects.people).toMatchObject([{ gains: ["Demo", "Demo, staging: read"], joins: [] }]);
  expect(shown).not.toContain("roup");
  // Said once each. What is only a default is not said, but access without an end is.
  for (const once of ["robin &lt;", "staging: read", reason, "No end date"])
    expect(shown.split(once).length - 1, once).toBe(1);
  expect(shown).not.toContain("At once");
  expect([targetId, next]).toEqual([w.robin.id, `/people/${w.robin.id}`]);
  expect(await asRobin()).toBe("allow");
  const { reference: signedIn } = await w.open(w.robin.key);
  expect(await asRobin(signedIn)).toBe("allow");

  const [path, second] = await direct();
  expect(path).toMatchObject({ direct: true, reason });
  expect(second?.groupId).toBe(path?.groupId ?? "");
  const ending = { principalId: w.robin.id, groupId: path?.groupId, reason };
  const ended = await change("access.end", ending);
  expect(ended.effects.people).toMatchObject([
    { loses: ["Demo", "Demo, staging: read"], leaves: [] },
  ]);
  expect(ended.shown).toContain("Demo, staging: read");
  expect([ended.targetId, ended.next]).toEqual([w.robin.id, `/people/${w.robin.id}`]);
  // Also where they are signed in already.
  expect(await asRobin(signedIn)).not.toBe("allow");
  expect(await asRobin()).toBe("closed");
  expect(await direct()).toEqual([]);
  expect(await tried("access.end", ending)).toBe("not_found");
});

test("A03 each application's direct access can end alone", async () => {
  await give([reads(), elsewhere()]);
  const paths = await direct();
  const inOther = paths.find(({ application }) => application === "Other");
  expect(new Set(paths.map(({ groupId }) => groupId)).size).toBe(2);
  await change("access.end", { principalId: w.robin.id, groupId: inOther?.groupId, reason });
  expect((await direct()).map(({ application }) => application)).toEqual(["Demo", "Demo"]);
  // Giving something again is no accident to refuse: it can have another end or reason.
  const { effects, shown } = await give();
  expect(effects.people).toEqual([]);
  // With nothing to see in the effects, it still says who and what.
  for (const once of ["robin &lt;", "staging: read"])
    expect(shown.split(once).length - 1, once).toBe(1);
});

test("A01 direct access holds one person and cannot be reached as a group", async () => {
  await give();
  const [path] = await direct();
  const groupId = path?.groupId ?? "";
  const on = { groupId, reason };
  const { targetId: group } = await change("group.create", { label: "Readers" });
  for (const [type, input] of [
    ["membership.add", { ...on, principalId: w.boss.id, ...forever }],
    ["grant.add", { groupId, rights: [elsewhere()], ...forever }],
    ["group.rename", { ...on, label: "Shared" }],
    ["group.archive", on],
    ["person.invite", { kind: "member", email: "a@example.test", displayName: "A", groupId }],
    // Neither someone else's nor an ordinary group.
    ["access.end", { ...on, principalId: w.boss.id }],
    ["access.end", { ...on, principalId: w.robin.id, groupId: group }],
  ] as const)
    expect(await tried(type, input), type).toBe("not_found");
  expect(await outcome(showGroup(db.runtime, owner.reference, groupId))).toBe("not_found");
  // The same for the steps that need no portal.
  const step = { ...on, version: 4, validFrom: db.clock.now(), ...elsewhere() };
  expect(await outcome(addGrant(db.runtime, command(w.boss.id), step))).toBe("not_found");
  // The database holds to it, whoever writes.
  const [company] = await Promise.allSettled([
    db.root`INSERT INTO iam.memberships (id, group_id, principal_id, valid_from, assigned_by, reason, created_at)
      VALUES (gen_random_uuid(), ${groupId}, ${w.boss.id}, '2029-01-01', ${w.boss.id}, 'x', now())`,
  ]);
  expect(String(company?.status === "rejected" && company.reason)).toContain("one person");
});

test("A03 direct access is shown with the person and never as a group", async () => {
  await give();
  const { runtime } = db;
  const { reference } = owner;
  expect((await listGroups(runtime, reference)).groups).toEqual([]);
  expect((await listChoices(runtime, reference)).groups).toEqual([]);
  expect((await robin()).memberships).toEqual([]);
  const { people: listed } = await listPeople(runtime, reference, { search: "robin" });
  expect(listed[0]?.groups).toBe(0);
  const demo = await showApplication(runtime, reference, "demo");
  expect([demo.groups, demo.everyGroup, demo.people.map(({ name }) => name)]).toEqual([
    [],
    [],
    ["robin"],
  ]);
  const listing = await listApplications(runtime, reference);
  expect(listing.find(({ clientId }) => clientId === "demo")).toMatchObject({
    people: 1,
    groups: 0,
  });
  const { events } = await showAudit(runtime, reference, { person: w.robin.id });
  expect(events.find(({ type }) => type === "access.given")).toMatchObject({
    target: "robin",
    details: { reason, access: ["Demo", "Demo, staging: read"] },
  });
  expect(await db.count("audit_events", "event_type IN ('group.created', 'grant.added')")).toBe(0);
});

test("A02 direct access follows the same rules about time and the account", async () => {
  const guest = await w.guest(new Date("2031-01-01T00:00:00Z"));
  const asked = { principalId: guest.id, rights: [reads()], ...forever };
  // Only members may have access without an end.
  expect(await tried("access.give", asked)).toBe("invalid_input");
  expect(await tried("access.give", { ...asked, validUntil: "2030-12-01T00:00:00.000Z" })).toBe(
    "succeeded",
  );
  const give = { principalId: w.robin.id, ...forever };
  expect(await tried("access.give", { ...give, rights: [] })).toBe("invalid_input");
  const nobody = { ...give, principalId: crypto.randomUUID(), rights: [reads()] };
  expect(await tried("access.give", nobody)).toBe("not_found");
  const [portal] = await db.root`SELECT r.id FROM iam.resources r
    JOIN iam.applications a ON a.id = r.application_id WHERE a.client_id = 'admin'`;
  const admin = { permission: "application.open", resourceId: portal.id };
  expect(await tried("access.give", { ...give, rights: [admin] })).toBe("invalid_input");
  // A wipe ends it with everything else.
  await change("access.give", { ...give, rights: [reads()] });
  await change("person.wipe", { principalId: w.robin.id, reason: "Synthetic lifecycle change" });
  expect(await direct()).toEqual([]);
});

test("the way back in the migration works for access that is live and that has ended", async () => {
  await give();
  const [path] = await direct();
  await change("access.end", { principalId: w.robin.id, groupId: path?.groupId, reason });
  await give();
  const file = await Bun.file("migrations/iam/0019_direct_access.sql").text();
  const back = file.split("To go back")[1]?.split("ALTER TABLE iam.groups ADD")[0] ?? "";
  const statements = back.split("\n").filter((line) => line.startsWith("--   "));
  await db.root.unsafe(statements.map((line) => line.slice(5)).join("\n"));
  expect(await db.count("groups", "state = 'archived' AND label IS NOT NULL")).toBe(2);
  expect(await db.count("memberships", "revoked_at IS NULL")).toBe(0);
});

test("A03 a right someone has already is still named when it is given or ended", async () => {
  const deploys = { permission: "project.deploy", resourceId: w.staging };
  const granted = { rights: [reads(), deploys], ...forever };
  // Robin has deploy through one group, and gets it again directly and through another one.
  const { targetId: first } = await change("group.create", {
    ...{ label: "First", principalId: w.robin.id, rights: [deploys] },
    ...forever,
  });
  const directly = await change("access.give", { principalId: w.robin.id, ...granted });
  expect(directly.effects.people[0]?.gains).toEqual(["Demo, staging: read"]);
  expect(directly.shown).toContain("<dt>Access</dt>");
  const { targetId: groupId } = await change("group.create", { label: "Second" });
  await change("membership.add", { groupId, principalId: w.robin.id, ...forever });
  await change("access.end", {
    ...{ principalId: w.robin.id, groupId: (await direct()).find((path) => path.direct)?.groupId },
    reason,
  });
  const group = await change("grant.add", { groupId, ...granted });
  expect(group.shown).toContain("<dt>Access</dt>");
  // Ending one of two paths takes nothing away, and says what ends.
  const path = (await direct()).find((one) => one.groupId === first && one.action === "deploy");
  const [grant] = await db.root`SELECT id FROM iam.grants
    WHERE group_id = ${path?.groupId ?? ""} AND permission_key = 'project.deploy'`;
  const ended = await change("grant.end", { groupId: first, grantId: grant.id, reason });
  expect(ended.shown).toContain("staging: deploy");
});
