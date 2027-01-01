import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  findChoices,
  LISTED,
  listApplications,
  listChoices,
  listGroups,
  listPeople,
  PAGE,
  type PersonState,
  showApplication,
  showAudit,
  showGroup,
  showOverview,
  showOwner,
  showPerson,
} from "../../apps/iam/src/directory.ts";
import { addMembership, archiveGroup } from "../../apps/iam/src/groups.ts";
import { disableApplication } from "../../apps/iam/src/lifecycle.ts";
import { registerApplication } from "../../apps/iam/src/registry.ts";
import type { Context } from "../../apps/iam/src/runtime.ts";
import { takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { freshDatabase, outcome } from "./database.ts";
import { anotherOwner } from "./owners.ts";
import { people } from "./people.ts";
import { command, PORTAL, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let owner: string;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  await registerApplication(db.operator, PORTAL);
  owner = (await w.open(w.boss.key, "admin")).reference;
});
afterEach(() => db.close());

const reads: Record<string, (context: Context, reference: string) => Promise<unknown>> = {
  owner: showOwner,
  people: listPeople,
  choices: listChoices,
  finding: (context, reference) => findChoices(context, reference, "people", ""),
  person: (context, reference) => showPerson(context, reference, w.robin.id),
  groups: listGroups,
  group: (context, reference) => showGroup(context, reference, crypto.randomUUID()),
  applications: listApplications,
  application: (context, reference) => showApplication(context, reference, "demo"),
  audit: showAudit,
};

describe("P05 what the portal shows", () => {
  test("U2-6 of an application that is off it shows who gets access back, apart from who has it", async () => {
    const kim = await people(db).person(w.boss.id, "kim");
    const leaving = await people(db).person(w.boss.id, "leaving");
    // Without admission nobody gets in, on or off.
    await w.group("readers", [["project.read", w.staging]], [[kim.id]]);
    await w.group(
      "door",
      [
        ["application.open", w.demo.admission],
        ["project.read", w.staging],
      ],
      [[w.robin.id], [leaving.id]],
    );
    await db.root`UPDATE iam.principals SET state = 'suspended' WHERE id = ${leaving.id}`;
    const seen = async (context: Context) => {
      const row = (await listApplications(context, owner)).find((a) => a.clientId === "demo");
      const { people: now, kept, total } = await showApplication(context, owner, "demo");
      const names = (list: typeof now) => list.map(({ name, rights }) => [name, rights.length]);
      return [row?.enabled, row?.people, row?.kept, names(now), names(kept), total];
    };
    const robin = [["robin", 2]];
    const on = await seen(db.runtime);
    expect(on).toEqual([true, 1, 0, robin, [], 1]);
    // Closed by the settings, by the operator, and by both.
    const closed = { ...db.runtime, open: ["admin", "other"] };
    const off = [false, 0, 1, [], robin, 1];
    expect(await seen(closed)).toEqual(off);
    await disableApplication(db.operator, "demo");
    expect(await seen(db.runtime)).toEqual(off);
    expect(await seen(closed)).toEqual(off);
  });

  test("every possible sponsor is offered, however many people there are", async () => {
    await db.crowd(300, "pending");
    const { sponsors } = await listChoices(db.runtime, owner);
    expect(sponsors.map(({ id }) => id).sort()).toEqual([w.boss.id, w.robin.id].sort());
  });

  test("long lists are cut openly, and everyone in them can be found", async () => {
    await db.crowd(300, "pending");
    await db.root`INSERT INTO iam.groups (id, label, created_at)
      SELECT gen_random_uuid(), 'a' || n, now() FROM generate_series(1, 300) n`;
    const { groupId } = await w.admitted("Zebras");
    // One more than is shown says that there are more.
    const { people, groups } = await listChoices(db.runtime, owner);
    expect([people.length, groups.length]).toEqual([LISTED + 1, LISTED + 1]);
    const find = (kind: "people" | "sponsors" | "groups", text: string) =>
      findChoices(db.runtime, owner, kind, text);
    expect(await find("people", "ROBIN@")).toEqual([
      { id: w.robin.id, name: "robin", detail: "robin@example.test" },
    ]);
    const rights = [{ clientId: "demo", kind: "application", key: "self", action: "open" }];
    expect(await find("groups", "zeb")).toEqual([
      { id: groupId, name: "Zebras", detail: "Demo", rights },
    ]);
    // Nobody who has not set up an account can answer for a guest.
    expect(await find("sponsors", "a1")).toEqual([]);
    expect(await find("people", "%")).toEqual([]);
    const listed = await listGroups(db.runtime, owner);
    expect([listed.groups.length, listed.total]).toEqual([PAGE, 301]);
  });

  test("nothing, unless the reference is an owner's live portal session", async () => {
    await w.admitted("team", [[w.robin.id]]);
    const member = (await w.open(w.robin.key)).reference;
    await w.admitted("boss", [[w.boss.id]]);
    const elsewhere = (await w.open(w.boss.key)).reference;
    for (const [name, read] of Object.entries(reads))
      for (const reference of ["", "x".repeat(43), member, elsewhere])
        expect(await outcome(read(db.runtime, reference)), name).toBe("invalid_session");
    const second = await anotherOwner(db, w.boss.id);
    const theirs = (await w.open(second.key, "admin")).reference;
    expect(await outcome(listPeople(db.runtime, theirs))).toBe("succeeded");
    await takeOutOfService(db.runtime, w.boss.id, second.id, "suspended");
    for (const [name, read] of Object.entries(reads))
      expect(await outcome(read(db.runtime, theirs)), name).toBe("invalid_session");
  });

  test("people can be found, and removed ones are kept apart", async () => {
    const all = await listPeople(db.runtime, owner);
    expect(all.total).toBe(2);
    expect(all.people.find((p) => p.id === w.robin.id)).toEqual({
      id: w.robin.id,
      name: "robin",
      email: "robin@example.test",
      state: "active",
      guest: false,
      owner: false,
      groups: 0,
    });
    const found = await listPeople(db.runtime, owner, { search: "ROBIN@" });
    expect(found.people.map((p) => p.id)).toEqual([w.robin.id]);
    // Only text, never a pattern.
    expect((await listPeople(db.runtime, owner, { search: "%" })).total).toBe(0);
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "removed");
    expect((await listPeople(db.runtime, owner)).total).toBe(1);
    const gone = await listPeople(db.runtime, owner, { state: "removed" });
    expect(gone.people.map((p) => p.state)).toEqual(["removed"]);
  });

  test("people can be narrowed down to one state, and an expired account is one", async () => {
    await db.root`INSERT INTO iam.principals
        (id, email, display_name, kind, state, webauthn_handle, created_at, sponsor_id, expires_at)
      SELECT gen_random_uuid(), n || '@example.test', n, 'sponsored_guest', state, sha256(n::bytea),
        ${new Date("2029-01-01")}, ${w.boss.id}, ends
      FROM (VALUES ('over', 'active', ${new Date("2029-06-01")}::timestamptz),
        ('new', 'pending', ${new Date("2039-06-01")}::timestamptz)) v (n, state, ends)`;
    const named = async (state: PersonState) =>
      (await listPeople(db.runtime, owner, { state })).people.map((p) => p.name);
    expect(await named("expired")).toEqual(["over"]);
    expect(await named("pending")).toEqual(["new"]);
    expect(await named("active")).toEqual(["Owner", "robin"]);
    expect((await listPeople(db.runtime, owner)).total).toBe(4);
  });

  test("a list counts the groups someone is in, once each and only while they last", async () => {
    const until = new Date("2030-03-01T00:00:00Z");
    await w.admitted("door", [[w.robin.id, until]]);
    await w.admitted("other", [[w.robin.id]]);
    const groups = async () =>
      (await listPeople(db.runtime, owner, { search: "robin" })).people[0]?.groups;
    expect(await groups()).toBe(2);
    await db.root`UPDATE iam.memberships SET revoked_at = now() WHERE valid_until IS NULL`;
    expect(await groups()).toBe(1);
    expect(
      (await listGroups(db.runtime, owner, { search: "DOO" })).groups.map((g) => g.label),
    ).toEqual(["door"]);
    expect(await listGroups(db.runtime, owner, { search: "%" })).toEqual({ groups: [], total: 0 });
  });

  test("the portal knows whose session it is", async () => {
    expect(await showOwner(db.runtime, owner)).toEqual({
      id: w.boss.id,
      name: "Owner",
      email: "owner@example.test",
    });
  });
});

describe("A03 why someone does or does not have access", () => {
  const demoOf = async () =>
    (await showPerson(db.runtime, owner, w.robin.id)).access.find((a) => a.name === "Demo");

  test("every path is named, and what stands in the way", async () => {
    await w.group("readers", [["project.read", w.staging]], [[w.robin.id]]);
    expect(await demoOf()).toMatchObject({
      can: [],
      paths: [{ group: "readers", resource: "staging", action: "read" }],
      blocked: ["not_admitted"],
    });
    const until = new Date("2030-03-01T00:00:00Z");
    const door = await w.admitted("door", [[w.robin.id, until]]);
    expect(await demoOf()).toMatchObject({
      can: [
        { resource: "", action: "open", until },
        { resource: "staging", action: "read", until },
      ],
      blocked: [],
    });
    await disableApplication(db.operator, "demo");
    expect(await demoOf()).toMatchObject({ can: [], blocked: ["application_disabled"] });
    await db.root`UPDATE iam.applications SET enabled = true WHERE client_id = ${"demo"}`;
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "suspended");
    expect(await demoOf()).toMatchObject({ can: [], blocked: ["account_suspended"] });
    await db.root`UPDATE iam.principals SET state = 'active' WHERE id = ${w.robin.id}`;
    await archiveGroup(db.runtime, command(w.boss.id), {
      groupId: door.groupId,
      version: door.version,
      reason: "Synthetic end",
    });
    expect((await demoOf())?.blocked).toEqual(["not_admitted"]);
  });

  test("access that has not started yet is shown as later", async () => {
    const { groupId, version } = await w.admitted("door");
    const from = new Date("2030-02-01T00:00:00Z");
    await addMembership(db.runtime, command(w.boss.id), {
      groupId,
      version,
      principalId: w.robin.id,
      validFrom: from,
      reason: "Synthetic later",
    });
    expect(await demoOf()).toMatchObject({ can: [], paths: [{ from }], blocked: ["not_admitted"] });
  });

  test("a group and an application name everyone they reach", async () => {
    const { groupId } = await w.admitted("door", [[w.robin.id]]);
    expect(await listGroups(db.runtime, owner)).toMatchObject({
      groups: [{ label: "door", members: 1, grants: 1 }],
      total: 1,
    });
    const group = await showGroup(db.runtime, owner, groupId);
    expect(group.members.map((m) => m.email)).toEqual(["robin@example.test"]);
    expect(group.grants).toMatchObject([{ application: "Demo", resource: "", action: "open" }]);
    // The portal can never be handed out.
    expect(group.rights.some((r) => r.application === "Administration")).toBe(false);
    const applications = await listApplications(db.runtime, owner);
    const counts = applications.map((a) => [a.name, a.people, a.groups]);
    expect(counts).toEqual([
      ["Administration", 1, 0],
      ["Demo", 1, 1],
      ["Other", 0, 0],
    ]);
    expect(applications.every((a) => a.kept === 0)).toBe(true);
    const demo = await showApplication(db.runtime, owner, "demo");
    expect(demo).toMatchObject({
      clientId: "demo",
      name: "Demo",
      enabled: true,
      methods: ["passkey"],
      total: 1,
      groups: [{ id: groupId, label: "door", rights: [{ resource: "", action: "open" }] }],
      people: [{ id: w.robin.id, name: "robin", rights: [{ resource: "", action: "open" }] }],
    });
    const portal = await showApplication(db.runtime, owner, "admin");
    expect([portal.people.map((p) => p.name), portal.groups]).toEqual([["Owner"], []]);
    expect(await outcome(showApplication(db.runtime, owner, "nothing"))).toBe("not_found");
  });
});

describe("A02 the audit page", () => {
  test("can be narrowed down to a time and to one request", async () => {
    const [first, second] = [crypto.randomUUID(), crypto.randomUUID()];
    await db.root`INSERT INTO iam.audit_events (occurred_at, event_type, actor_kind, outcome, correlation_id)
      VALUES ('2030-01-01 23:59:59.9Z', 'test.one', 'operator', 'success', ${first}),
        ('2030-01-02 00:00Z', 'test.two', 'operator', 'denied', ${second}),
        ('2030-01-03 00:00Z', 'test.three', 'operator', 'success', ${second})`;
    const types = async (query: Parameters<typeof showAudit>[2]) =>
      (await showAudit(db.runtime, owner, query)).events
        .map((event) => event.type)
        .filter((type) => type.startsWith("test."));
    const [from, until] = [new Date("2030-01-02"), new Date("2030-01-03")];
    expect(await types({ view: "all", from })).toEqual(["test.three", "test.two"]);
    expect(await types({ view: "all", until })).toEqual(["test.two", "test.one"]);
    expect(await types({ view: "all", from, until })).toEqual(["test.two"]);
    // A reference finds everything about its request, whatever kind the page shows otherwise.
    expect(await types({ search: ` ${second.toUpperCase()} ` })).toEqual([
      "test.three",
      "test.two",
    ]);
    expect(await types({ search: crypto.randomUUID() })).toEqual([]);
  });

  test("stays quick and whole however many sign-outs were queued, and whatever a row says", async () => {
    await db.runtime.sql`INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
      VALUES ('session.ended', '{"principalId":"x"}', now(), now())`;
    await db.root`INSERT INTO iam.outbox (event_type, payload, created_at, due_at, delivered_at, failed_at)
      SELECT 'session.ended', jsonb_build_object('principalId', ${w.robin.id}::text, 'sessionId', n),
        now() - n * interval '1 minute', now(), CASE WHEN n <> 90000 THEN now() END,
        CASE WHEN n = 90000 THEN now() END
      FROM generate_series(1, 100000) n, generate_series(1, 2)`;
    await db.root.unsafe("ANALYZE iam.outbox");
    for (const person of [undefined, w.robin.id]) {
      const { deliveries } = await showAudit(db.runtime, owner, person ? { person } : {});
      // The failed one is old, but it is what an owner has to know about.
      expect(deliveries[0]).toMatchObject({ status: "failed", person: "robin" });
      expect(deliveries).toHaveLength(20);
    }
    const began = performance.now();
    expect((await showOverview(db.runtime, owner)).sent).toEqual({ waiting: 1, failed: 1 });
    expect(performance.now() - began).toBeLessThan(1500);
    const plan = async (where: string) =>
      JSON.stringify(
        await db.root.unsafe(
          `EXPLAIN SELECT * FROM iam.deliveries WHERE ${where} ORDER BY created_at DESC LIMIT 40`,
        ),
      );
    for (const where of ["true", `principal = '${w.robin.id}'`])
      expect(await plan(where)).not.toContain("Seq Scan");
  });

  test("shows who did what, a page at a time, and what became of sign-outs", async () => {
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "suspended");
    const page = await showAudit(db.runtime, owner, { person: w.robin.id });
    expect(page.events[0]).toMatchObject({
      type: "principal.suspended",
      actor: "Owner",
      target: "robin",
      denied: false,
    });
    const { groupId } = await w.admitted("team");
    const named = (await showAudit(db.runtime, owner)).events.find((e) => e.type === "grant.added");
    expect([named?.target, named?.details.group]).toEqual(["team", groupId]);
    // Everything is searched, not only the page that would be shown.
    const search = async (text: string) =>
      (await showAudit(db.runtime, owner, { search: text })).events.map((e) => e.type);
    expect(await search("grant ADDED")).toEqual(["grant.added"]);
    expect(await search("robin@example")).toContain("principal.suspended");
    expect(await search("robin@example")).not.toContain("grant.added");
    expect(await search("%")).toEqual([]);
    await db.root.begin(async (tx) => {
      await tx`LOCK TABLE iam.audit_events IN ACCESS EXCLUSIVE MODE`;
      expect(await outcome(showAudit(db.runtime, owner, { search: "x" }))).toBe("too_slow");
    });
    // Two deliveries of one sign-out count as one.
    expect(page.deliveries).toMatchObject([
      { type: "principal.access_ended", person: "robin", status: "waiting" },
    ]);
    await db.root`UPDATE iam.outbox SET delivered_at = now() WHERE due_at = (SELECT min(due_at) FROM iam.outbox)`;
    expect((await showAudit(db.runtime, owner)).deliveries[0]?.status).toBe("repeating");
    await db.root`UPDATE iam.outbox SET failed_at = now() WHERE delivered_at IS NULL`;
    expect((await showAudit(db.runtime, owner)).deliveries[0]?.status).toBe("failed");

    await db.root`INSERT INTO iam.audit_events (occurred_at, event_type, actor_kind, outcome, correlation_id)
      SELECT now(), 'access.decided', 'anonymous', 'denied', gen_random_uuid() FROM generate_series(1, 60)`;
    const first = await showAudit(db.runtime, owner, { view: "decisions" });
    expect([first.events.length, first.older === null]).toEqual([50, false]);
    const before = first.older ?? "";
    const next = await showAudit(db.runtime, owner, { view: "decisions", before });
    expect(next.events.length).toBeGreaterThanOrEqual(10);
    expect(next.events.some((e) => first.events.some((f) => f.sequence === e.sequence))).toBe(
      false,
    );
    expect(await outcome(showAudit(db.runtime, owner, { before: "1; DROP" }))).toBe(
      "invalid_input",
    );
  });
});
