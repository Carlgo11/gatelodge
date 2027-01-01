import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  check,
  describeApplicationSession,
  gatherFacts,
  openApplication,
} from "../../apps/iam/src/access.ts";
import { applyChange, describeChange, prepareChange } from "../../apps/iam/src/changes.ts";
import { showPerson } from "../../apps/iam/src/directory.ts";
import { invite, redeem } from "../../apps/iam/src/enrollment.ts";
import { addGrant, createGroup } from "../../apps/iam/src/groups.ts";
import { disableApplication } from "../../apps/iam/src/lifecycle.ts";
import { registerApplication, setApplicationPolicy } from "../../apps/iam/src/registry.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { endSession } from "../../apps/iam/src/sessions.ts";
import { askedFor, becomes } from "../../apps/iam/src/web/confirm.ts";
import { freshDatabase, outcome, whileLocked } from "./database.ts";
import { anotherOwner } from "./owners.ts";
import { people } from "./people.ts";
import { command, PORTAL, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let admission: string;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  ({ admission } = await registerApplication(db.operator, PORTAL));
});
afterEach(() => db.close());

const confirm = (session: string, operationId: string) =>
  people(db).stepUp(session, w.boss.key, { purpose: "operation", operationId });

describe("P05 who gets into the portal", () => {
  test("an owner does, from a clean installation without any grant", async () => {
    const { reference } = await w.open(w.boss.key, "admin");
    const { authentication } = await describeApplicationSession(db.runtime, "admin", reference);
    expect(authentication.method).toBe("passkey");
  });

  test("nobody else does, whatever a group says", async () => {
    const { id: groupId, version } = await createGroup(db.runtime, command(w.boss.id), {
      label: "wannabes",
    });
    const grant = {
      groupId,
      version,
      reason: "Synthetic change",
      validFrom: w.start,
      permission: "application.open",
      resourceId: admission,
    };
    expect(await outcome(addGrant(db.runtime, command(w.boss.id), grant))).toBe("invalid_input");
    // Even a grant written around that rule gives nothing.
    await db.root.unsafe(`INSERT INTO iam.memberships (id, group_id, principal_id, valid_from, assigned_by, reason, created_at)
        VALUES (gen_random_uuid(), '${groupId}', '${w.robin.id}', '2029-01-01', '${w.boss.id}', 'x', now());
      INSERT INTO iam.grants (id, group_id, permission_key, resource_id, kind, valid_from, issued_by, reason, created_at)
        VALUES (gen_random_uuid(), '${groupId}', 'application.open', '${admission}', 'application', '2029-01-01', '${w.boss.id}', 'x', now())`);
    const session = await people(db).login(w.robin.key);
    const { decision, reference } = await openApplication(db.runtime, w.policy, session, "admin");
    expect([decision.outcome, reference]).toEqual(["deny", undefined]);
  });

  test("being an owner opens no other application", async () => {
    expect(await outcome(w.open(w.boss.key, "demo"))).not.toBe("succeeded");
  });

  test("only passkeys are accepted, whatever the catalog says", async () => {
    const methods: ("passkey" | "password")[] = ["passkey", "password"];
    expect(await outcome(setApplicationPolicy(db.operator, "admin", { methods }))).toBe(
      "invalid_input",
    );
    await expect(
      db.root`UPDATE iam.applications SET allowed_methods = '{passkey,password}'
        WHERE client_id = 'admin'`.execute(),
    ).rejects.toThrow("administration_passkey_only");
  });

  test("the portal has no resources of its own to grant", async () => {
    const other = await freshDatabase();
    try {
      const wrong = {
        ...PORTAL,
        resources: [{ kind: "project", key: "x", label: "x" }],
        actions: { project: ["read"] },
      };
      expect(await outcome(registerApplication(other.operator, wrong))).toBe("invalid_input");
    } finally {
      await other.close();
    }
  });
});

describe("S02 one confirmation, one exact change", () => {
  const sam = { email: "Sam@example.test", displayName: "Sam", kind: "member" };
  const portal = () => w.open(w.boss.key, "admin");
  /** An owner in the portal with one invitation prepared. */
  const prepared = async () => {
    const { session, reference } = await portal();
    const { id } = await prepareChange(db.runtime, reference, "person.invite", sam);
    return { session, reference, id };
  };
  const invited = () => db.count("principals", "email = 'sam@example.test'");

  test("an owner invites someone after confirming exactly that", async () => {
    const { session, reference } = await portal();
    const change = await prepareChange(db.runtime, reference, "person.invite", sam);
    expect(await outcome(applyChange(db.runtime, reference, change.id))).toBe("proof_required");
    expect(await invited()).toBe(0);
    // The confirmation page shows what is stored, not what a link says.
    expect(await describeChange(db.runtime, session, change.id)).toMatchObject({
      type: "person.invite",
      request: { ...sam, email: "sam@example.test" },
    });
    await confirm(session, change.id);
    const { invitation } = await applyChange(db.runtime, reference, change.id);
    if (!invitation) throw new Error("no invitation");
    expect(await outcome(redeem(db.runtime, invitation.secret))).toBe("succeeded");
    // A lost answer is not repeated, because the code is stored nowhere.
    expect(await outcome(applyChange(db.runtime, reference, change.id))).toBe("invalid_operation");
    expect(await invited()).toBe(1);
    expect(JSON.stringify(await db.root`SELECT * FROM iam.changes`)).not.toContain(
      invitation.secret,
    );
  });

  test("parallel retries apply it once", async () => {
    const { session, reference, id } = await prepared();
    await confirm(session, id);
    const results = await Promise.all(
      Array.from({ length: 5 }, () => outcome(applyChange(db.runtime, reference, id))),
    );
    expect(results.filter((result) => result === "succeeded")).toHaveLength(1);
    expect(await invited()).toBe(1);
  });

  test("the confirmation counts for no other change and no other session", async () => {
    const { session, reference, id } = await prepared();
    const kim = { ...sam, email: "kim@example.test" };
    const second = await prepareChange(db.runtime, reference, "person.invite", kim);
    const elsewhere = await portal();
    expect(await outcome(describeChange(db.runtime, elsewhere.session, id))).toBe(
      "invalid_operation",
    );
    expect(await outcome(confirm(elsewhere.session, id))).toBe("not_found");
    await confirm(session, id);
    expect(await outcome(applyChange(db.runtime, reference, second.id))).toBe("proof_required");
    expect(await outcome(applyChange(db.runtime, elsewhere.reference, id))).toBe(
      "invalid_operation",
    );
    expect(await db.count("principals")).toBe(2);
  });

  test("a confirmation from an application counts for nothing here, nor the other way", async () => {
    await w.admitted("all", [[w.boss.id]]);
    const { session, reference } = await portal();
    const demo = await w.open(w.boss.key, "demo", session);
    expect(await outcome(prepareChange(db.runtime, demo.reference, "person.invite", sam))).toBe(
      "invalid_session",
    );
    const target = { action: "open", resourceId: w.demo.admission };
    expect(await outcome(check(db.runtime, w.policy, "demo", reference, target))).toBe(
      "invalid_session",
    );
  });

  test("it expires, and ends with the session or the owner", async () => {
    const attempt = async (before: (session: string) => Promise<unknown>) => {
      const { session, reference, id } = await prepared();
      const renewed = await confirm(session, id);
      await before(renewed);
      return outcome(applyChange(db.runtime, reference, id));
    };
    expect(await attempt(async () => db.clock.advance(5 * MINUTE))).toBe("invalid_operation");
    expect(await attempt((session) => endSession(db.runtime, session))).toBe("invalid_session");
    // Ownership is judged when the change is made, after every wait.
    const { session, reference, id } = await prepared();
    await confirm(session, id);
    const late = await whileLocked(
      db.root,
      "SELECT pg_advisory_xact_lock(hashtext('iam-administration'))",
      () => outcome(applyChange(db.runtime, reference, id)),
      () =>
        db.root.unsafe(`ALTER TABLE iam.owners DISABLE TRIGGER USER; DELETE FROM iam.owners;
          ALTER TABLE iam.owners ENABLE TRIGGER USER`),
    );
    expect(late).toBe("invalid_session");
    expect(await invited()).toBe(0);
  });

  test("a change that cannot be made is refused before anyone confirms it", async () => {
    const { reference } = await portal();
    const prepare = (type: string, input: unknown) =>
      outcome(prepareChange(db.runtime, reference, type, input));
    expect(await prepare("person.invite", { ...sam, email: "robin@example.test" })).toBe(
      "conflict",
    );
    for (const input of [
      { ...sam, email: "nonsense" },
      { ...sam, role: "owner" },
      { ...sam, displayName: "Sam\u202e" },
      { ...sam, kind: "sponsored_guest" },
      null,
    ])
      expect(await prepare("person.invite", input), JSON.stringify(input)).toBe("invalid_input");
    expect(await prepare("person.promote", sam)).toBe("invalid_input");
    expect(await db.count("changes")).toBe(0);
  });

  test("a failed audit write makes no change and keeps the confirmation", async () => {
    const { session, reference, id } = await prepared();
    await confirm(session, id);
    await db.root.unsafe(`CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS
      $$ BEGIN RAISE EXCEPTION 'audit is down'; END $$;
      CREATE TRIGGER fail BEFORE INSERT ON iam.audit_events FOR EACH ROW EXECUTE FUNCTION public.fail()`);
    await expect(applyChange(db.runtime, reference, id)).rejects.toThrow("audit is down");
    expect(await invited()).toBe(0);
    await db.root.unsafe("DROP TRIGGER fail ON iam.audit_events");
    expect(await outcome(applyChange(db.runtime, reference, id))).toBe("succeeded");
  });
});

describe("A03 what an owner can change", () => {
  let owner: { session: string; reference: string };
  beforeEach(async () => {
    owner = await w.open(w.boss.key, "admin");
  });
  const prepare = (type: string, input: unknown) =>
    prepareChange(db.runtime, owner.reference, type, input);
  const tried = (type: string, input: unknown) => outcome(prepare(type, input));
  const confirmed = async (id: string) => {
    owner.session = await confirm(owner.session, id);
  };
  const apply = (id: string) => applyChange(db.runtime, owner.reference, id);
  /** Prepares, confirms and makes one change. */
  const change = async (type: string, input: unknown) => {
    const { id, effects } = await prepare(type, input);
    await confirmed(id);
    return { effects, ...(await apply(id)) };
  };
  const reason = "Synthetic change";
  const forever = { validFrom: null, validUntil: null, reason };
  const February = { validFrom: "2030-02-01T00:00:00.000Z", validUntil: null, reason };
  const from = "from 2030-02-01 00:00 UTC";
  const june = new Date("2030-06-01T00:00:00Z");
  const setup = "once they have set up their account";
  const open = () => ({ permission: "application.open", resourceId: w.demo.admission });
  const reads = () => ({ permission: "project.read", resourceId: w.staging });
  const deploys = (resourceId = w.staging) => ({ permission: "project.deploy", resourceId });
  const robin = () => ({ principalId: w.robin.id, reason });
  const joining = (groupId: string, period: typeof forever | typeof February = forever) => ({
    ...robin(),
    groupId,
    ...period,
  });
  const newcomer = () =>
    invite(db.runtime, w.boss.id, {
      kind: "member",
      email: "new@example.test",
      displayName: "New",
    });
  /** Puts members of `db.crowd` in a group. */
  const joined = (groupId: string, address = "a%") =>
    db.root`INSERT INTO iam.memberships (id, group_id, principal_id, valid_from, assigned_by, reason, created_at)
      SELECT gen_random_uuid(), ${groupId}, id, '2029-01-01', ${w.boss.id}, 'x', now()
      FROM iam.principals WHERE email LIKE ${address}`;
  const reading = async () => {
    const { targetId: groupId } = await change("group.create", { label: "Readers" });
    const first = await change("grant.add", { groupId, rights: [open()], ...forever });
    const second = await change("grant.add", { groupId, rights: [reads()], ...forever });
    return { groupId, admission: first.targetId, read: second.targetId };
  };
  const asRobin = async () => {
    const session = await people(db).login(w.robin.key);
    const { decision, reference } = await openApplication(db.runtime, w.policy, session, "demo");
    if (!reference) return decision.outcome;
    const target = { action: "read", resourceId: w.staging };
    return (await check(db.runtime, w.policy, "demo", reference, target)).outcome;
  };
  const effectOf = async (type: string, input: unknown, name: string) =>
    (await prepare(type, input)).effects.people.find(({ person }) => person.startsWith(`${name} `));

  test("one confirmation takes someone from nothing to what they need", async () => {
    const all = { label: "Readers", principalId: w.robin.id, rights: [reads()], ...forever };
    const { effects, targetId } = await change("group.create", all);
    // Opening the application was not asked for, but nothing in it works without. So it is said.
    expect(effects.about).toEqual({
      access: "Demo\nDemo, staging: read",
      person: "robin <robin@example.test>",
    });
    expect(effects.people[0]).toMatchObject({
      gains: ["Demo", "Demo, staging: read"],
      joins: ["Readers"],
    });
    expect(await asRobin()).toBe("allow");
    // Every part is on the record as if it had been made alone.
    for (const [type, n] of Object.entries({
      "group.created": 1,
      "grant.added": 2,
      "membership.added": 1,
      "change.applied": 1,
    }))
      expect(await db.count("audit_events", `event_type = '${type}'`), type).toBe(n);
    // More for an existing group, without opening it a second time.
    const deploy = { groupId: targetId, rights: [deploys()], ...forever };
    const more = await change("grant.add", deploy);
    expect(more.effects.about.access).toBe("Demo, staging: deploy");
    expect(more.effects.people[0]?.gains).toEqual(["Demo, staging: deploy"]);
  });

  test("opening the application covers all of the time that a right does", async () => {
    const early = "2031-01-01T00:00:00.000Z";
    const late = "2032-01-01T00:00:00.000Z";
    const { targetId: groupId } = await change("group.create", { label: "Readers" });
    // It opens for a while now and again later, so a right without an end needs the rest too.
    const first = { ...forever, validUntil: early };
    await change("grant.add", { groupId, rights: [open()], ...first });
    await change("grant.add", { groupId, rights: [open()], ...forever, validFrom: late });
    const given = await change("grant.add", { groupId, rights: [reads()], ...forever });
    expect(given.effects.about.access).toBe("Demo\nDemo, staging: read");
    const between = `group_id = '${groupId}' AND permission_key = 'application.open'
      AND valid_from = '${early}' AND valid_until = '${late}'`;
    expect(await db.count("grants", between)).toBe(1);
    expect(await db.count("grants")).toBe(4);
  });

  test("a change with several parts is made whole or not at all", async () => {
    const all = { label: "Readers", principalId: w.robin.id, rights: [reads()], ...forever };
    const nobody = { ...all, principalId: crypto.randomUUID() };
    expect(await tried("group.create", nobody)).toBe("not_found");
    const twice = { ...all, rights: [reads(), reads()] };
    expect(await tried("group.create", twice)).toBe("conflict");
    // A group with something in it needs an end, even if that is "none".
    const { validUntil: _, ...silent } = all;
    expect(await tried("group.create", silent)).toBe("invalid_input");
    const many = { ...all, rights: Array.from({ length: 41 }, reads) };
    expect(await tried("group.create", many)).toBe("invalid_input");
    for (const table of ["groups", "grants", "memberships"]) expect(await db.count(table)).toBe(0);
    // The owners' own portal can't be given through any of this.
    const [portal] = await db.root`SELECT r.id FROM iam.resources r
      JOIN iam.applications a ON a.id = r.application_id WHERE a.client_id = 'admin'`;
    const admin = { ...open(), resourceId: portal.id };
    expect(await tried("group.create", { ...all, rights: [admin] })).toBe("invalid_input");
    // Someone else takes the name first.
    const { id } = await prepare("group.create", all);
    await change("group.create", { label: "Readers" });
    await confirmed(id);
    expect(await outcome(apply(id))).toBe("conflict");
    expect(await db.count("grants")).toBe(0);
  });

  test("an invitation can put someone in a group at once, and says what that gives", async () => {
    const { groupId } = await w.admitted("g");
    const asked = { kind: "member", displayName: "Kim", email: "kim@example.test", groupId };
    const { effects, targetId } = await change("person.invite", asked);
    expect(effects.about).toEqual({ group: "g", membership: "No end date" });
    expect(effects.people).toMatchObject([
      {
        person: "Kim <kim@example.test>",
        gains: [],
        willGain: ["Demo, once they have set up their account"],
        joins: ["g"],
      },
    ]);
    expect(await db.count("memberships", `principal_id = '${targetId}'`)).toBe(1);
    // A guest is in it for as long as the account lasts.
    const guest = { kind: "sponsored_guest", sponsorId: w.robin.id, displayName: "Guest" };
    const expiresAt = "2031-01-01T00:00:00.000Z";
    const visitor = { ...asked, ...guest, email: "g@example.test", expiresAt };
    const { targetId: id, effects: theirs } = await change("person.invite", visitor);
    expect(theirs.about.membership).toBe("Until the account ends");
    const [row] = await db.root`SELECT valid_until FROM iam.memberships WHERE principal_id = ${id}`;
    expect(row.valid_until.toISOString()).toBe(expiresAt);
  });

  test("groups, grants and memberships, with what each one gives and takes", async () => {
    const { groupId, admission: opening, read } = await reading();
    const added = await change("membership.add", joining(groupId));
    expect(added.effects).toEqual({
      about: { group: "Readers", person: "robin <robin@example.test>" },
      people: [
        {
          person: "robin <robin@example.test>",
          gains: ["Demo", "Demo, staging: read"],
          loses: [],
          keeps: [],
          joins: ["Readers"],
          leaves: [],
          willGain: [],
          willLose: [],
          stillGets: [],
        },
      ],
      others: 0,
      rest: { gains: [], loses: [], willGain: [], willLose: [] },
      digest: expect.any(String),
    });
    expect(await asRobin()).toBe("allow");
    // Without admission the project right is worth nothing either, and the preview knows.
    const closing = await prepare("grant.end", { groupId, grantId: opening, reason });
    expect(closing.effects.people[0]?.loses).toEqual(["Demo", "Demo, staging: read"]);
    const less = await change("grant.end", { groupId, grantId: read, reason });
    expect(less.effects.people[0]).toMatchObject({
      loses: ["Demo, staging: read"],
      keeps: ["Demo"],
    });
    expect(await asRobin()).toBe("deny");
    await change("group.rename", { groupId, label: "Visitors", reason });
    const ended = await change("group.archive", { groupId, reason });
    expect(ended.effects.people[0]).toMatchObject({ loses: ["Demo"], leaves: ["Visitors"] });
  });

  test("a second path keeps the access, and the preview says so", async () => {
    const { groupId } = await reading();
    await w.admitted("others", [[w.robin.id]]);
    const bounded = { ...joining(groupId), validUntil: "2030-02-01T00:00:00.000Z" };
    const { targetId } = await change("membership.add", bounded);
    const ending = await prepare("membership.end", { groupId, membershipId: targetId, reason });
    expect(ending.effects.people[0]).toMatchObject({
      keeps: ["Demo"],
      loses: ["Demo, staging: read until 2030-02-01 00:00 UTC"],
    });
  });

  test("access that starts later is shown as what it will give", async () => {
    const { groupId } = await reading();
    const { effects } = await change("membership.add", joining(groupId, February));
    expect(effects).toMatchObject({
      people: [{ gains: [], willGain: [`Demo ${from}`, `Demo, staging: read ${from}`] }],
    });
    // Someone who only joins later is reached by a change to the group today.
    const deploy = { groupId, rights: [deploys()], ...February };
    expect((await prepare("grant.add", deploy)).effects.people[0]?.willGain).toEqual([
      `Demo, staging: deploy ${from}`,
    ]);
    expect(await asRobin()).toBe("deny");
  });

  test("a reason can be left out, everywhere", async () => {
    const { reason: _, ...always } = forever;
    const { targetId: groupId } = await change("group.create", {
      ...{ label: "Quiet", rights: [reads()], principalId: w.robin.id },
      ...always,
    });
    const who = { principalId: w.robin.id };
    const { memberships } = await showPerson(db.runtime, owner.reference, w.robin.id);
    expect(memberships[0]?.reason).toBeNull();
    await change("membership.end", { groupId, membershipId: memberships[0]?.id });
    await change("access.give", { ...who, rights: [reads()], ...always });
    // An empty field is the same as none.
    await change("group.rename", { groupId, label: "Silent", reason: "" });
    await change("group.archive", { groupId });
    for (const type of ["sign_out", "suspend", "resume", "wipe", "remove"])
      await change(`person.${type}`, who);
    expect(await db.count("audit_events", "details ? 'reason'")).toBe(0);
    expect(
      await tried("group.create", { label: "a", ...forever, rights: [], reason: "x".repeat(501) }),
    ).toBe("invalid_input");
  });

  test("a preview that is no longer true changes nothing", async () => {
    const { groupId } = await reading();
    const { id } = await prepare("membership.add", joining(groupId));
    await confirmed(id);
    const [{ version }] = await db.root`SELECT version FROM iam.groups WHERE id = ${groupId}`;
    await addGrant(db.runtime, command(w.boss.id), {
      groupId,
      version,
      reason,
      validFrom: w.start,
      ...deploys(),
    });
    expect(await outcome(apply(id))).toBe("stale_version");
    expect(await db.count("memberships", `principal_id = '${w.robin.id}'`)).toBe(0);
    // Nothing was spent or written, but it can never become true by itself again.
    expect(await db.count("changes", `id = '${id}' AND applied_at IS NOT NULL`)).toBe(0);
  });

  test("suspend, resume, sign out, wipe, invite again and remove", async () => {
    await w.admitted("open", [[w.robin.id]]);
    const who = { principalId: w.robin.id, reason: "Synthetic lifecycle change" };
    const state = async () =>
      (await db.root`SELECT state FROM iam.principals WHERE id = ${w.robin.id}`)[0].state;
    const signedIn = () => outcome(w.open(w.robin.key));
    expect(await signedIn()).toBe("succeeded");
    const live = `principal_id = '${w.robin.id}' AND revoked_at IS NULL`;
    await change("person.sign_out", who);
    expect(await db.count("sessions", live)).toBe(0);
    expect(await signedIn()).toBe("succeeded");
    const suspended = await change("person.suspend", who);
    expect(suspended.effects.people[0]).toMatchObject({ loses: ["Demo"], leaves: [] });
    expect(await signedIn()).toBe("invalid_credential");
    expect(await tried("person.suspend", who)).toBe("not_found");
    const resumed = await change("person.resume", who);
    expect(resumed.effects.people[0]?.gains).toEqual(["Demo"]);
    // Coming back never brings an old session back.
    expect(await db.count("sessions", live)).toBe(0);
    expect(await signedIn()).toBe("succeeded");
    const wiped = await change("person.wipe", who);
    expect(wiped.effects.people[0]).toMatchObject({ loses: ["Demo"], leaves: ["open"] });
    expect([await state(), wiped.invitation?.secret.length]).toEqual(["pending", 43]);
    const again = await change("person.reinvite", { principalId: w.robin.id });
    expect(await outcome(redeem(db.runtime, wiped.invitation?.secret ?? ""))).toBe(
      "invalid_invitation",
    );
    await change("person.cancel_invitation", { principalId: w.robin.id });
    expect(await outcome(redeem(db.runtime, again.invitation?.secret ?? ""))).toBe(
      "invalid_invitation",
    );
    await change("person.remove", who);
    expect(await state()).toBe("removed");
    // Each has its reason in its own entry, because the log's first view shows only that one.
    for (const type of ["signed_out", "suspended", "resumed", "reset", "removed"])
      expect(
        await db.count(
          "audit_events",
          `event_type = 'principal.${type}' AND details->>'reason' = '${who.reason}'`,
        ),
        type,
      ).toBe(1);
    for (const type of ["person.resume", "person.wipe", "person.remove", "person.sign_out"])
      expect(await tried(type, who), type).toBe("not_found");
  });

  test("A06 erasing a removed person leaves an account without a name", async () => {
    const who = robin();
    const erase = { principalId: w.robin.id };
    const stored = async () => {
      const [person] = await db.root`SELECT display_name || ' ' || email AS text, state
        FROM iam.principals WHERE id = ${w.robin.id}`;
      const labels = await db.root`SELECT DISTINCT label FROM iam.credentials
        WHERE principal_id = ${w.robin.id}`;
      return { ...person, labels: labels.map(({ label }: { label: string }) => label) };
    };
    // Only what is over for good can be erased.
    expect(await tried("person.erase", erase)).toBe("not_found");
    await change("person.suspend", who);
    expect(await tried("person.erase", erase)).toBe("not_found");
    await change("person.remove", who);
    expect((await stored()).text).toBe("robin robin@example.test");
    const { effects } = await prepare("person.erase", erase);
    // Shown to the owner, but not written down once more.
    expect(effects).toMatchObject({ about: { person: "robin <robin@example.test>" }, people: [] });
    const [kept] = await db.root`SELECT request::text || effects::text AS text FROM iam.changes
      WHERE type = 'person.erase'`;
    expect(kept.text).not.toContain("robin");
    await change("person.erase", erase);
    const name = `Erased person ${w.robin.id.slice(0, 8)}`;
    expect(await stored()).toEqual({
      text: `${name} erased`,
      state: "removed",
      labels: ["Erased"],
    });
    expect(await tried("person.erase", erase)).toBe("not_found");
    // The log keeps what happened, under the new name. The address is free for someone else.
    expect(
      await db.count("audit_events", `event_type = 'principal.erased' AND details = '{}'`),
    ).toBe(1);
    const again = { displayName: "Robin", email: "robin@example.test", kind: "member" };
    expect(await tried("person.invite", again)).toBe("succeeded");
  });

  test("A06 a former owner can be erased, and an owner's address stays fixed until then", async () => {
    const second = await anotherOwner(db, w.boss.id);
    const rename = () =>
      outcome(db.runtime.sql`UPDATE iam.principals SET email = 'x@example.test'
        WHERE id = ${second.id}`);
    expect(await rename()).toContain("the address of an owner is fixed");
    const who = { principalId: second.id };
    await change("person.remove", { ...who, reason: "Left" });
    await change("person.erase", who);
    expect(await db.count("principals", `id = '${second.id}' AND email = 'erased'`)).toBe(1);
  });

  test("a guest has a sponsor and an end, and no open-ended membership", async () => {
    const { groupId } = await reading();
    const guest = {
      email: "guest@example.test",
      displayName: "Guest",
      kind: "sponsored_guest",
      sponsorId: w.robin.id,
      expiresAt: "2030-03-01T00:00:00.000Z",
    };
    expect(await tried("person.invite", { ...guest, sponsorId: groupId })).toBe("not_found");
    const { targetId: principalId } = await change("person.invite", guest);
    const joining = { groupId, principalId, ...forever };
    expect(await tried("membership.add", joining)).toBe("invalid_input");
    const bounded = { ...joining, validUntil: guest.expiresAt };
    expect(await tried("membership.add", bounded)).toBe("succeeded");
  });

  test("a name and an address change, and the preview names both", async () => {
    const edit = { ...robin(), displayName: "Robin Berg", email: "RB@example.test" };
    const { effects } = await change("person.edit", edit);
    expect(effects.about).toEqual({
      person: "robin <robin@example.test>",
      name: "Robin Berg, was robin",
      address: "rb@example.test, was robin@example.test",
    });
    const [row] =
      await db.root`SELECT display_name, email FROM iam.principals WHERE id = ${w.robin.id}`;
    expect(row).toEqual({ display_name: "Robin Berg", email: "rb@example.test" });
    expect(await db.count("audit_events", "event_type = 'principal.edited'")).toBe(1);
    // It is still the same account, with the same passkey.
    expect(await outcome(people(db).login(w.robin.key))).toBe("succeeded");
    const same = { ...edit, email: "rb@example.test" };
    expect(await tried("person.edit", same)).toBe("unchanged");
    const taken = { ...edit, email: "owner@example.test" };
    expect(await tried("person.edit", taken)).toBe("conflict");
    // Offline recovery finds owners by address. Their name is free.
    const boss = { ...taken, principalId: w.boss.id, displayName: "Boss" };
    expect(await tried("person.edit", { ...boss, email: "b@example.test" })).toBe("invalid_input");
    expect((await prepare("person.edit", boss)).effects.about.name).toBe("Boss, was Owner");
    const renamed = { ...edit, displayName: "x" };
    const guest = { ...renamed, sponsorId: w.boss.id, expiresAt: "2031-01-01T00:00:00Z" };
    expect(await tried("person.edit", guest)).toBe("invalid_input");
    await change("person.remove", robin());
    expect(await tried("person.edit", renamed)).toBe("not_found");
  });

  test("an edit ends an unfinished setup, so a code sent to the wrong address opens nothing", async () => {
    const until = "2031-01-01T00:00:00.000Z";
    const invite = async (name: string) => {
      const asked = { displayName: name, email: `${name}@example.test` };
      const guest = { kind: "sponsored_guest", sponsorId: w.robin.id, expiresAt: until };
      const { invitation } = await change("person.invite", { ...asked, ...guest });
      const [{ id }] = await db.root`SELECT id FROM iam.principals WHERE email = ${asked.email}`;
      const edit = { ...asked, reason, principalId: id, sponsorId: w.robin.id, expiresAt: until };
      return { edit, code: invitation?.secret ?? "" };
    };
    const refused = async (code: string) =>
      expect(await outcome(redeem(db.runtime, code))).toBe("invalid_invitation");

    const typo = await invite("typo");
    const { effects } = await change("person.edit", { ...typo.edit, email: "kim@example.test" });
    expect(effects.about.setup).toContain("Ends");
    await refused(typo.code);
    // The same for a setup that has begun, and for another sponsor.
    const begun = await invite("begun");
    await redeem(db.runtime, begun.code);
    const open = () =>
      db.count("sessions", `principal_id = '${begun.edit.principalId}' AND revoked_at IS NULL`);
    expect(await open()).toBe(1);
    await change("person.edit", { ...begun.edit, sponsorId: w.boss.id });
    expect(await open()).toBe(0);
    // A new code works, and a name alone ends nothing.
    const again = await change("person.reinvite", { principalId: typo.edit.principalId });
    const named = { ...typo.edit, email: "kim@example.test", displayName: "Kim" };
    expect((await change("person.edit", named)).effects.about.setup).toBeUndefined();
    expect(await outcome(redeem(db.runtime, again.invitation?.secret ?? ""))).toBe("succeeded");
  });

  test("a guest gets another sponsor and end, and extending an ended account revives no sign-in", async () => {
    const later = "2031-01-01T00:00:00.000Z";
    const expiresAt = new Date(later);
    const guest = await w.guest(expiresAt);
    await w.admitted("g", [[guest.id, expiresAt]]);
    const { session, reference } = await w.open(guest.key);
    const edit = {
      principalId: guest.id,
      displayName: "guest",
      email: "guest@example.test",
      reason,
    };
    const to = (sponsorId: string, until: string) => ({ ...edit, sponsorId, expiresAt: until });
    // A guest always has both, and an account is not ended by dating it back.
    expect(await tried("person.edit", { ...edit, displayName: "x" })).toBe("invalid_input");
    expect(await tried("person.edit", to(w.boss.id, "2029-01-01T00:00:00Z"))).toBe("invalid_input");
    expect(await tried("person.edit", to(guest.id, later))).toBe("invalid_input");
    const live = () => outcome(describeApplicationSession(db.runtime, "demo", reference));
    const soon = new Date(db.clock.now().getTime() + 30 * MINUTE).toISOString();
    const { effects } = await change("person.edit", to(w.boss.id, soon));
    expect(effects.about.sponsor).toBe(
      "Owner <owner@example.test>, was robin <robin@example.test>",
    );
    expect(await live()).toBe("succeeded");

    db.clock.advance(31 * MINUTE);
    owner = await w.open(w.boss.key, "admin");
    expect(await live()).toBe("invalid_session");
    const extended = await change("person.edit", to(w.boss.id, later));
    expect(extended.effects.people[0]?.gains).toEqual(["Demo until 2031-01-01 00:00 UTC"]);
    expect(await live()).toBe("invalid_session");
    expect(await outcome(openApplication(db.runtime, w.policy, session, "demo"))).toBe(
      "invalid_session",
    );
    expect(await outcome(w.open(guest.key))).toBe("succeeded");
  });

  test("the last owner stays, and open-ended access has to be asked for", async () => {
    const self = { principalId: w.boss.id, reason: "Synthetic lifecycle change" };
    expect(await tried("person.suspend", self)).toBe("last_owner");
    expect(await tried("person.remove", self)).toBe("last_owner");
    expect(await tried("person.wipe", self)).toBe("not_found");
    const { groupId } = await reading();
    const { validUntil: _, ...unsaid } = joining(groupId);
    expect(await tried("membership.add", unsaid)).toBe("invalid_input");
  });

  test("previewing leaves no trace", async () => {
    const { groupId } = await reading();
    const tables = ["memberships", "outbox", "audit_events", "invitations", "sessions"];
    const before = await Promise.all(tables.map((table) => db.count(table)));
    await prepare("membership.add", joining(groupId));
    await prepare("person.wipe", { principalId: w.robin.id, reason: "Synthetic wipe" });
    expect(await Promise.all(tables.map((table) => db.count(table)))).toEqual(before);
  });

  test("the previewed rights are the rights that decide", async () => {
    const guest = await w.guest(june);
    const { groupId } = await w.group(
      "all",
      [
        ["application.open", w.demo.admission],
        ["project.read", w.staging],
        // Without admission to the other application.
        ["project.read", w.elsewhere],
      ],
      [[w.robin.id], [guest.id, june]],
    );
    const targets = await db.root`SELECT p.id AS person, a.client_id AS client, r.id AS resource,
        c.action, c.key FROM iam.principals p, iam.applications a
      JOIN iam.resources r ON r.application_id = a.id JOIN iam.permissions c ON c.kind = r.kind`;
    /** What the decision and the preview each say, for everyone and everything. */
    const both = async (at = db.clock.now()) => {
      const decided: string[] = [];
      for (const t of targets) {
        const subject = { principalId: t.person, clientId: t.client };
        const target = { action: t.action, resourceId: t.resource };
        const facts = await gatherFacts(db.runtime.sql, at, db.runtime.open, subject, target);
        if (facts.eligible) decided.push(`${t.person} ${t.resource} ${t.key}`);
      }
      const shown = await db.runtime.sql`SELECT * FROM iam.effective_rights(${at})`;
      type Row = { principal_id: string; resource_id: string; permission_key: string };
      const previewed = shown.map(
        (row: Row) => `${row.principal_id} ${row.resource_id} ${row.permission_key}`,
      );
      expect(previewed.sort()).toEqual(decided.sort());
      const of = (id: string) => decided.filter((line) => line.startsWith(id)).length;
      return { robin: of(w.robin.id), guest: of(guest.id), boss: of(w.boss.id) };
    };
    const everything = { robin: 2, guest: 2, boss: 1 };
    expect(await both()).toEqual(everything);
    expect(await both(june)).toEqual({ ...everything, guest: 0 });
    const none = { robin: 0, guest: 0 };
    const principal = (id: string) => (set: string) =>
      `UPDATE iam.principals SET ${set} WHERE id = '${id}'`;
    const [visitor, sponsor] = [principal(guest.id), principal(w.robin.id)];
    const demo = (set: string) => `UPDATE iam.applications SET ${set} WHERE client_id = 'demo'`;
    const group = (set: string) => `UPDATE iam.groups SET ${set} WHERE id = '${groupId}'`;
    const grants = (set: string) => `UPDATE iam.grants SET ${set} WHERE group_id = '${groupId}'`;
    const opening = (set: string) => `${grants(set)} AND permission_key = 'application.open'`;
    const vetoes: [
      update: (set: string) => string,
      veto: string,
      undo: string,
      left: Partial<typeof everything>,
    ][] = [
      [visitor, "state = 'suspended'", "state = 'active'", { guest: 0 }],
      [visitor, "state = 'pending'", "state = 'active'", { guest: 0 }],
      // A sponsor takes their guests along.
      [sponsor, "state = 'suspended'", "state = 'active'", none],
      [sponsor, "expires_at = '2029-12-31'", "expires_at = NULL", none],
      [sponsor, "state = 'recovering'", "state = 'active'", none],
      [group, "state = 'archived'", "state = 'active'", none],
      [grants, "valid_from = '2030-05-01'", "valid_from = '2029-01-01'", none],
      [demo, "enabled = false", "enabled = true", none],
      [demo, "requires_device_evidence = true", "requires_device_evidence = false", none],
      [opening, "revoked_at = now()", "revoked_at = NULL", none],
    ];
    // Some of these are final, and only the database itself can take them back.
    for (const [update, veto, undo, left] of vetoes) {
      await db.force(update(veto));
      expect(await both(), update(veto)).toEqual({ ...everything, ...left });
      await db.force(update(undo));
    }
  });

  test("a sponsor's guests are shown when a change to the sponsor reaches them", async () => {
    const guest = await w.guest(june);
    await w.admitted("g", [[guest.id, june]]);
    const demo = "Demo until 2030-06-01 00:00 UTC";
    for (const type of ["person.suspend", "person.remove", "person.wipe"])
      expect(await effectOf(type, robin(), "guest"), type).toMatchObject({ loses: [demo] });
    await change("person.suspend", robin());
    expect(await effectOf("person.resume", robin(), "guest")).toMatchObject({ gains: [demo] });
  });

  test("access someone gets later is never shown as nothing", async () => {
    const issued = await newcomer();
    const { groupId } = await w.admitted("g");
    const theirs = { ...joining(groupId), principalId: issued.principalId };
    expect(await effectOf("membership.add", theirs, "New")).toMatchObject({
      gains: [],
      joins: ["g"],
      willGain: [`Demo, ${setup}`],
    });
    // The time a change is prepared and the time it is made differ. That alone changes nothing.
    const { id } = await prepare("membership.add", theirs);
    db.clock.advance(MINUTE);
    await confirmed(id);
    await apply(id);
    const deploy = { groupId, rights: [deploys(w.production)], ...forever };
    expect(await effectOf("grant.add", deploy, "New")).toMatchObject({
      gains: [],
      willGain: [`Demo, production: deploy, ${setup}`],
    });
    // Someone who joins later, and a group whose access starts later.
    await change("membership.add", joining(groupId, February));
    expect(await effectOf("grant.add", deploy, "robin")).toMatchObject({
      gains: [],
      willGain: [`Demo, production: deploy ${from}`],
    });
    const [grant] = await db.root`SELECT id FROM iam.grants WHERE group_id = ${groupId}`;
    const ending = { groupId, grantId: grant.id, reason };
    expect(await effectOf("grant.end", ending, "robin")).toMatchObject({
      loses: [],
      willLose: [`Demo ${from}`],
    });
    expect(await effectOf("grant.end", ending, "New")).toMatchObject({
      loses: [],
      willLose: [`Demo, ${setup}`],
    });
    // Suspending someone whose access has not started changes what they get then.
    expect(await effectOf("person.suspend", robin(), "robin")).toMatchObject({
      willLose: [`Demo ${from}`],
      willGain: [`Demo ${from}, once their suspension ends`],
    });
  });

  test("access to an application that is turned off is shown as waiting for it", async () => {
    const { groupId } = await w.group("g", [], [[w.robin.id]]);
    await disableApplication(db.operator, "demo");
    const admit = { groupId, rights: [open()], ...forever };
    expect(await effectOf("grant.add", admit, "robin")).toMatchObject({
      gains: [],
      willGain: ["Demo, once the application is turned on"],
    });
  });

  test("losing access now and getting it back later are both shown", async () => {
    const first = await w.admitted("now", [[w.robin.id, new Date("2030-03-01T00:00:00Z")]]);
    const next = await w.admitted("next");
    const until = { ...joining(next.groupId, February), validUntil: june.toISOString() };
    await change("membership.add", until);
    const ending = { groupId: first.groupId, membershipId: first.memberships[0], reason };
    expect(await effectOf("membership.end", ending, "robin")).toMatchObject({
      loses: ["Demo until 2030-02-01 00:00 UTC"],
      willLose: [],
      willGain: [],
      stillGets: [`Demo ${from} until 2030-06-01 00:00 UTC`],
    });
  });

  test("access that starts earlier than planned is no loss", async () => {
    const [planned, atOnce] = [await w.admitted("planned"), await w.admitted("at once")];
    const issued = await newcomer();
    for (const principalId of [w.robin.id, issued.principalId])
      await change("membership.add", { groupId: planned.groupId, principalId, ...February });
    const today = joining(atOnce.groupId);
    expect(await effectOf("membership.add", today, "robin")).toMatchObject({
      gains: ["Demo until 2030-02-01 00:00 UTC"],
      willLose: [],
      stillGets: [`Demo ${from}`],
    });
    const theirs = { ...today, principalId: issued.principalId };
    expect(await effectOf("membership.add", theirs, "New")).toMatchObject({
      willGain: [`Demo until 2030-02-01 00:00 UTC, ${setup}`],
      willLose: [],
      stillGets: [`Demo ${from}, ${setup}`],
    });
  });

  test("a grant that starts later is found through the group and through its members", async () => {
    const { groupId } = await w.group("g", [], []);
    await change("grant.add", { groupId, rights: [open()], ...February });
    expect(await effectOf("membership.add", joining(groupId), "robin")).toMatchObject({
      gains: [],
      willGain: [`Demo ${from}`],
    });
    await change("membership.add", joining(groupId));
    const suspended = `Demo ${from}, once their suspension ends`;
    expect(await effectOf("person.suspend", robin(), "robin")).toMatchObject({
      willLose: [`Demo ${from}`],
      willGain: [suspended],
    });
    await change("person.suspend", robin());
    expect(await effectOf("person.resume", robin(), "robin")).toMatchObject({
      willLose: [],
      willGain: [`Demo ${from}`],
    });
  });

  test("a suspension says that access comes back, a removal does not", async () => {
    await w.admitted("g", [[w.robin.id]]);
    expect(await effectOf("person.suspend", robin(), "robin")).toMatchObject({
      loses: ["Demo"],
      willGain: ["Demo, once their suspension ends"],
    });
    expect(await effectOf("person.remove", robin(), "robin")).toMatchObject({
      loses: ["Demo"],
      willGain: [],
    });
  });

  test("a preview stays quick with many people, kinds of access and starting dates", async () => {
    const keys = Array.from({ length: 40 }, (_, n) => `p${n}`);
    const big = await registerApplication(db.operator, {
      clientId: "big",
      name: "Big",
      actions: { project: ["read"] },
      resources: keys.map((key) => ({ kind: "project", key, label: key })),
    });
    const { groupId } = await w.group(
      "many",
      [
        ["application.open", w.demo.admission],
        ["application.open", big.admission],
      ],
      [],
    );
    await db.root`INSERT INTO iam.grants (id, group_id, permission_key, resource_id, kind, valid_from, issued_by, reason, created_at)
      SELECT gen_random_uuid(), ${groupId}, 'project.read', r.id, 'project', '2029-01-01', ${w.boss.id}, 'x', now()
      FROM iam.resources r JOIN iam.applications a ON a.id = r.application_id
      WHERE a.client_id = 'big' AND r.kind = 'project'`;
    await db.crowd(2000, "active");
    await db.root`INSERT INTO iam.memberships (id, group_id, principal_id, valid_from, assigned_by, reason, created_at)
        SELECT gen_random_uuid(), ${groupId}, id,
          timestamptz '2030-02-01' + length(md5(email)) * interval '1 day' + (hashtext(email) % 40) * interval '1 day',
          ${w.boss.id}, 'x', now() FROM iam.principals WHERE email LIKE 'a%'`;
    await db.root`ANALYZE`;
    const read = { groupId, rights: [reads()], ...forever };
    // A repeated statement may get one plan for all values, which knows nothing about these.
    for (const plan of ["force_generic_plan", "force_custom_plan"]) {
      const service = await db.runtimeWith({ plan_cache_mode: plan });
      const [{ mode }] = await service.sql`SELECT current_setting('plan_cache_mode') AS mode`;
      expect(mode).toBe(plan);
      for (let i = 0; i < 3; i++) {
        const started = performance.now();
        const { effects } = await prepareChange(service, owner.reference, "grant.add", read);
        expect(effects.others).toBe(1970);
        const took = performance.now() - started;
        console.log(plan, Math.round(took));
        // Everyone else waits at most five seconds for the lock this holds.
        expect(took).toBeLessThan(3500);
      }
      await service.sql.close();
    }
  }, 60_000);

  test("a change that takes too long is stopped before others give up waiting", async () => {
    const { groupId } = await w.admitted("g", [[w.robin.id]]);
    await db.root.begin(async (tx) => {
      await tx`SELECT 1 FROM iam.groups WHERE id = ${groupId} FOR UPDATE`;
      expect(await tried("group.archive", { groupId, reason })).toBe("too_slow");
    });
    expect(await db.count("changes", "type = 'group.archive'")).toBe(0);
    expect(await tried("group.archive", { groupId, reason })).toBe("succeeded");
  });

  test("a group someone else renames does not spoil a change that is waiting", async () => {
    const { groupId } = await w.group("g", [], [[w.robin.id]]);
    const other = await w.admitted("unrelated", [[w.robin.id]]);
    const read = { groupId, rights: [reads()], ...forever };
    const { id } = await prepare("grant.add", read);
    await change("group.rename", { groupId: other.groupId, label: "renamed", reason });
    await confirmed(id);
    expect(await outcome(apply(id))).toBe("succeeded");
  });

  test("joining a group later says when, also if someone is in it already", async () => {
    const until = new Date("2030-01-15T00:00:00Z");
    const { groupId } = await w.group("empty", [], [[w.robin.id, until]]);
    const later = joining(groupId, February);
    expect(await effectOf("membership.add", later, "robin")).toMatchObject({
      joins: [`empty ${from}`],
    });
    const seconds = { ...later, validFrom: "2030-02-01T00:00:05.000Z" };
    expect(await effectOf("membership.add", seconds, "robin")).toMatchObject({
      joins: ["empty from 2030-02-01 00:00:05 UTC"],
    });
  });

  test("two applications with the same name can be told apart", async () => {
    const twin = await registerApplication(db.operator, {
      clientId: "twin",
      name: "Demo",
      resources: [],
      actions: {},
    });
    const { groupId } = await w.admitted("g", [[w.robin.id]]);
    const admit = { ...open(), resourceId: twin.admission };
    const { effects } = await prepare("grant.add", { groupId, rights: [admit], ...forever });
    expect(effects.about.access).toBe("Demo (twin)");
    expect(effects.people[0]).toMatchObject({ gains: ["Demo (twin)"], keeps: ["Demo (demo)"] });
  });

  test("an attempt with a session that is over is on the record, a made-up one is not", async () => {
    await endSession(db.runtime, owner.session);
    const refused = async (reference: string) => {
      const input = { label: "Late" };
      const code = await outcome(prepareChange(db.runtime, reference, "group.create", input));
      return [
        code,
        await db.count("audit_events", "event_type = 'change.prepared' AND outcome = 'denied'"),
      ];
    };
    expect(await refused("x".repeat(43))).toEqual(["invalid_session", 0]);
    expect(await refused(owner.reference)).toEqual(["invalid_session", 1]);
    expect(await db.count("audit_events", `outcome = 'denied' AND actor_id = '${w.boss.id}'`)).toBe(
      1,
    );
  });

  test("someone who is only counted in the preview still counts", async () => {
    const { groupId } = await w.admitted("many");
    await db.crowd(32, "active");
    await joined(groupId);
    const { id, effects } = await prepare("group.archive", { groupId, reason });
    expect([effects.people.length, effects.others]).toEqual([30, 2]);
    // One of the two others is replaced by someone else who is not shown either.
    const shown = effects.people.map(({ person }) => person.split(" ")[0] ?? "");
    const names = Array.from({ length: 32 }, (_, i) => `a${i + 1}`);
    const hidden = names.find((name) => !shown.includes(name)) ?? "";
    await db.root`UPDATE iam.principals SET display_name = ${`${hidden}b`} WHERE display_name = ${hidden}`;
    await confirmed(id);
    expect(await outcome(apply(id))).toBe("stale_version");
  });

  test("what only people beyond the first page gain is named too", async () => {
    // Zoe has a right that waits for the application to open. Nobody who is shown has it.
    const { groupId } = await w.group("many", [], []);
    const { groupId: half } = await w.group("half", [["project.deploy", w.staging]], []);
    await db.crowd(31, "active");
    await db.root`UPDATE iam.principals SET display_name = 'zoe' WHERE display_name = 'a31'`;
    await joined(groupId);
    await joined(half, "a31@%");
    const change = await prepare("grant.add", { groupId, rights: [reads()], ...forever });
    expect(change.effects.others).toBe(1);
    expect(JSON.stringify(change.effects.people)).not.toContain("deploy");
    expect(change.effects.rest?.gains).toEqual([
      "Demo",
      "Demo, staging: deploy",
      "Demo, staging: read",
    ]);
    expect(
      String(await becomes(await describeChange(db.runtime, owner.session, change.id))),
    ).toContain("Demo, staging: deploy");
  });

  const page = async (type: string, request: unknown) => {
    const { id } = await prepare(type, request);
    const stored = await describeChange(db.runtime, owner.session, id);
    return `${await becomes(stored)} ${await askedFor(stored)}`;
  };
  test("a wipe says that it ends a suspension, and an edit that it ends sign-ins", async () => {
    const wipe = { principalId: w.robin.id, reason: "Synthetic lifecycle change" };
    expect(await page("person.wipe", wipe)).not.toContain("suspension");
    const until = "2031-01-01T00:00:00.000Z";
    const guest = await w.guest(new Date(until));
    const edit = {
      ...{ principalId: guest.id, displayName: "Visitor", email: "guest@example.test", reason },
      ...{ sponsorId: w.robin.id, expiresAt: until },
    };
    expect(await page("person.edit", edit)).not.toContain("Ends every sign-in");
    // Two more who are not done. Only one of them has used the code.
    const details = { kind: "sponsored_guest", sponsorId: w.robin.id, expiresAt: until };
    const invited = async (name: string) => {
      const asked = { displayName: name, email: `${name}@example.test`, ...details };
      const made = await change("person.invite", asked);
      const { displayName, email, sponsorId, expiresAt } = asked;
      const same = { principalId: made.targetId, email, sponsorId, expiresAt, reason };
      return { ...made, rename: { ...same, displayName: `${displayName} Doe` } };
    };
    const [waiting, begun] = [await invited("ann"), await invited("ben")];
    await redeem(db.runtime, begun.invitation?.secret ?? "");
    expect(await page("person.edit", begun.rename)).not.toContain("new invitation");
    await change("person.suspend", { principalId: w.robin.id, reason });
    expect(await page("person.wipe", wipe)).toContain("no longer suspended");
    expect(await page("person.edit", edit)).toContain("Ends every sign-in");
    expect(await page("person.edit", begun.rename)).toContain("They need a new invitation");
    expect(await page("person.edit", waiting.rename)).not.toContain("new invitation");
  });

  test("ending one of two periods says which one", async () => {
    const { groupId } = await w.group("g", [], []);
    const until = "2030-01-20T00:00:00.000Z";
    await change("grant.add", { groupId, rights: [open()], ...forever, validUntil: until });
    const { targetId: grantId } = await change("grant.add", {
      groupId,
      rights: [open()],
      ...February,
    });
    expect(await page("grant.end", { groupId, grantId, reason })).toContain(from);
    const joins = { groupId, principalId: w.robin.id };
    await change("membership.add", { ...joins, ...forever, validUntil: until });
    const { targetId: membershipId } = await change("membership.add", { ...joins, ...February });
    expect(await page("membership.end", { groupId, membershipId, reason })).toContain(from);
  });

  test("two resources with the same name can be told apart", async () => {
    const twin = await registerApplication(db.operator, {
      clientId: "twin",
      name: "Twin",
      actions: { project: ["read"] },
      resources: ["a", "b"].map((key) => ({ kind: "project", key, label: "Main" })),
    });
    const { a, b } = twin.resources as { a: string; b: string };
    const { groupId } = await w.group(
      "g",
      [
        ["application.open", twin.admission],
        ["project.read", a],
      ],
      [[w.robin.id]],
    );
    const second = { groupId, rights: [{ ...reads(), resourceId: b }], ...forever };
    const { effects } = await prepare("grant.add", second);
    expect(effects.about.access).toBe("Twin, Main (project b): read");
    expect(effects.people[0]?.gains).toEqual(["Twin, Main (project b): read"]);
  });
});
