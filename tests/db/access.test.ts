import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  applyOperation,
  check,
  openApplication,
  type Policy,
  recordApplicationActivity,
} from "../../apps/iam/src/access.ts";
import { redeem } from "../../apps/iam/src/enrollment.ts";
import { revokeGrant, revokeMembership } from "../../apps/iam/src/groups.ts";
import { disableApplication } from "../../apps/iam/src/lifecycle.ts";
import { revokeCredential } from "../../apps/iam/src/passkeys.ts";
import { PolicyUnavailable } from "../../apps/iam/src/policy.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { endSession, takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { checkSources, type SignalSource } from "../../apps/iam/src/signals.ts";
import { SoftAuthenticator } from "./authenticator.ts";
import { freshDatabase, outcome, whileLocked } from "./database.ts";
import { people } from "./people.ts";
import { command, realPolicy, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
});
afterEach(() => db.close());

const reason = "Synthetic change";
const change = { version: "1.2.3" };
const ask = async (
  reference: string,
  action: string,
  resourceId: string,
  options: { clientId?: string; policy?: Policy } = {},
) =>
  (
    await check(db.runtime, options.policy ?? w.policy, options.clientId ?? "demo", reference, {
      action,
      resourceId,
      ...(action === "deploy" ? { change } : {}),
    })
  ).outcome;
const count = async (table: string, where = "true") =>
  (await db.root.unsafe(`SELECT count(*)::int AS n FROM iam.${table} WHERE ${where}`))[0].n;
const lastDecision = async () =>
  (
    await db.root`SELECT target_id, reason_code, details FROM iam.audit_events
      WHERE event_type = 'access.decided' ORDER BY sequence DESC LIMIT 1`
  )[0];
const lastReason = async () => (await lastDecision()).reason_code;

type Group = Awaited<ReturnType<typeof w.group>>;
/** The owner takes one of the group's grants away, counted in the order they were given. */
const revoke = ({ groupId, version, grants }: Group, index = 0) =>
  revokeGrant(db.runtime, command(w.boss.id), {
    groupId,
    version,
    reason,
    grantId: grants[index] ?? "",
  });
/** A group that opens Demo and gives one right in staging. */
const stagingGroup = (label: string, permission: string, principalId: string, until?: Date) =>
  w.group(
    label,
    [
      ["application.open", w.demo.admission],
      [permission, w.staging],
    ],
    [until ? [principalId, until] : [principalId]],
  );
const minutesIn = (minutes: number) => new Date(w.start.getTime() + minutes * MINUTE);

/** Staging operators and production reviewers, as in the documentation. */
async function robinsGroups() {
  const admission: [string, string] = ["application.open", w.demo.admission];
  const operators = await w.group(
    "staging-operators",
    [admission, ["project.read", w.staging], ["project.deploy", w.staging]],
    [[w.robin.id]],
  );
  const reviewers = await w.group(
    "production-reviewers",
    [admission, ["project.read", w.production]],
    [[w.robin.id]],
  );
  return { operators, reviewers };
}

describe("P01 exact paths", () => {
  test("staging deploy and production read never add up to production deploy", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    expect(await ask(reference, "read", w.staging)).toBe("allow");
    expect(await ask(reference, "deploy", w.staging)).toBe("step_up");
    expect(await ask(reference, "read", w.production)).toBe("allow");
    expect(await ask(reference, "deploy", w.production)).toBe("deny");
    expect(await lastReason()).toBe("no_grant");
  });

  test("a missing action, resource or group denies", async () => {
    // The grant to deploy production sits in a group Robin is not in.
    await w.group("deployers", [["project.deploy", w.production]], [[w.boss.id]]);
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    expect(await ask(reference, "deploy", w.production)).toBe("deny");
    expect(await ask(reference, "delete", w.staging)).toBe("deny");
    expect(await ask(reference, "read", crypto.randomUUID())).toBe("deny");
    expect(await ask(reference, "read", "not-an-id")).toBe("deny");
    // A resource of another application, even with a grant on it.
    await w.group("elsewhere", [["project.read", w.elsewhere]], [[w.robin.id]]);
    expect(await ask(reference, "read", w.elsewhere)).toBe("deny");
    expect(await lastReason()).toBe("unknown_operation");
  });

  test("a grant without admission to the application denies", async () => {
    const readers = await w.group("readers", [["project.read", w.staging]], [[w.robin.id]]);
    const session = await people(db).login(w.robin.key);
    const refused = await openApplication(db.runtime, w.policy, session, "demo");
    expect([refused.decision.outcome, refused.reference]).toEqual(["deny", undefined]);

    // Admission may come through another group, and ends live.
    const admitted = await w.group(
      "admitted",
      [["application.open", w.demo.admission]],
      [[w.robin.id]],
    );
    const { reference } = await w.open(w.robin.key);
    expect(await ask(reference, "read", w.staging)).toBe("allow");
    await revoke(admitted);
    expect(await ask(reference, "read", w.staging)).toBe("deny");
    expect(await lastReason()).toBe("not_admitted");
    expect(readers.grants).toHaveLength(1);
  });

  test("losing admission here is not made up for by admission elsewhere", async () => {
    await w.group("other", [["application.open", w.other.admission]], [[w.robin.id]]);
    await w.group("staging", [["project.read", w.staging]], [[w.robin.id]]);
    const here = await w.group("here", [["application.open", w.demo.admission]], [[w.robin.id]]);
    const { reference } = await w.open(w.robin.key);
    expect(await ask(reference, "read", w.staging)).toBe("allow");
    await revoke(here);
    expect(await ask(reference, "read", w.staging)).toBe("deny");
    expect(await lastReason()).toBe("not_admitted");
  });

  test("admission to one application says nothing about another", async () => {
    await w.group("other", [["application.open", w.other.admission]], [[w.robin.id]]);
    await w.group("staging", [["project.read", w.staging]], [[w.robin.id]]);
    const session = await people(db).login(w.robin.key);
    const { decision } = await openApplication(db.runtime, w.policy, session, "demo");
    expect(decision.outcome).toBe("deny");
  });
});

describe("P02 independent paths", () => {
  test("access lasts until the last path ends, without a scheduled job", async () => {
    const until = minutesIn(20);
    const { operators } = await robinsGroups();
    await w.group("temporary", [["project.read", w.staging]], [[w.robin.id, until]]);
    const { reference } = await w.open(w.robin.key);
    const [membershipId = ""] = operators.memberships;
    const { groupId, version } = operators;
    const request = { groupId, version, reason, membershipId };
    await revokeMembership(db.runtime, command(w.boss.id), request);
    expect(await ask(reference, "read", w.staging)).toBe("allow");
    db.clock.advance(20 * MINUTE - 1);
    expect(await ask(reference, "read", w.staging)).toBe("allow");
    db.clock.advance(1);
    expect(await ask(reference, "read", w.staging)).toBe("deny");
  });

  test("the audit record names every path", async () => {
    await robinsGroups();
    await w.group("second", [["project.read", w.staging]], [[w.robin.id]]);
    const { reference } = await w.open(w.robin.key);
    await ask(reference, "read", w.staging);
    const { details } = await lastDecision();
    expect(details.paths).toHaveLength(2);
    expect(details).toMatchObject({ client: "demo", permission: "project.read" });
  });
});

test("P07 the log says which policies were expected, never that they were verified", async () => {
  await robinsGroups();
  const { reference } = await w.open(w.robin.key);
  const down: Policy = {
    ...w.policy,
    digest: "d1",
    evaluator: () => Promise.reject(new PolicyUnavailable("down")),
  };
  for (const [policy, digest] of [
    [w.policy, "expected"],
    [down, "d1"],
  ] as const) {
    await ask(reference, "read", w.staging, { policy });
    const { details } = await lastDecision();
    expect(details).toMatchObject({
      expectedPolicy: policy.revision,
      expectedPolicyDigest: digest,
    });
    expect(Object.keys(details).filter((name) => /policy|verif|active/i.test(name))).toEqual([
      "expectedPolicy",
      "expectedPolicyDigest",
    ]);
  }
});

describe("P02 windows", () => {
  // Each row in turn is not yet valid, or no longer.
  for (const table of ["memberships", "grants"])
    for (const [name, window] of [
      ["future", "valid_from = '2040-01-01'"],
      ["past", "valid_from = '2020-01-01', valid_until = '2029-12-31'"],
    ])
      test(`a ${name} window in ${table} denies`, async () => {
        await robinsGroups();
        const { reference } = await w.open(w.robin.key);
        const only =
          table === "grants"
            ? `permission_key = 'project.read'`
            : `group_id IN (SELECT group_id FROM iam.grants WHERE resource_id = '${w.staging}')`;
        await db.force(`UPDATE iam.${table} SET ${window} WHERE ${only}`);
        expect(await ask(reference, "read", w.staging)).toBe("deny");
        expect(await lastReason()).toBe("no_grant");
      });
});

describe("P03 vetoes beat grants", () => {
  test("a disabled application", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    await disableApplication(db.operator, "demo");
    expect(await ask(reference, "read", w.staging)).toBe("deny");
    expect(await lastReason()).toBe("application_disabled");
    await db.root`UPDATE iam.applications SET enabled = true WHERE client_id = ${"demo"}`;
    expect(await ask(reference, "read", w.staging)).toBe("allow");
  });

  test("required device evidence that nothing can supply", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    await db.operator.sql`UPDATE iam.applications SET requires_device_evidence = true`;
    expect(await ask(reference, "read", w.staging)).toBe("deny");
    expect(await ask(reference, "deploy", w.staging)).toBe("deny");
    expect(await lastReason()).toBe("device_evidence_missing");
  });

  test("an expired guest and a suspended sponsor", async () => {
    const sponsor = await people(db).person(w.boss.id, "sam");
    const expiresAt = minutesIn(60);
    const guest = await people(db).person(w.boss.id, "guest", {
      kind: "sponsored_guest",
      sponsorId: sponsor.id,
      expiresAt,
    });
    await stagingGroup("guests", "project.read", guest.id, expiresAt);
    const { reference } = await w.open(guest.key);
    expect(await ask(reference, "read", w.staging)).toBe("allow");
    await db.root`UPDATE iam.principals SET state = 'suspended' WHERE id = ${sponsor.id}`;
    expect(await ask(reference, "read", w.staging)).toBe("deny");
    expect(await lastReason()).toBe("sponsor_inactive");
    await db.root`UPDATE iam.principals SET state = 'active' WHERE id = ${sponsor.id}`;
    // Shorten the account, not the membership.
    await db.root`UPDATE iam.principals SET expires_at = ${minutesIn(1)} WHERE id = ${guest.id}`;
    db.clock.advance(MINUTE);
    expect(await ask(reference, "read", w.staging)).toBe("deny");
    expect(await lastReason()).toBe("account_inactive");
  });

  test("any ended session: sign-out, lost key, suspension, idle and absolute limits", async () => {
    await robinsGroups();
    const gone = async (reference: string) => outcome(ask(reference, "read", w.staging));
    const { login, stepUp, enroll } = people(db);

    const signedOut = await w.open(w.robin.key);
    await endSession(db.runtime, signedOut.session);
    expect(await gone(signedOut.reference)).toBe("invalid_session");

    // Signed in with a second key, which is then revoked from the first.
    const lost = new SoftAuthenticator();
    await enroll(await stepUp(await login(w.robin.key), w.robin.key, { purpose: "add_key" }), lost);
    const withLost = await w.open(lost);
    const [{ id: credentialId }] = await db.root`SELECT id FROM iam.credentials
      WHERE credential_id = ${lost.id}`;
    const target = { purpose: "revoke_key", credentialId } as const;
    const mine = await stepUp(await login(w.robin.key), w.robin.key, target);
    await revokeCredential(db.runtime, mine, credentialId);
    expect(await gone(withLost.reference)).toBe("invalid_session");

    const idle = await w.open(w.robin.key);
    db.clock.advance(30 * MINUTE - 1);
    expect(await gone(idle.reference)).toBe("succeeded");
    // Asking did not extend it.
    db.clock.advance(1);
    expect(await gone(idle.reference)).toBe("invalid_session");

    const long = await w.open(w.robin.key);
    for (let i = 0; i < 23; i++) {
      db.clock.advance(20 * MINUTE);
      await recordApplicationActivity(db.runtime, "demo", long.reference);
      expect(await gone(long.reference)).toBe("succeeded");
    }
    db.clock.advance(20 * MINUTE);
    expect(await gone(long.reference)).toBe("invalid_session");

    const suspended = await w.open(w.robin.key);
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "suspended");
    expect(await gone(suspended.reference)).toBe("invalid_session");
  });

  test("a sponsor whose own account has expired", async () => {
    const sponsor = await people(db).person(w.boss.id, "sam", { expiresAt: minutesIn(10) });
    const expiresAt = minutesIn(60);
    const extra = { kind: "sponsored_guest", sponsorId: sponsor.id, expiresAt } as const;
    const guest = await people(db).person(w.boss.id, "guest", extra);
    await stagingGroup("guests", "project.read", guest.id, expiresAt);
    const { reference } = await w.open(guest.key);
    expect(await ask(reference, "read", w.staging)).toBe("allow");
    db.clock.advance(10 * MINUTE);
    expect(await ask(reference, "read", w.staging)).toBe("deny");
    expect(await lastReason()).toBe("sponsor_inactive");
  });

  test("B02 another application cannot use the reference", async () => {
    await robinsGroups();
    await w.group("other", [["application.open", w.other.admission]], [[w.robin.id]]);
    const { reference } = await w.open(w.robin.key);
    expect(await outcome(ask(reference, "read", w.staging, { clientId: "other" }))).toBe(
      "invalid_session",
    );
    expect(await outcome(ask("x".repeat(43), "read", w.staging))).toBe("invalid_session");
  });
});

/** The real policy, with something happening just before its answer arrives. */
const during = (happen: () => Promise<unknown>): Policy => ({
  revision: "r1",
  digest: "expected",
  evaluator: async (input) => {
    const answer = await w.policy.evaluator(input);
    await happen();
    return answer;
  },
});

describe("answers reflect the present", () => {
  test("a grant revoked or a session ended while the policy service answers denies", async () => {
    const { operators } = await robinsGroups();
    const first = await w.open(w.robin.key);
    const revoked = during(() => revoke(operators, 1));
    expect(await ask(first.reference, "read", w.staging, { policy: revoked })).toBe("deny");
    const signOut = during(() => endSession(db.runtime, first.session));
    const asked = ask(first.reference, "read", w.production, { policy: signOut });
    expect(await outcome(asked)).toBe("invalid_session");
  });

  test("PV5 the policy is asked about names, and its answer counts only for the same ones", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    const asked: unknown[] = [];
    const watched: Policy = {
      ...w.policy,
      evaluator: (input) => {
        asked.push(input.resource);
        return w.policy.evaluator(input);
      },
    };
    expect(await ask(reference, "read", w.staging, { policy: watched })).toBe("allow");
    await openApplication(db.runtime, watched, await people(db).login(w.robin.key), "demo");
    expect(asked).toEqual([
      { kind: "project", application: "demo", key: "staging" },
      { kind: "application", application: "demo", key: "self" },
    ]);
    const renamed = during(
      () => db.root`UPDATE iam.resources SET key = 'renamed' WHERE id = ${w.staging}`,
    );
    expect(await ask(reference, "read", w.staging, { policy: renamed })).toBe("deny");
    expect(await lastReason()).toBe("facts_changed");
  });

  test("a denial records the resource, and a step-up its operation", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    await ask(reference, "deploy", w.production);
    expect(await lastDecision()).toMatchObject({
      target_id: w.production,
      details: { permission: "project.deploy", decision: "deny" },
    });
    await ask(reference, "deploy", w.staging);
    const [{ id }] = await db.root`SELECT id FROM iam.operations`;
    expect((await lastDecision()).details.operation).toBe(id);
  });

  test("one application's bad references hide no other failures", async () => {
    for (let i = 0; i < 30; i++)
      await Promise.all(
        Array.from({ length: 5 }, () => outcome(ask("x".repeat(43), "read", w.staging))),
      );
    expect(await count("audit_events", "actor_kind = 'anonymous'")).toBeLessThanOrEqual(120);
    await outcome(redeem(db.runtime, "wrong"));
    await outcome(ask("x".repeat(43), "read", w.staging, { clientId: "other" }));
    expect(
      await count("audit_events", "event_type = 'invitation.redeemed' AND outcome = 'denied'"),
    ).toBe(1);
    expect(await count("audit_events", "details->>'client' = 'other' AND outcome = 'denied'")).toBe(
      1,
    );
  });

  test("made-up operations cannot fill the audit log", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    const target = { action: "deploy", resourceId: w.staging, change };
    const invent = () =>
      applyOperation(db.runtime, w.policy, "demo", reference, crypto.randomUUID(), target);
    for (let i = 0; i < 30; i++)
      await Promise.all(Array.from({ length: 5 }, () => outcome(invent())));
    const refused = "event_type = 'operation.applied' AND outcome = 'denied'";
    expect(await count("audit_events", refused)).toBeGreaterThanOrEqual(100);
    expect(await count("audit_events", refused)).toBeLessThanOrEqual(120);
    // Someone else's refusals are still recorded.
    await outcome(
      revokeGrant(db.runtime, command(w.robin.id), {
        groupId: w.staging,
        version: 1,
        reason,
        grantId: w.staging,
      }),
    );
    expect(await count("audit_events", "event_type = 'grant.revoked' AND outcome = 'denied'")).toBe(
      1,
    );
  });

  test("asking again for the same change offers the same operation", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    for (let i = 0; i < 5; i++) expect(await ask(reference, "deploy", w.staging)).toBe("step_up");
    expect(await count("operations")).toBe(1);
    // What the person will be asked to confirm.
    const [row] = await db.root`SELECT change FROM iam.operations`;
    expect(row.change).toEqual(change);
    await expect(db.runtime.sql`UPDATE iam.operations SET change = '{}'`.execute()).rejects.toThrow(
      "permission denied",
    );
    db.clock.advance(4 * MINUTE);
    await ask(reference, "deploy", w.staging);
    expect(await count("operations")).toBe(2);
  });
});

describe("P04 without a trustworthy policy answer", () => {
  test("nothing is allowed and no step-up starts", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    const failing: Policy = {
      revision: "r1",
      digest: "expected",
      evaluator: async () => {
        throw new PolicyUnavailable("down");
      },
    };
    // The real service, asked for a revision it does not have.
    for (const policy of [failing, await realPolicy("r2")]) {
      expect(await ask(reference, "read", w.staging, { policy })).toBe("unavailable");
      expect(await ask(reference, "deploy", w.staging, { policy })).toBe("unavailable");
      const session = await people(db).login(w.robin.key);
      const opened = await openApplication(db.runtime, policy, session, "demo");
      expect([opened.decision.outcome, opened.reference]).toEqual(["unavailable", undefined]);
    }
    expect(await count("operations")).toBe(0);
  });

  test("an ineligible person gets no challenge", async () => {
    await robinsGroups();
    const { reference } = await w.open(w.robin.key);
    expect(await ask(reference, "deploy", w.production)).toBe("deny");
    expect(await count("operations")).toBe(0);
  });
});

describe("A01 protected operations", () => {
  const target = () => ({ action: "deploy", resourceId: w.staging, change });
  /** Asks to deploy, and returns the operation that waits for a passkey. */
  async function offered(reference: string) {
    const decision = await check(db.runtime, w.policy, "demo", reference, target());
    if (decision.outcome !== "step_up") throw new Error(decision.outcome);
    return decision.operation;
  }
  const confirm = (session: string, operationId: string, key = w.robin.key) =>
    people(db).stepUp(session, key, { purpose: "operation", operationId });
  /** Robin asks to deploy and verifies with the passkey for exactly that. */
  async function verified() {
    const groups = await robinsGroups();
    const { session, reference } = await w.open(w.robin.key);
    const operation = await offered(reference);
    const rotated = await confirm(session, operation);
    return { ...groups, rotated, reference, operation };
  }
  const apply = (
    { reference, operation }: { reference: string; operation: string },
    options: { policy?: Policy; target?: ReturnType<typeof target>; clientId?: string } = {},
  ) =>
    applyOperation(
      db.runtime,
      options.policy ?? w.policy,
      options.clientId ?? "demo",
      reference,
      operation,
      options.target ?? target(),
    ).then((decision) => decision.outcome);
  const applied = () => count("operations", "applied_at IS NOT NULL");

  test("one verification applies one change, also under parallel retries", async () => {
    const ready = await verified();
    const attempts = Array.from({ length: 5 }, () => outcome(apply(ready)));
    const results = await Promise.all(attempts);
    expect(results.filter((r) => r === "succeeded")).toHaveLength(1);
    expect(await applied()).toBe(1);
    expect(await outcome(apply(ready))).toBe("invalid_operation");
    expect(
      await count("audit_events", "event_type = 'operation.applied' AND outcome = 'success'"),
    ).toBe(1);
  });

  test("the proof counts only for this target, payload, session and application", async () => {
    const ready = await verified();
    const refused = [
      { target: { ...target(), resourceId: w.production } },
      { target: { ...target(), action: "read" } },
      { target: { ...target(), change: { version: "6.6.6" } } },
    ];
    for (const options of refused)
      expect(await outcome(apply(ready, options))).toBe("invalid_operation");
    expect(await outcome(apply(ready, { clientId: "other" }))).toBe("invalid_session");
    const second = await w.open(w.robin.key);
    expect(await outcome(apply({ ...ready, reference: second.reference }))).toBe(
      "invalid_operation",
    );
    expect(await applied()).toBe(0);
    expect(await apply(ready)).toBe("allow");
  });

  test("without verification, or with a stale one, nothing is applied", async () => {
    await robinsGroups();
    const { session, reference } = await w.open(w.robin.key);
    const operation = await offered(reference);
    expect(await outcome(apply({ reference, operation }))).toBe("proof_required");
    const rotated = await confirm(session, operation);
    db.clock.advance(5 * MINUTE);
    expect(await outcome(apply({ reference, operation }))).toBe("invalid_operation");
    // An expired operation cannot be verified either, nor can someone else's.
    expect(await outcome(confirm(rotated, operation))).toBe("not_found");
    const fresh = await offered(reference);
    const bosses = await people(db).login(w.boss.key);
    expect(await outcome(confirm(bosses, fresh, w.boss.key))).toBe("not_found");
    expect(await applied()).toBe(0);
  });

  test("a grant revoked after verification blocks the change", async () => {
    const ready = await verified();
    await revoke(ready.operators, 2);
    expect(await apply(ready)).toBe("deny");
    expect(await applied()).toBe(0);
  });

  test("a session that ends while the policy service answers blocks the change", async () => {
    const ready = await verified();
    // Through the second reference check only, since the first already passed.
    const [{ id }] =
      await db.root`SELECT session_id AS id FROM iam.rp_sessions ORDER BY created_at DESC LIMIT 1`;
    const end = during(() => db.root`UPDATE iam.sessions SET revoked_at = now() WHERE id = ${id}`);
    expect(await outcome(apply(ready, { policy: end }))).toBe("invalid_session");
    expect(await applied()).toBe(0);
  });

  test("sign-out, revocation and disabling wait for a change that is being applied", async () => {
    const ready = await verified();
    const [{ digest }] = await db.root`SELECT s.digest FROM iam.sessions s
      JOIN iam.rp_sessions r ON r.session_id = s.id ORDER BY s.created_at DESC LIMIT 1`;
    expect(digest).toHaveLength(32);
    const finished: string[] = [];
    let others: Promise<unknown>[] = [];
    const result = await whileLocked(
      db.root,
      `SELECT 1 FROM iam.operations WHERE id = '${ready.operation}' FOR UPDATE`,
      () => apply(ready),
      async () => {
        const follow = (name: string, work: Promise<unknown>) =>
          work.then(() => finished.push(name));
        others = [
          follow("sign-out", endSession(db.runtime, ready.rotated)),
          follow("revoke", revoke(ready.operators, 2)),
          follow("disable", disableApplication(db.operator, "demo")),
        ];
        await Bun.sleep(300);
        expect(finished).toEqual([]);
      },
    );
    expect(result).toBe("allow");
    await Promise.all(others);
    expect(finished).toHaveLength(3);
  });

  test("whatever changes while the policy service answers blocks the change", async () => {
    const ready = await verified();
    const revoked = during(() => revoke(ready.operators, 2));
    expect(await apply(ready, { policy: revoked })).toBe("deny");
    expect(await lastReason()).toBe("no_grant");
    expect(await applied()).toBe(0);
  });

  test("a window that ends while the policy service answers blocks the change", async () => {
    await stagingGroup("briefly", "project.deploy", w.robin.id, minutesIn(2));
    const { session, reference } = await w.open(w.robin.key);
    const operation = await offered(reference);
    await confirm(session, operation);
    const slow = during(async () => db.clock.advance(2 * MINUTE));
    expect(await apply({ reference, operation }, { policy: slow })).toBe("deny");
    expect(await applied()).toBe(0);
  });

  test("a policy's answer does not outlive a long wait", async () => {
    const ready = await verified();
    const session = await people(db).login(w.robin.key);
    const locks = {
      apply: `SELECT pg_advisory_xact_lock(hashtext('iam-administration'))`,
      open: `SELECT 1 FROM iam.principals WHERE id = '${w.robin.id}' FOR UPDATE`,
    };
    const later = async () => db.clock.advance(6000);
    expect(await whileLocked(db.root, locks.apply, () => apply(ready), later)).toBe("unavailable");
    expect(await lastReason()).toBe("policy_answer_too_old");
    expect(await applied()).toBe(0);
    const open = () => openApplication(db.runtime, w.policy, session, "demo");
    const opened = await whileLocked(db.root, locks.open, open, later);
    expect(opened.decision.outcome).toBe("unavailable");
    expect(opened.reference).toBeUndefined();
    // Asking again is enough.
    expect(await apply(ready)).toBe("allow");
  });

  test("the record of an applied change names the signals that were weighed", async () => {
    await apply(await verified());
    expect((await lastDecision()).details.signals).toEqual(["now", "local", "signIn"]);
  });

  test("P04 an unavailable policy service applies nothing and keeps the proof", async () => {
    const ready = await verified();
    expect(await apply(ready, { policy: await realPolicy("r2") })).toBe("unavailable");
    expect(await applied()).toBe(0);
    expect(await apply(ready)).toBe("allow");
  });

  test("A02 a failed audit write applies nothing", async () => {
    const ready = await verified();
    await db.root.unsafe(`CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS
      $$ BEGIN RAISE EXCEPTION 'audit is down'; END $$;
      CREATE TRIGGER fail BEFORE INSERT ON iam.audit_events FOR EACH ROW EXECUTE FUNCTION public.fail()`);
    await expect(apply(ready)).rejects.toThrow("audit is down");
    expect(await applied()).toBe(0);
    expect(await count("ceremonies", "purpose = 'operation' AND proof_used_at IS NOT NULL")).toBe(
      0,
    );
  });
});

describe("P06 signal sources", () => {
  const inSweden = (...sources: SignalSource[]): Policy => ({
    revision: "r1",
    digest: "expected",
    sources,
    evaluator: async ({ signals }) =>
      (signals.country as { code?: string } | undefined)?.code === "SE" ? "allow" : "deny",
  });
  const source = (read: () => Promise<{ code: string } | null>): SignalSource => ({
    name: "country",
    provider: "Test",
    maxAgeSeconds: 60,
    attributes: { code: { type: "text" } },
    read: async ({ now }) => {
      const facts = await read();
      return facts && { observedAt: now, facts };
    },
  });

  test("a policy can weigh a signal, and a missing, failed or late one denies", async () => {
    await stagingGroup("readers", "project.read", w.robin.id);
    const { reference } = await w.open(w.robin.key);
    const read = { action: "read", resourceId: w.staging };
    const decide = async (...sources: SignalSource[]) =>
      (await check(db.runtime, inSweden(...sources), "demo", reference, read)).outcome;
    expect(await decide(source(async () => ({ code: "SE" })))).toBe("allow");
    expect(await decide(source(async () => ({ code: "US" })))).toBe("deny");
    expect(await decide()).toBe("deny");
    expect(await decide(source(async () => null))).toBe("deny");
    expect(await decide(source(() => Promise.reject(new Error("down"))))).toBe("deny");
    expect(await decide(source(() => new Promise(() => {})))).toBe("deny");
    // The log names what was weighed, never the values.
    const rows = await db.root`SELECT details::text AS details FROM iam.audit_events
      WHERE event_type = 'access.decided' ORDER BY sequence DESC LIMIT 6`;
    const details = rows.map((row: { details: string }) => row.details);
    expect(details.at(-1)).toContain('["now", "local", "signIn", "country"]');
    expect(details.join()).not.toContain("SE");
  });

  test("no source can speak for the clock, the sign-in or another source", () => {
    const named = (name: string) => ({ ...source(async () => null), name });
    expect(() => checkSources([named("country"), named("device")])).not.toThrow();
    for (const names of [["now"], ["local"], ["signIn"], ["country", "country"]])
      expect(() => checkSources(names.map(named))).toThrow("names of their own");
  });
});
