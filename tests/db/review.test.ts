// What an independent review of the authorization code found missing or untested.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  applyOperation,
  check,
  openApplication,
  type Policy,
  type Target,
} from "../../apps/iam/src/access.ts";
import { assertUnprivileged } from "../../apps/iam/src/database.ts";
import { addMembership, revokeGrant } from "../../apps/iam/src/groups.ts";
import { disableApplication } from "../../apps/iam/src/lifecycle.ts";
import { setApplicationPolicy } from "../../apps/iam/src/registry.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { endSession, takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { freshDatabase, outcome, whileLocked } from "./database.ts";
import { people } from "./people.ts";
import { callService } from "./service.ts";
import { command, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let operators: Awaited<ReturnType<typeof w.group>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
});
afterEach(() => db.close());

const robinsGroup = async (until?: Date) => {
  operators = await w.group(
    "operators",
    [
      ["application.open", w.demo.admission],
      ["project.read", w.staging],
      ["project.deploy", w.staging, ...(until ? [until] : [])] as [string, string, Date?],
    ],
    [[w.robin.id]],
  );
  return w.open(w.robin.key);
};
const deploy = (version = "1"): Target => ({
  action: "deploy",
  resourceId: w.staging,
  change: { version },
});
const ask = (reference: string, target: Target, policy: Policy = w.policy) =>
  check(db.runtime, policy, "demo", reference, target);
const apply = (reference: string, operation: string) =>
  applyOperation(db.runtime, w.policy, "demo", reference, operation, deploy());
const events = (where: string) =>
  db.root.unsafe(`SELECT * FROM iam.audit_events WHERE ${where} ORDER BY sequence`);
/** Asks for a deployment, which has to be confirmed first. */
const offered = async (reference: string) => {
  const decision = await ask(reference, deploy());
  if (decision.outcome !== "step_up") throw new Error(decision.outcome);
  return decision.operation;
};
const verified = async (until?: Date) => {
  const { session, reference } = await robinsGroup(until);
  const operation = await offered(reference);
  const proof = { purpose: "operation", operationId: operation } as const;
  const rotated = await people(db).stepUp(session, w.robin.key, proof);
  return { session: rotated, reference, operation };
};
/** The real policy service, with something else happening between its answer and what follows. */
const meanwhile = (change: () => Promise<unknown>): Policy => ({
  revision: "r1",
  digest: "expected",
  evaluator: async (input) => {
    const answer = await w.policy.evaluator(input);
    await change();
    return answer;
  },
});
const withdrawAdmission = () => {
  const { groupId, version, grants } = operators;
  const request = { groupId, version, reason: "Synthetic change", grantId: grants[0] ?? "" };
  return revokeGrant(db.runtime, command(w.boss.id), request);
};
/** Held while `attempt` waits. The change happens meanwhile. */
const lock = (table: string, id: string) =>
  `SELECT 1 FROM iam.${table} WHERE id = '${id}' FOR UPDATE`;

describe("time is read after every wait", () => {
  test("a grant that ends while a change waits for its row applies nothing", async () => {
    const until = new Date(w.start.getTime() + 4 * MINUTE);
    const { reference, operation } = await verified(until);
    const result = await whileLocked(
      db.root,
      lock("operations", operation),
      () => apply(reference, operation).then((decision) => decision.outcome),
      async () => db.clock.advance(4 * MINUTE),
    );
    expect(result).toBe("deny");
    const rows = await db.root`SELECT 1 FROM iam.operations WHERE applied_at IS NOT NULL`;
    expect(rows).toHaveLength(0);
  });
});

describe("the limit on waiting changes", () => {
  test("is exact under parallel questions", async () => {
    const { reference } = await robinsGroup();
    const asked = Array.from({ length: 60 }, (_, i) => outcome(ask(reference, deploy(String(i)))));
    const results = await Promise.all(asked);
    expect(results.filter((r) => r === "succeeded")).toHaveLength(20);
    expect(await db.root`SELECT 1 FROM iam.operations`).toHaveLength(20);
  });

  test("covers all references of one sign-in", async () => {
    const { session, reference } = await robinsGroup();
    const { reference: second } = await w.open(w.robin.key, "demo", session);
    for (let i = 0; i < 20; i++) await ask(i % 2 ? reference : second, deploy(String(i)));
    expect(await outcome(ask(reference, deploy("20")))).toBe("too_many_operations");
    expect(await outcome(ask(second, deploy("21")))).toBe("too_many_operations");
  });
});

describe("refusals name who, what and why", () => {
  test("too many waiting changes are the known person's, whatever strangers send", async () => {
    const { reference } = await robinsGroup();
    for (let i = 0; i < 20; i++) await ask(reference, deploy(String(i)));
    for (let i = 0; i < 120; i++) await outcome(ask("x".repeat(43), deploy()));
    expect(await outcome(ask(reference, deploy("20")))).toBe("too_many_operations");
    const [refused] = await events("reason_code = 'too_many_operations'");
    expect(refused).toMatchObject({ actor_kind: "principal", actor_id: w.robin.id });
    expect(refused.details).toMatchObject({ client: "demo", resource: w.staging });
  });

  test("a refused apply names the operation and resource", async () => {
    const { reference } = await robinsGroup();
    const operation = await offered(reference);
    expect(await outcome(apply(reference, operation))).toBe("proof_required");
    const [refused] = await events("reason_code = 'proof_required'");
    expect(refused.details).toMatchObject({ resource: w.staging, operation });
  });

  test("a denial for an unknown resource records which one was asked for", async () => {
    const { reference } = await robinsGroup();
    const guess = crypto.randomUUID();
    expect((await ask(reference, { action: "read", resourceId: guess })).outcome).toBe("deny");
    const [denied] = await events("reason_code = 'unknown_operation'");
    expect(denied.details).toMatchObject({ unknownResource: guess });
  });

  test("a verification names its operation, and the decision the age of the evidence", async () => {
    const { reference, operation } = await verified();
    const [proven] = await events(
      "event_type = 'authentication.succeeded' AND details->>'purpose' = 'operation'",
    );
    expect(proven.details).toMatchObject({ target: operation });
    db.clock.advance(90_000);
    expect((await apply(reference, operation)).outcome).toBe("allow");
    const [allowed] = await events("details->>'evidenceAge' IS NOT NULL");
    expect(allowed.details.evidenceAge).toBe(90);
  });

  test("the cap is separate for each person, kind and reason", async () => {
    const { reference } = await robinsGroup();
    await w.group("others", [["application.open", w.demo.admission]], [[w.boss.id]]);
    const boss = await w.open(w.boss.key);
    const invented = (of: string) => outcome(apply(of, crypto.randomUUID()));
    for (let i = 0; i < 110; i++) await invented(reference);
    const refused = (who: string) =>
      events(`event_type = 'operation.applied' AND outcome = 'denied' AND actor_id = '${who}'`);
    expect(await refused(w.robin.id)).toHaveLength(100);
    // Another person, same kind.
    await invented(boss.reference);
    expect(await refused(w.boss.id)).toHaveLength(1);
    // Same person, same kind, another reason.
    await outcome(apply(reference, await offered(reference)));
    expect(await refused(w.robin.id)).toHaveLength(101);
  });

  test("one kind of refusal does not hide another with the same reason", async () => {
    await robinsGroup();
    const { groupId, version } = operators;
    const on = { groupId, version, reason: "Synthetic change", validFrom: w.start };
    for (let i = 0; i < 101; i++)
      await outcome(revokeGrant(db.runtime, command(w.robin.id), { ...on, grantId: w.staging }));
    await outcome(
      addMembership(db.runtime, command(w.robin.id), { ...on, principalId: w.robin.id }),
    );
    const refused = await events(`outcome = 'denied' AND actor_id = '${w.robin.id}'`);
    expect(refused).toHaveLength(101);
    expect(new Set(refused.map((e: { reason_code: string }) => e.reason_code)).size).toBe(1);
  });

  test("a session replaced by someone else is that person's doing", async () => {
    const { session } = await robinsGroup();
    await people(db).login(w.boss.key, session);
    const [ended] = await events("event_type = 'session.ended'");
    expect(ended).toMatchObject({
      actor_id: w.boss.id,
      details: { replaced: true, of: w.robin.id },
    });
    const signedIn = await events(`correlation_id = '${ended.correlation_id}'`);
    expect(signedIn.map((e: { event_type: string }) => e.event_type)).toContain(
      "authentication.succeeded",
    );
  });
});

describe("the person's lock", () => {
  for (const [name, leave] of [
    ["signing out", (session: string) => endSession(db.runtime, session)],
    ["someone else signing in", (session: string) => people(db).login(w.boss.key, session)],
  ] as const)
    test(`${name} waits for a change that is being applied`, async () => {
      const { session, reference, operation } = await verified();
      let left = false;
      let leaving: Promise<unknown> = Promise.resolve();
      const result = await whileLocked(
        db.root,
        lock("operations", operation),
        () => apply(reference, operation),
        async () => {
          leaving = leave(session).then(() => {
            left = true;
          });
          await Bun.sleep(300);
          expect(left).toBe(false);
        },
      );
      expect(result.outcome).toBe("allow");
      await leaving;
      expect(await outcome(ask(reference, deploy()))).toBe("invalid_session");
    });
});

test("access lost while the policy service answers opens no application", async () => {
  const { session } = await robinsGroup();
  const losing = meanwhile(withdrawAdmission);
  const opened = await openApplication(db.runtime, losing, session, "demo");
  expect(opened.decision.outcome).toBe("deny");
  expect(opened.reference).toBeUndefined();
});

describe("the service refuses to start with", () => {
  const excess = [
    "GRANT iam_operator TO iam_runtime WITH INHERIT FALSE",
    "GRANT SELECT ON iam.outbox TO iam_runtime",
    "GRANT TRUNCATE ON iam.audit_events TO iam_runtime",
    "GRANT INSERT (sequence) ON iam.audit_events TO iam_runtime",
    "GRANT UPDATE (change) ON iam.operations TO iam_runtime",
    "GRANT UPDATE (valid_until) ON iam.grants TO iam_runtime",
    "GRANT INSERT (version) ON iam.groups TO iam_runtime",
    "GRANT DELETE ON iam.sessions TO iam_runtime",
    "GRANT TRIGGER ON iam.principals TO iam_runtime",
    "GRANT UPDATE (recovery_epoch) ON iam.installation TO iam_runtime",
    "GRANT UPDATE (owner_passkeys) ON iam.installation TO iam_runtime",
    "GRANT UPDATE (kind) ON iam.resources TO PUBLIC",
    "GRANT UPDATE (enabled) ON iam.applications TO iam_runtime",
    "GRANT UPDATE (removed_at) ON iam.applications TO iam_runtime",
    "GRANT UPDATE (reason_code) ON iam.audit_events TO iam_runtime",
    "GRANT UPDATE (nonce) ON iam.applications TO iam_runtime",
    "GRANT UPDATE (challenge) ON iam.applications TO iam_runtime",
    "GRANT INSERT (created_at) ON iam.used_challenges TO iam_runtime",
    "GRANT DELETE ON iam.used_challenges TO iam_runtime",
  ];
  test("any right beyond the reviewed list", async () => {
    await assertUnprivileged(db.runtime.sql);
    const accepted: string[] = [];
    for (const grant of excess) {
      await db.root.unsafe(grant);
      await assertUnprivileged(db.runtime.sql).then(
        () => accepted.push(grant),
        (error) => expect(error.message).toContain("more rights"),
      );
      await db.root.unsafe(
        grant
          .replace("GRANT", "REVOKE")
          .replace(" TO ", " FROM ")
          .replace(" WITH INHERIT FALSE", ""),
      );
    }
    expect(accepted).toEqual([]);
    await assertUnprivileged(db.runtime.sql);
  });
});

test("text that cannot be stored or misleads a reader is a bad request", async () => {
  const { reference } = await robinsGroup();
  const call = callService(db.runtime, w.policy);
  const send = async (version: string) =>
    (
      await call("check", {
        session: reference,
        action: "deploy",
        resourceId: w.staging,
        change: { version },
      })
    ).status;
  const bad = ["a\u0000b", "a\ud800b", "a\u202eb", "a\u2066b", "a\nb", "a\u2028b", "a\u200fb"];
  bad.push(
    "a\u200bb",
    "a\u2060b",
    "a\ufeffb",
    "a\u00adb",
    "\u3164",
    "a\u{e0062}",
    "a\ufe0f",
    "a\u2800",
  );
  const statuses: number[] = [];
  for (const text of bad) statuses.push(await send(text));
  expect(statuses).toEqual(bad.map(() => 400));
  for (const text of ["Größe 👩‍💻 1.2", "می‌خواهم", "❤️"]) expect(await send(text), text).toBe(200);
});

test("one application cannot take all the capacity or fill the log", async () => {
  const { reference } = await robinsGroup();
  let running = 0;
  let most = 0;
  const counting: Policy = {
    revision: "r1",
    digest: "expected",
    evaluator: async (input) => {
      most = Math.max(most, ++running);
      await Bun.sleep(20);
      running--;
      return w.policy.evaluator(input);
    },
  };
  const read = { session: reference, action: "read", resourceId: w.staging };
  const call = callService(db.runtime, counting, { checksPerMinute: 60 });
  const answers = await Promise.all(Array.from({ length: 45 }, () => call("check", read)));
  expect(answers.every((answer) => answer.status === 200)).toBe(true);
  expect(most).toBeLessThanOrEqual(4);
  const later: number[] = [];
  for (let i = 0; i < 20; i++) later.push((await call("check", read)).status);
  expect(later).toEqual([...Array(15).fill(200), ...Array(5).fill(429)]);
  // Another application has an allowance of its own.
  expect((await call("check", read, "other-service")).status).toBe(401);
  db.clock.advance(MINUTE);
  expect((await call("check", read)).status).toBe(200);
});

test("S05 a session opened while its policy is being shortened gets the new limits", async () => {
  const { session } = await robinsGroup();
  await db.root`DELETE FROM iam.rp_sessions`;
  await whileLocked(
    db.root,
    "SELECT pg_advisory_xact_lock(hashtext('iam-application-policies'))",
    () => openApplication(db.runtime, w.policy, session, "demo"),
    async () => {
      await db.root`UPDATE iam.applications SET session_absolute_minutes = 10,
        session_idle_minutes = 5 WHERE client_id = 'demo'`;
      // Not so long that the policy has to be asked again.
      db.clock.advance(4000);
    },
  );
  const [opened] = await db.root`SELECT * FROM iam.rp_sessions`;
  const now = db.clock.now().getTime();
  expect(opened.absolute_expires_at.getTime() - now).toBe(10 * MINUTE);
  expect(opened.idle_expires_at.getTime() - now).toBe(5 * MINUTE);
});

describe("an application's session is live only while the person may open the application", () => {
  const blocks: Record<string, () => Promise<unknown>> = {
    "the application is disabled": () => disableApplication(db.operator, "demo"),
    "device evidence is now required": () =>
      setApplicationPolicy(db.operator, "demo", { requiresDeviceEvidence: true }),
    "the sponsor is suspended": () =>
      takeOutOfService(db.runtime, w.boss.id, w.robin.id, "suspended"),
    "the account has expired": async () => db.clock.advance(20 * MINUTE),
    "admission is revoked": withdrawAdmission,
  };
  for (const [name, block] of Object.entries(blocks))
    test(`not when ${name}`, async () => {
      const until = new Date(w.start.getTime() + 20 * MINUTE);
      const guest = await w.guest(until);
      operators = await w.admitted("guests", [[guest.id, until]]);
      const { reference: session } = await w.open(guest.key);
      const call = callService(db.runtime, w.policy);
      expect((await call("session/activity", { session })).status).toBe(200);
      // As if the account's expiry were moved closer than the end of the session.
      await db.force(`UPDATE iam.rp_sessions SET absolute_expires_at = absolute_expires_at + interval '1 day',
        idle_expires_at = idle_expires_at + interval '1 day'`);
      await block();
      const stored = async () => (await db.root`SELECT * FROM iam.rp_sessions`)[0];
      const { idle_expires_at: before } = await stored();
      expect((await call("session", { session })).status).toBe(401);
      expect((await call("session/activity", { session })).status).toBe(401);
      expect((await stored()).idle_expires_at).toEqual(before);
      // It can still be ended, so it does not come back when the block is lifted.
      expect((await call("session/end", { session })).status).toBe(200);
      expect((await stored()).revoked_at).toBeInstanceOf(Date);
    });
});

test("O03 a method withdrawn while the policy service answers opens no session", async () => {
  const { session } = await robinsGroup();
  const withdrawn = meanwhile(() =>
    db.root`UPDATE iam.applications SET allowed_methods = '{another}'`.execute(),
  );
  const opening = openApplication(db.runtime, withdrawn, session, "demo");
  expect(await outcome(opening)).toBe("invalid_session");
});

test("S07 an age limit set while the policy service answers holds for the session", async () => {
  const { session } = await robinsGroup();
  db.clock.advance(10 * MINUTE);
  const shortened = meanwhile(() =>
    setApplicationPolicy(db.operator, "demo", { maxAuthenticationAgeMinutes: 5 }),
  );
  const opening = openApplication(db.runtime, shortened, session, "demo");
  expect(await outcome(opening)).toBe("invalid_session");
});
