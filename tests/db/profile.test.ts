import { afterEach, beforeEach, expect, test } from "bun:test";
import { disableApplication } from "../../apps/iam/src/lifecycle.ts";
import { showMyApps } from "../../apps/iam/src/myself.ts";
import { renameCredential } from "../../apps/iam/src/passkeys.ts";
import { registerApplication } from "../../apps/iam/src/registry.ts";
import { endSession } from "../../apps/iam/src/sessions.ts";
import { freshDatabase, outcome } from "./database.ts";
import { people } from "./people.ts";
import { world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  await registerApplication(db.operator, {
    clientId: "admin",
    name: "Administration",
    resources: [],
    actions: {},
  });
});
afterEach(() => db.close());

test("P05 people see the applications they can open, and nobody else's", async () => {
  const robin = await people(db).login(w.robin.key);
  const mine = async () => (await showMyApps(db.runtime, robin)).apps;
  expect(await mine()).toEqual([]);
  // A right inside an application opens nothing by itself.
  await w.group("half", [["project.read", w.staging]], [[w.robin.id]]);
  expect(await mine()).toEqual([]);
  await w.group("team", [["application.open", w.demo.admission]], [[w.robin.id]]);
  // Only that, and not what else they may do in it.
  expect(await mine()).toEqual([{ clientId: "demo", name: "Demo", claims: {} }]);
  await w.group("second", [["application.open", w.demo.admission]], [[w.robin.id]]);
  expect(await mine()).toHaveLength(1);
  await disableApplication(db.operator, "demo");
  expect(await mine()).toEqual([]);

  // An owner has the portal, which robin was never shown.
  const boss = await showMyApps(db.runtime, await people(db).login(w.boss.key));
  expect(boss.apps.map((app) => app.clientId)).toEqual(["admin"]);
  expect([boss.owner, (await showMyApps(db.runtime, robin)).owner]).toEqual([true, false]);

  await endSession(db.runtime, robin);
  for (const session of [robin, "", "x".repeat(43)])
    expect(await outcome(showMyApps(db.runtime, session))).toBe("invalid_session");
});

test("I04 people rename their own passkeys, and only those", async () => {
  const robin = await people(db).login(w.robin.key);
  const idOf = async (person: string) =>
    (await db.root`SELECT id FROM iam.credentials WHERE principal_id = ${person} LIMIT 1`)[0].id;
  const [own, other] = [await idOf(w.robin.id), await idOf(w.boss.id)];
  await renameCredential(db.runtime, robin, own, "  Blue key ");
  const labels = async () =>
    (await db.root`SELECT label FROM iam.credentials WHERE id = ${own}`)[0].label;
  expect(await labels()).toBe("Blue key");
  for (const [id, label, code] of [
    [other, "Mine", "not_found"],
    [crypto.randomUUID(), "Mine", "not_found"],
    ["x", "Mine", "not_found"],
    [own, " ", "invalid_input"],
    [own, "x".repeat(101), "invalid_input"],
    // These reorder or hide text on an owner's page, or can't be stored at all.
    ...["a\u202eb", "\u200b", "\u3164", "a\u00ad", "a\u{e0061}", "a\nb", "a\u0007", "a\0"].map(
      (label) => [own, label, "invalid_input"] as const,
    ),
  ] as const)
    expect(await outcome(renameCredential(db.runtime, robin, id, label)), code).toBe(code);
  expect(await outcome(renameCredential(db.runtime, "x".repeat(43), own, "Late"))).toBe(
    "invalid_session",
  );
  await db.root`UPDATE iam.credentials SET revoked_at = now() WHERE id = ${own}`;
  expect(await outcome(renameCredential(db.runtime, robin, own, "Late"))).toBe("invalid_session");
  expect(await labels()).toBe("Blue key");
  // The record says that it happened, not what it is called.
  const [event] = await db.root`SELECT outcome, details FROM iam.audit_events
    WHERE event_type = 'credential.renamed' ORDER BY sequence LIMIT 1`;
  expect(event).toEqual({ outcome: "success", details: {} });
});
