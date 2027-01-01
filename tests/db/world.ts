import { adoptPortalSession, openApplication, type Policy } from "../../apps/iam/src/access.ts";
import { addGrant, addMembership, createGroup } from "../../apps/iam/src/groups.ts";
import { cerbosEvaluator } from "../../apps/iam/src/policy.ts";
import { readPolicies } from "../../apps/iam/src/policy-package.ts";
import { startPolicies } from "../../apps/iam/src/policy-start.ts";
import { type ApplicationPolicy, registerApplication } from "../../apps/iam/src/registry.ts";
import { resolveSession } from "../../apps/iam/src/sessions.ts";
import type { freshDatabase } from "./database.ts";
import { people } from "./people.ts";

/** The version of the policies the real policy service has. */
export const { revision: REVISION } = await readPolicies(`${import.meta.dir}/../../policies`);
const pem = (name: string) => Bun.file(`/run/service/${name}`).text();
/** The real policy service through its mTLS proxy, as the login service reaches it. */
export const realPolicy = async (revision = REVISION): Promise<Policy> => ({
  revision,
  digest: "expected",
  evaluator: cerbosEvaluator({
    origin: "https://pdp.internal:8443",
    revision,
    tls: { ca: [await pem("ca.pem")], cert: await pem("iam.pem"), key: await pem("iam.key") },
  }),
});

/** What the login service decides with when its policy files are not the ones it was told to expect. */
export const wrongPolicy = async (): Promise<Policy> => {
  const policyService = { policies: `${import.meta.dir}/../../policies` };
  const { evaluator } = await realPolicy();
  const wrong = { policyVersion: "r1", policyService, clients: [] };
  const { expected, clientIds: _, ...decided } = await startPolicies(wrong, evaluator);
  if (!("problem" in expected)) throw new Error("these policies are right");
  return decided;
};

export const command = (actorId: string) => ({ actorId, key: crypto.randomUUID() });
const reason = "Synthetic assignment";

/** The registration of the owners' portal. */
export const PORTAL = { clientId: "admin", name: "Administration", resources: [], actions: {} };

/** The README example: Robin in two groups with different rights on two projects. */
export async function world(
  db: Awaited<ReturnType<typeof freshDatabase>>,
  policies: { demo?: ApplicationPolicy; other?: ApplicationPolicy } = {},
) {
  const { owner, person, login } = people(db);
  const boss = await owner();
  const robin = await person(boss.id, "robin");
  const project = (key: string) => ({ kind: "project", key, label: key });
  const actions = { project: ["read", "deploy"] };
  const demo = await registerApplication(db.operator, {
    clientId: "demo",
    name: "Demo",
    resources: [project("staging"), project("production")],
    actions,
    ...(policies.demo ? { policy: policies.demo } : {}),
  });
  const other = await registerApplication(db.operator, {
    clientId: "other",
    name: "Other",
    resources: [project("elsewhere")],
    actions,
    ...(policies.other ? { policy: policies.other } : {}),
  });
  const start = db.clock.now();

  /** A group with the given grants and members. */
  const group = async (
    label: string,
    grants: [permission: string, resourceId: string, until?: Date][],
    members: [principalId: string, until?: Date][],
  ) => {
    const created = await createGroup(db.runtime, command(boss.id), { label });
    const groupId = created.id;
    let { version } = created;
    const ids = { grants: [] as string[], memberships: [] as string[] };
    const on = () => ({ groupId, version, reason, validFrom: start });
    for (const [permission, resourceId, validUntil] of grants) {
      const request = { ...on(), permission, resourceId, ...(validUntil ? { validUntil } : {}) };
      const added = await addGrant(db.runtime, command(boss.id), request);
      ids.grants.push(added.id);
      version = added.version;
    }
    for (const [principalId, validUntil] of members) {
      const request = { ...on(), principalId, ...(validUntil ? { validUntil } : {}) };
      const added = await addMembership(db.runtime, command(boss.id), request);
      ids.memberships.push(added.id);
      version = added.version;
    }
    return { groupId, version, ...ids };
  };
  const { staging, production } = demo.resources as { staging: string; production: string };
  const { elsewhere } = other.resources as { elsewhere: string };
  /** A group that opens the demo application and gives nothing else. */
  const admitted = (label: string, members: [principalId: string, until?: Date][] = []) =>
    group(label, [["application.open", demo.admission]], members);
  /** Someone Robin answers for. */
  const guest = (expiresAt: Date) =>
    person(boss.id, "guest", { kind: "sponsored_guest", sponsorId: robin.id, expiresAt });
  const policy = await realPolicy();
  /** Signs in and opens an application the way consent will. The issuer passes on this reference. */
  const refer = async (key: typeof robin.key, clientId = "demo", signedIn?: string) => {
    const session = signedIn ?? (await login(key));
    const { reference } = await openApplication(db.runtime, policy, session, clientId);
    if (!reference) throw new Error("not admitted");
    return { session, reference };
  };
  /** The same, up to what the application's browser holds in the end. */
  const open = async (key: typeof robin.key, clientId = "demo", signedIn?: string) => {
    const { session, reference } = await refer(key, clientId, signedIn);
    if (clientId !== PORTAL.clientId) return { session, reference };
    const { principalId = "" } = (await resolveSession(db.runtime, session)) ?? {};
    return { session, reference: await adoptPortalSession(db.runtime, reference, principalId) };
  };
  return {
    boss,
    robin,
    demo,
    other,
    staging,
    production,
    elsewhere,
    group,
    admitted,
    guest,
    policy,
    open,
    refer,
    start,
  };
}
