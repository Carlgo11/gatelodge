import { expect, test } from "bun:test";
import type { AuditRow } from "../src/directory.ts";
import { auditPage } from "../src/portal/pages.ts";
import { DIGEST, mainOf, REVISION, report, shell, textOf } from "./portal-shell.ts";

const STAGING = { application: "Demo", clientId: "demo", kind: "project", key: "staging" };
const decided = async (
  reason: string | null,
  details: object = { expectedPolicyDigest: "d" },
  change: Partial<AuditRow> = {},
  policies: typeof shell.policies = report(),
) => {
  const event = {
    sequence: "1",
    at: new Date("2026-01-02T03:04:00Z"),
    type: "access.decided",
    actor: "Kim",
    target: "Staging",
    resource: STAGING,
    denied: reason !== null,
    reason,
    details,
    reference: "r",
    ...change,
  } as AuditRow;
  const found = { events: [event], older: null, deliveries: [] };
  return mainOf(await auditPage({ ...shell, policies }, found, { view: "decisions" }));
};
const now = { expectedPolicy: REVISION, expectedPolicyDigest: DIGEST, requested: "deploy" };

test("PV11 what a policy refused leads to what can apply to it, and nothing else does", async () => {
  const markup = await decided("policy", now);
  expect(markup).toContain(
    '<a href="/policies?action=deploy&amp;key=staging&amp;application=demo&amp;kind=project">Demo, Staging: deploy</a>',
  );
  expect(markup).not.toContain("changed since");
  const opening = { target: "Demo", resource: { ...STAGING, kind: "application", key: "self" } };
  expect(textOf(await decided("policy", { ...now, requested: "open" }, opening))).toContain(
    "Policy for Open Demo",
  );
  for (const reason of ["no_grant", "policy_unavailable", "proof_needed", null])
    expect(await decided(reason, now)).not.toContain("/policies");
});

test("PV11 a decision under another version says so, and that the policies are those of today", async () => {
  const text = textOf(await decided("policy", { ...now, expectedPolicy: `old_1_${DIGEST}` }));
  expect(text).toContain("Policy for Demo, Staging: deploy, as it is now");
  expect(text).toContain(
    "Decided under old_1_54442b8a2cc4…. The expected version has changed since.",
  );
  const unknown = textOf(await decided("policy", { requested: "deploy" }));
  expect(unknown).toContain("as it is now");
  expect(unknown).not.toContain("Decided under");
});

test("PV11 without policies or a resource there is nothing to lead to", async () => {
  expect(await decided("policy", now, { resource: null })).not.toContain("/policies");
  const wrong = { problem: "x", startedAt: new Date() };
  expect(await decided("policy", now, {}, wrong)).not.toContain("Policy for");
});

test("PV1 names of several words are written as words", async () => {
  expect(await decided("policy")).toContain("Expected policy digest");
});

const expected = async (expectedPolicy: string, expectedPolicyDigest: string) =>
  textOf(await decided("policy", { expectedPolicy, expectedPolicyDigest }));

test("P07 a long version is shortened, with the whole digest beside it", async () => {
  const text = await expected(`office_1_${DIGEST}`, DIGEST);
  expect(text).toContain("Expected policy office_1_54442b8a2cc4… ");
  expect(text).toContain(`Expected policy digest ${DIGEST}`);
  // Entries from before the version held the digest, and any that does not fit, stay as they are.
  expect(await expected("office_1", DIGEST)).toContain("Expected policy office_1 ");
  const other = `office_1_${"0".repeat(64)}`;
  expect(await expected(other, DIGEST)).toContain(`Expected policy ${other} `);
});

test("PV7 a decision without policies says so, once and in words", async () => {
  const text = await expected("none", "none");
  expect(text).toContain("Expected policies None. The policy files of this service were wrong");
  expect(text).not.toContain("Expected policy digest");
  // A version from before the digest could have had that name.
  expect(await expected("none", DIGEST)).toContain("Expected policy none ");
});
