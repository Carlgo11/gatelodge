import { afterAll, beforeAll, expect, test } from "bun:test";
import { cp, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type PolicyInput, PolicyUnavailable } from "../src/policy.ts";
import { packPolicies } from "../src/policy-package.ts";
import { startPolicies } from "../src/policy-start.ts";

const POLICIES = join(import.meta.dir, "../../../policies");
let folder = "";
let revision = "";
const file = (name: string, text: string) => Bun.write(join(folder, name), text);
beforeAll(async () => {
  folder = await mkdtemp(join(tmpdir(), "start-"));
  await cp(POLICIES, join(folder, "good"), { recursive: true });
  revision = await packPolicies(join(folder, "good"), "office_1");
  await cp(join(folder, "good"), join(folder, "edited"), { recursive: true });
  const edited = join(folder, "edited/project.yaml");
  await Bun.write(edited, `${await Bun.file(edited).text()}# later\n`);
  await cp(join(folder, "good"), join(folder, "broken"), { recursive: true });
  await file("broken/project.yaml", "a: [");
  await file("catalog.json", JSON.stringify([{ clientId: "demo", resources: [], actions: {} }]));
  await file("odd.json", '[{ "clientId": 1 }]');
  await file("canary.json", "canary");
});
afterAll(() => rm(folder, { recursive: true }));

const start = (change: { policyVersion?: string; policies?: string; applications?: string }) => {
  const { policyVersion = revision, policies = "good", applications } = change;
  const policyService = {
    policies: join(folder, policies),
    ...(applications ? { applications: join(folder, applications) } : {}),
  };
  const clients = [
    { clientId: "configured", serviceIdentity: "demo", state: "enabled", callbacks: [] } as const,
  ];
  return startPolicies({ policyVersion, policyService, clients }, async () => "allow");
};

test("PV7 right files are decided by the policy service", async () => {
  const started = await start({ applications: "catalog.json" });
  expect(started).toMatchObject({ revision, digest: revision.slice(-64) });
  expect(started.clientIds).toEqual(["demo"]);
  expect((await start({})).clientIds).toEqual(["configured"]);
  expect("problem" in started.expected).toBe(false);
  expect(await started.evaluator({} as PolicyInput)).toBe("allow");
});

const wrong: Record<string, [change: Parameters<typeof start>[0], says: string]> = {
  "a missing folder": [{ policies: "nowhere" }, "nowhere"],
  "a broken file": [{ policies: "broken" }, "YAML"],
  "a file changed after packing": [{ policies: "edited" }, "Pack them again"],
  "a version from before the digest": [{ policyVersion: "r1" }, "not the expected r1"],
  "a typed version": [{ policyVersion: "office_1" }, "not the expected office_1"],
  "another digest": [{ policyVersion: `office_1_${"0".repeat(64)}` }, "not the expected"],
  "a version copied where it is shortened": [
    { policyVersion: "office_1_54442b8a2cc4…" },
    "not the expected",
  ],
  "a missing catalog": [{ applications: "nowhere.json" }, "nowhere.json"],
  "a catalog of another form": [{ applications: "odd.json" }, "odd.json"],
  "a catalog that is something else": [{ applications: "canary.json" }, "canary.json"],
};
for (const [name, [change, says]] of Object.entries(wrong))
  test(`PV7 ${name} gives an evaluator that never answers, and a reason`, async () => {
    const started = await start(change);
    expect(started).toMatchObject({ revision: "none", digest: "none", clientIds: [] });
    expect(started.expected).toEqual({ problem: expect.stringContaining(says) });
    expect(JSON.stringify(started.expected)).not.toContain("Unexpected identifier");
    await expect(started.evaluator({} as PolicyInput)).rejects.toThrow(PolicyUnavailable);
  });
