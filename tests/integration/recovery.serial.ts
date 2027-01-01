// Runs alone at the end, because it replaces the policies and restarts what reads them.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { chmod, cp } from "node:fs/promises";
import { join } from "node:path";
import { packPolicies, readPolicies } from "../../apps/iam/src/policy-package.ts";
import { as, curl, json, stack } from "./probe.ts";
import { REFERENCE, STAGING } from "./seed.ts";
import { compose, ROOT, run } from "./stack.ts";

const OURS = join(ROOT, "policies");
const RECOVERY = join(ROOT, "recovery-policies");
/** What the guide has people restart, in this order: the checker, then both services. */
const SERVICES = ["cerbos", "pdp-proxy", "iam", "iam-proxy"];

/** The two things someone changes by hand: the folder, and the revision in iam.json. */
async function name(folder: string, revision?: string) {
  const path = join(stack.generated, "iam.json");
  const config = await Bun.file(path).json();
  config.policyVersion = revision ?? (await readPolicies(folder)).revision;
  await Bun.write(path, JSON.stringify(config));
  return { ...stack, policies: folder };
}
async function deploy(folder: string) {
  const site = await name(folder);
  const checked = await compose(site, "run", "--rm", "policies");
  expect(checked.stderr + checked.stdout).toContain("Checked and copied");
  const how = ["--force-recreate", "--no-deps", "--wait", "--wait-timeout", "60"];
  const up = await compose(site, "up", "-d", ...how, ...SERVICES);
  expect(up.code, up.stderr).toBe(0);
  // It remembers the address of the login service.
  expect((await compose(site, "restart", "edge")).code).toBe(0);
}
/** A packed folder with other rules under a name of its own. */
async function made(label: string, edit = (text: string) => text) {
  const folder = join(stack.generated, label);
  await cp(OURS, folder, { recursive: true });
  // The container that reads it is another user.
  await chmod(folder, 0o755);
  await change(folder, edit);
  await packPolicies(folder, label);
  return folder;
}
async function change(folder: string, edit: (text: string) => string) {
  const file = join(folder, "application.yaml");
  await Bun.write(file, edit(await Bun.file(file).text()));
}
/** The policy service itself, with the facts the login service sends. */
async function decide(kind: string, application: string, action: string) {
  const { policyVersion } = await Bun.file(join(stack.generated, "iam.json")).json();
  const attr = { actionsHere: [action], boundProof: false, signals: {} };
  const resource = { id: "resource", kind, policyVersion, attr: { application, key: "self" } };
  const question = {
    requestId: "recovery",
    principal: { id: "person", roles: ["authenticated"], attr },
    resources: [{ actions: [action], resource }],
  };
  const url = "https://pdp.internal:8443/api/check/resources";
  const { body } = await curl("insider", url, ...as("iam"), ...json("POST", question));
  return JSON.parse(body).results[0].actions[action];
}
const check = async () => {
  const body = { session: REFERENCE, action: "read", resourceId: STAGING };
  const url = "https://iam.internal:8447/internal/v1/check";
  const answer = await curl("insider", url, ...as("demo"), ...json("POST", body));
  return { status: answer.status, ...JSON.parse(answer.body) };
};
const container = async (service: string, format: string) => {
  const { stdout } = await compose(stack, "ps", "-aq", service);
  return (await run(["docker", "inspect", "-f", format, stdout.trim()])).stdout.trim();
};

beforeAll(() => deploy(OURS), 60_000);
afterAll(() => name(OURS));

test("PV9 the policy service reads only the checked copy and cannot change it", async () => {
  const mounts =
    '{{range .Mounts}}{{if eq .Destination "/policies"}}{{.Type}} {{.RW}}{{end}}{{end}}';
  expect(await container("cerbos", mounts)).toBe("volume false");
  const checked = "{{.State.ExitCode}} {{.State.FinishedAt}}";
  const [code, finished = ""] = (await container("policies", checked)).split(" ");
  expect(code).toBe("0");
  expect(finished < (await container("cerbos", "{{.State.StartedAt}}"))).toBe(true);
});

test("PV9 broken files and another revision are refused before the policy service sees them", async () => {
  const id = await container("cerbos", "{{.Id}}");
  const [broken, edited] = [await made("broken_1"), await made("edited_1")];
  await change(broken, (text) => text.replace("resourcePolicy:", "resource:"));
  await change(edited, (text) => `${text}# Changed after packing\n`);
  const { revision } = await readPolicies(OURS);
  const refused: [string, string][] = [
    [broken, "application.yaml holds what is not supported"],
    [edited, "does not belong to these files"],
    [RECOVERY, `not the expected ${revision}`],
  ];
  for (const [folder, reason] of refused) {
    const answer = await compose(await name(folder, revision), "run", "--rm", "policies");
    expect(answer.code).not.toBe(0);
    expect(answer.stderr).toContain(reason);
  }
  // Nor does it start with them, as after a restart of the machine.
  const site = await name(RECOVERY, revision);
  await compose(site, "stop", "pdp-proxy", "cerbos");
  expect((await compose(site, "up", "-d", "pdp-proxy")).code).not.toBe(0);
  expect(await container("cerbos", "{{.State.Running}}")).toBe("false");
  // What was checked before is still there, so nothing but a start is needed.
  await name(OURS);
  expect((await compose(stack, "up", "-d", "--wait", "pdp-proxy")).code).toBe(0);
  expect(await container("cerbos", "{{.Id}}")).toBe(id);
  expect(await check()).toMatchObject({ status: 200, decision: "allow" });
}, 60_000);

test("PV10 the recovery policies open the portal again, and nothing else, until the earlier ones are back", async () => {
  // Valid, so no check of the files can find it.
  await deploy(await made("nobody_1", (text) => text.replace('"open" in', '"nothing" in')));
  expect(await decide("application", "admin", "open")).toBe("EFFECT_DENY");

  // They have no policy for the kind project, which stops nothing.
  await deploy(RECOVERY);
  expect(await decide("application", "admin", "open")).toBe("EFFECT_ALLOW");
  expect(await decide("application", "demo", "open")).toBe("EFFECT_DENY");
  expect(await decide("project", "demo", "read")).toBe("EFFECT_DENY");
  expect((await check()).decision).not.toBe("allow");

  await deploy(OURS);
  const page = ["https://id.example.test/login", "--cacert", "/tls/public-ca.pem"] as const;
  expect((await curl("neighbor", ...page)).status).toBe(200);
  expect(await check()).toMatchObject({ status: 200, decision: "allow" });
}, 120_000);
